"""MCP stdio server tests: pipe round-trips, protocol rules, and every tool call."""

from __future__ import annotations

import io
import json
import os
import queue
import subprocess
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import ROOT, SRC, FixtureTestCase  # noqa: E402

from binlens_mcp.mcp_tools import TOOL_HANDLERS, UnknownToolError, call_tool, list_tools  # noqa: E402
from binlens_mcp.server import MCPServer, PROTOCOL_VERSION, process_message  # noqa: E402

EXPECTED_TOOLS = [
    "triage", "strings", "imports", "entropy_map", "hexdump",
    "disasm", "ioc_extract", "diff", "scan_yara_lite",
]


class MCPProcess:
    """Small threaded JSON-RPC client around a ``python -m binlens_mcp serve`` subprocess."""

    def __init__(self, env: dict[str, str], args: tuple[str, ...] = ("serve",)):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "binlens_mcp", *args],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.queue: queue.Queue[bytes | None] = queue.Queue()
        self.err_chunks: list[bytes] = []
        self.returncode: int | None = None
        self._out_thread = threading.Thread(target=self._pump_stdout, daemon=True)
        self._err_thread = threading.Thread(target=self._pump_stderr, daemon=True)
        self._out_thread.start()
        self._err_thread.start()

    def _pump_stdout(self) -> None:
        try:
            for line in self.proc.stdout:  # type: ignore[union-attr]
                self.queue.put(line)
        finally:
            self.queue.put(None)

    def _pump_stderr(self) -> None:
        try:
            for chunk in iter(lambda: self.proc.stderr.read(4096), b""):  # type: ignore[union-attr]
                self.err_chunks.append(chunk)
        except Exception:
            pass

    def send_raw(self, data: bytes) -> None:
        self.proc.stdin.write(data)  # type: ignore[union-attr]
        self.proc.stdin.flush()  # type: ignore[union-attr]

    def send(self, obj: object) -> None:
        self.send_raw((json.dumps(obj) + "\n").encode("utf-8"))

    def read_raw(self, timeout: float = 20.0) -> bytes:
        try:
            item = self.queue.get(timeout=timeout)
        except queue.Empty as exc:
            raise AssertionError(f"timed out waiting for MCP response; stderr={self.stderr_text()!r}") from exc
        if item is None:
            raise AssertionError(f"MCP server closed stdout unexpectedly; stderr={self.stderr_text()!r}")
        return item

    def read(self, timeout: float = 20.0) -> dict:
        raw = self.read_raw(timeout=timeout)
        return json.loads(raw.decode("utf-8"))

    def request(self, obj: object, timeout: float = 20.0) -> dict:
        self.send(obj)
        return self.read(timeout=timeout)

    def notify(self, obj: object) -> None:
        self.send(obj)

    def stderr_text(self) -> str:
        return b"".join(self.err_chunks).decode("utf-8", errors="replace")

    def close(self) -> int:
        if self.returncode is None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.returncode = self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.returncode = self.proc.wait(timeout=10)
            self._out_thread.join(timeout=5)
            self._err_thread.join(timeout=5)
            for stream in (self.proc.stdout, self.proc.stderr):
                try:
                    if stream:
                        stream.close()
                except OSError:
                    pass
        return self.returncode

    def __enter__(self) -> "MCPProcess":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class MCPTestCase(FixtureTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.env = os.environ.copy()
        existing = cls.env.get("PYTHONPATH", "")
        cls.env["PYTHONPATH"] = str(SRC) + (os.pathsep + existing if existing else "")
        cls.env["PYTHONUTF8"] = "1"
        cls.env["PYTHONIOENCODING"] = "utf-8"

    def call(self, server: MCPProcess, request_id: int, name: str, arguments: dict) -> dict:
        response = server.request(
            {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        )
        self.assertEqual(response["jsonrpc"], "2.0")
        self.assertEqual(response["id"], request_id)
        self.assertNotIn("error", response)
        result = response["result"]
        self.assertIn("content", result)
        self.assertEqual(result["content"][0]["type"], "text")
        text_payload = json.loads(result["content"][0]["text"])
        self.assertEqual(text_payload, result["structuredContent"])
        self.assertIsInstance(result["isError"], bool)
        return result


class MCPPipeTests(MCPTestCase):
    def test_initialize_notification_ping_and_tools_list_over_pipes(self) -> None:
        with MCPProcess(self.env) as server:
            init = server.request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "binlens-tests", "version": "1.0"},
                    },
                }
            )
            self.assertEqual(init["jsonrpc"], "2.0")
            self.assertEqual(init["id"], 1)
            result = init["result"]
            self.assertEqual(result["protocolVersion"], "2025-03-26")  # echoed
            self.assertEqual(result["capabilities"], {"tools": {"listChanged": False}})
            self.assertEqual(result["serverInfo"], {"name": "binlens-mcp", "version": "0.1.0"})
            self.assertIn("triage", result["instructions"])

            # notifications/initialized has no id and MUST NOT produce a response.
            server.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
            server.send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            pong = server.read()
            self.assertEqual(pong, {"jsonrpc": "2.0", "id": 2, "result": {}})

            listed = server.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            tools = listed["result"]["tools"]
            self.assertEqual([t["name"] for t in tools], EXPECTED_TOOLS)
            by_name = {t["name"]: t for t in tools}
            for tool in tools:
                self.assertTrue(tool["description"])
                self.assertEqual(tool["inputSchema"]["type"], "object")
                if tool["name"] == "diff":
                    self.assertIn("a", tool["inputSchema"]["properties"])
                    self.assertIn("b", tool["inputSchema"]["properties"])
                else:
                    self.assertIn("path", tool["inputSchema"]["properties"])
            self.assertEqual(by_name["triage"]["inputSchema"]["required"], ["path"])
            self.assertEqual(by_name["strings"]["inputSchema"]["properties"]["encoding"]["enum"], ["ascii", "utf16le", "both"])
            self.assertEqual(by_name["strings"]["inputSchema"]["properties"]["min_len"]["default"], 4)
            self.assertIn("filter", by_name["strings"]["inputSchema"]["properties"])
            self.assertEqual(by_name["entropy_map"]["inputSchema"]["properties"]["block_size"]["default"], 4096)
            self.assertEqual(by_name["entropy_map"]["inputSchema"]["properties"]["block_size"]["minimum"], 64)
            self.assertEqual(by_name["hexdump"]["inputSchema"]["properties"]["length"]["default"], 256)
            self.assertIn("anyOf", by_name["disasm"]["inputSchema"]["properties"]["symbol_or_offset"])
            self.assertEqual(by_name["diff"]["inputSchema"]["required"], ["a", "b"])
            self.assertEqual(by_name["scan_yara_lite"]["inputSchema"]["required"], ["path", "rules"])
            self.assertIn("anyOf", by_name["scan_yara_lite"]["inputSchema"]["properties"]["rules"])

            # A second ping still works after tools/list.
            self.assertEqual(server.request({"jsonrpc": "2.0", "id": 4, "method": "ping"})["result"], {})

        self.assertEqual(server.returncode, 0)
        self.assertEqual(server.stderr_text(), "")

    def test_tools_call_roundtrip_for_every_tool(self) -> None:
        pe = self.path("fixture_pe64.exe")
        pe_variant = self.path("fixture_pe64_variant.exe")
        elf = self.path("fixture_elf64")
        macho = self.path("fixture_macho64")
        iocs = self.path("iocs.bin")
        with MCPProcess(self.env) as server:
            init = server.request(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}}}
            )
            self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
            server.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
            rid = 10

            # triage (PE, ELF, Mach-O)
            tri = self.call(server, rid, "triage", {"path": pe}); rid += 1
            self.assertFalse(tri["isError"])
            self.assertEqual(tri["structuredContent"]["format"], "PE")
            self.assertEqual(tri["structuredContent"]["arch"], "x86-64")
            self.assertEqual(len(tri["structuredContent"]["hashes"]["sha256"]), 64)
            self.assertEqual(len(tri["structuredContent"]["sections"]), 3)
            self.assertIn("imphash_lite", tri["structuredContent"])
            for path_value, fmt in ((elf, "ELF"), (macho, "Mach-O")):
                res = self.call(server, rid, "triage", {"path": path_value}); rid += 1
                self.assertFalse(res["isError"])
                self.assertEqual(res["structuredContent"]["format"], fmt)

            # strings
            res = self.call(server, rid, "strings", {"path": pe, "min_len": 10, "encoding": "ascii", "filter": "Fixture|FIXTURE|KERNEL"}); rid += 1
            self.assertFalse(res["isError"])
            values = {s["value"] for s in res["structuredContent"]["strings"]}
            self.assertTrue({"FixtureEntry", "KERNEL32.dll", "BINLENS_TEXT_FIXTURE_64"} <= values)
            res = self.call(server, rid, "strings", {"path": iocs, "min_len": 6, "encoding": "utf16le"}); rid += 1
            self.assertIn("wide-user@example.net", {s["value"] for s in res["structuredContent"]["strings"]})

            # imports
            res = self.call(server, rid, "imports", {"path": pe}); rid += 1
            self.assertEqual(res["structuredContent"]["imports"][0]["functions"][0]["name"], "ExitProcess")
            self.assertEqual(res["structuredContent"]["exports"]["symbols"][0]["name"], "FixtureEntry")
            res = self.call(server, rid, "imports", {"path": elf}); rid += 1
            self.assertEqual(res["structuredContent"]["needed"], ["libc.so.6"])
            self.assertEqual(res["structuredContent"]["relocations"]["total"], 2)
            self.assertEqual({s["name"] for s in res["structuredContent"]["imports"]}, {"puts", "__libc_start_main"})
            res = self.call(server, rid, "imports", {"path": macho}); rid += 1
            self.assertEqual(res["structuredContent"]["dylibs"], ["/usr/lib/libSystem.B.dylib"])
            self.assertEqual([s["name"] for s in res["structuredContent"]["imports"]], ["_printf"])

            # entropy_map
            res = self.call(server, rid, "entropy_map", {"path": pe, "block_size": 512}); rid += 1
            ent = res["structuredContent"]
            self.assertEqual(ent["block_size"], 512)
            self.assertEqual(ent["total_blocks"], 4)
            self.assertEqual(len(ent["blocks"]), 4)
            self.assertEqual(len(ent["top_peaks"]), 4)
            self.assertFalse(ent["packing_suspected"])

            # hexdump
            res = self.call(server, rid, "hexdump", {"path": pe, "offset": 0x200, "length": 16}); rid += 1
            hd = res["structuredContent"]
            self.assertEqual(hd["offset"], 512)
            self.assertEqual(hd["length"], 16)
            self.assertEqual(hd["lines"][0]["ascii"], "H1..BINLENS_TEXT")
            self.assertTrue(hd["lines"][0]["hex"].startswith("48 31 c0 c3"))

            # ioc_extract
            res = self.call(server, rid, "ioc_extract", {"path": iocs}); rid += 1
            io = res["structuredContent"]
            self.assertIn("https://malware.example.org/gate.php?id=42", io["urls"])
            self.assertIn("203.0.113.99", io["ipv4"])
            self.assertIn("HKLM\\Software\\WideFixture", io["registry_keys"])
            self.assertIn("\\\\fileserver\\share\\payload.dll", io["file_paths"])
            self.assertEqual(io["counts"]["urls"], 4)

            # diff
            res = self.call(server, rid, "diff", {"a": pe, "b": pe_variant}); rid += 1
            diff = res["structuredContent"]
            self.assertEqual(diff["similarity"], 0.825)
            self.assertEqual(diff["verdict"], "similar")
            self.assertFalse(diff["identical"])
            res = self.call(server, rid, "diff", {"a": pe, "b": pe}); rid += 1
            self.assertTrue(res["structuredContent"]["identical"])
            self.assertEqual(res["structuredContent"]["similarity"], 1.0)

            # scan_yara_lite (DSL source and structured rules)
            dsl = r'''
            rule Find_Export {
              strings:
                $a = "FixtureEntry"
                $b = /Exit[A-Za-z]+/
              condition:
                any of them
            }
            '''
            res = self.call(server, rid, "scan_yara_lite", {"path": pe, "rules": dsl}); rid += 1
            scan = res["structuredContent"]
            self.assertEqual(scan["matched_rule_count"], 1)
            self.assertTrue(scan["rules"][0]["matched"])
            self.assertEqual({h["string_id"] for h in scan["rules"][0]["hits"]}, {"$a", "$b"})
            for hit in scan["rules"][0]["hits"]:
                self.assertEqual(Path(pe).read_bytes()[hit["offset"] : hit["offset"] + hit["length"]].decode("latin-1"), hit["matched"])
            structured = [
                {
                    "name": "Structured_Wide",
                    "strings": [
                        {"id": "$a", "type": "string", "value": "wide.example.net", "ascii": False, "wide": True},
                        {"id": "$b", "type": "regex", "value": r"gate\.php\?id=\d+"},
                    ],
                    "condition": "$a and $b",
                }
            ]
            res = self.call(server, rid, "scan_yara_lite", {"path": iocs, "rules": structured}); rid += 1
            self.assertFalse(res["isError"])
            self.assertTrue(res["structuredContent"]["rules"][0]["matched"])
            self.assertEqual({h["string_id"] for h in res["structuredContent"]["rules"][0]["hits"]}, {"$a", "$b"})
            self.assertEqual(
                {h["string_id"]: h["encoding"] for h in res["structuredContent"]["rules"][0]["hits"]},
                {"$a": "utf16le", "$b": "regex"},
            )

            # disasm: success with optional capstone, structured capstone_missing without it.
            res = self.call(server, rid, "disasm", {"path": pe, "symbol_or_offset": "FixtureEntry", "count": 2}); rid += 1
            if res["isError"]:
                self.assertEqual(res["structuredContent"]["error"]["code"], "capstone_missing")
                self.assertEqual(res["structuredContent"]["error"]["details"]["install"], "pip install capstone")
                self.assertEqual(res["structuredContent"]["error"]["details"]["resolved_target"]["file_offset"], 0x200)
            else:
                self.assertGreaterEqual(res["structuredContent"]["count"], 1)
                self.assertIn(res["structuredContent"]["instructions"][0]["mnemonic"], ("xor",))
            res = self.call(server, rid, "disasm", {"path": pe, "symbol_or_offset": "no_such_symbol"}); rid += 1
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "symbol_not_found")
            res = self.call(server, rid, "disasm", {"path": pe, "symbol_or_offset": "vaddr:0x140001000", "count": 2}); rid += 1
            if res["isError"]:
                self.assertEqual(res["structuredContent"]["error"]["code"], "capstone_missing")
                self.assertEqual(res["structuredContent"]["error"]["details"]["resolved_target"]["kind"], "virtual_address")
            else:
                self.assertEqual(res["structuredContent"]["target"]["kind"], "virtual_address")

        self.assertEqual(server.returncode, 0)
        self.assertEqual(server.stderr_text(), "")

    def test_fallback_version_tool_errors_and_jsonrpc_errors(self) -> None:
        garbage = self.path("garbage.bin")
        pe = self.path("fixture_pe64.exe")
        with MCPProcess(self.env) as server:
            init = server.request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
            self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
            server.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})

            # Expected tool failures come back as results with isError=true.
            res = self.call(server, 2, "triage", {"path": garbage})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "unsupported_format")
            self.assertIn("PE, ELF, and Mach-O", res["content"][0]["text"])

            res = self.call(server, 3, "triage", {"path": self.path("missing.bin")})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "file_not_found")

            res = self.call(server, 4, "triage", {})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "invalid_argument")
            self.assertEqual(res["structuredContent"]["error"]["details"]["missing_argument"], "path")

            res = self.call(server, 5, "triage", {"path": pe, "bogus_argument": 1})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "invalid_argument")
            self.assertEqual(res["structuredContent"]["error"]["details"]["unknown_arguments"], ["bogus_argument"])

            res = self.call(server, 6, "strings", {"path": pe, "encoding": "latin1"})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "invalid_argument")

            res = self.call(server, 7, "scan_yara_lite", {"path": pe, "rules": "rule X { strings: $a = /a*/ condition: any of them }"})
            self.assertTrue(res["isError"])
            self.assertEqual(res["structuredContent"]["error"]["code"], "invalid_argument")

            # Unknown tool is a JSON-RPC Invalid params error, per MCP.
            unknown_tool = server.request({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}})
            self.assertEqual(unknown_tool["id"], 8)
            self.assertEqual(unknown_tool["error"]["code"], -32602)
            self.assertIn("Unknown tool", unknown_tool["error"]["message"])

            # Protocol-level argument errors.
            missing_name = server.request({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"arguments": {}}})
            self.assertEqual(missing_name["error"]["code"], -32602)
            bad_arguments = server.request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "triage", "arguments": []}})
            self.assertEqual(bad_arguments["error"]["code"], -32602)

            # Unknown method.
            missing_method = server.request({"jsonrpc": "2.0", "id": 11, "method": "resources/list"})
            self.assertEqual(missing_method["error"]["code"], -32601)
            self.assertEqual(missing_method["id"], 11)

            # Parse error keeps the server alive.
            server.send_raw(b"{this is not json}\n")
            parse_error = server.read()
            self.assertEqual(parse_error["id"], None)
            self.assertEqual(parse_error["error"]["code"], -32700)

            # Invalid request object.
            server.send({"jsonrpc": "1.0", "id": 12, "method": "ping"})
            invalid = server.read()
            self.assertEqual(invalid["error"]["code"], -32600)

            # Batch with a notification: only the two ping requests get responses.
            batch = [
                {"jsonrpc": "2.0", "id": 100, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 101, "method": "ping"},
            ]
            server.send(batch)
            responses = server.read()
            self.assertIsInstance(responses, list)
            self.assertEqual([r["id"] for r in responses], [100, 101])
            self.assertTrue(all(r["result"] == {} for r in responses))

            # Empty batch -> Invalid Request.
            server.send([])
            empty_batch = server.read()
            self.assertEqual(empty_batch["error"]["code"], -32600)

            # Notification for an unknown tool is ignored (no response, no crash).
            server.notify({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}})
            self.assertEqual(server.request({"jsonrpc": "2.0", "id": 102, "method": "ping"})["id"], 102)

        self.assertEqual(server.returncode, 0)
        self.assertEqual(server.stderr_text(), "")

    def test_initialize_echoes_arbitrary_client_version(self) -> None:
        with MCPProcess(self.env) as server:
            init = server.request(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}}
            )
            self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(init["result"]["serverInfo"]["name"], "binlens-mcp")
        self.assertEqual(server.returncode, 0)


class MCPInProcessTests(MCPTestCase):
    def test_in_process_protocol_edge_cases(self) -> None:
        server = MCPServer()
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertTrue(server.initialized_notification_seen)

        # Fallback protocol version when the client omits it, or params are absent.
        init = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(PROTOCOL_VERSION, "2024-11-05")
        init_bad = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": []})
        self.assertEqual(init_bad["error"]["code"], -32602)
        self.assertEqual(init_bad["id"], 2)

        # Invalid request shapes.
        for bad, expected_id in [
            ("not an object", None),
            ([], None),
            ({"id": 1, "method": "ping"}, 1),
            ({"jsonrpc": "2.0", "id": 1}, 1),
            ({"jsonrpc": "2.0", "id": True, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": ["x"], "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": 1, "method": 5}, 1),
        ]:
            response = server.handle_message(bad)
            self.assertIsNotNone(response)
            self.assertEqual(response["error"]["code"], -32600)
            self.assertEqual(response["id"], expected_id)

        # Parameter validation.
        bad_list = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": []})
        self.assertEqual(bad_list["error"]["code"], -32602)
        bad_call = server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": None})
        self.assertEqual(bad_call["error"]["code"], -32602)
        unknown = server.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope"}})
        self.assertEqual(unknown["error"]["code"], -32602)

        # Notifications with any method are silent.
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "ping"}))
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "made/up"}))

        # initialized sent as a request (unusual but harmless) gets an empty result.
        weird = server.handle_message({"jsonrpc": "2.0", "id": 6, "method": "notifications/initialized"})
        self.assertEqual(weird["result"], {})

        # Batch processing, including one invalid element.
        batch = server.handle_payload(
            [
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                "garbage",
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
            ]
        )
        self.assertEqual([r["id"] for r in batch], [10, None, 11])
        self.assertEqual(batch[1]["error"]["code"], -32600)
        self.assertEqual(len(batch[2]["result"]["tools"]), 9)
        self.assertEqual(server.handle_payload([])["error"]["code"], -32600)
        self.assertIsNone(server.handle_payload([{"jsonrpc": "2.0", "method": "notifications/initialized"}]))

        # process_message convenience wrapper.
        self.assertEqual(process_message({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"], {})

    def test_tool_registry_validation_and_dispatch(self) -> None:
        tools = list_tools()
        self.assertEqual([t["name"] for t in tools], EXPECTED_TOOLS)
        self.assertEqual(set(TOOL_HANDLERS), set(EXPECTED_TOOLS))
        # list_tools returns copies; mutating them cannot corrupt the registry.
        tools[0]["name"] = "mutated"
        self.assertEqual(list_tools()[0]["name"], "triage")

        with self.assertRaises(UnknownToolError):
            call_tool("nope")
        pe = self.path("fixture_pe64.exe")
        with self.assertRaises(Exception) as ctx:
            call_tool("triage", [])
        self.assertEqual(getattr(ctx.exception, "code", None), "invalid_argument")
        with self.assertRaises(Exception) as ctx:
            call_tool("diff", {"a": pe})
        self.assertEqual(getattr(ctx.exception, "code", None), "invalid_argument")
        with self.assertRaises(Exception) as ctx:
            call_tool("triage", {"path": pe, "extra": 1})
        self.assertEqual(getattr(ctx.exception, "code", None), "invalid_argument")
        # Omitting arguments is treated like an empty object -> missing required arg.
        with self.assertRaises(Exception) as ctx:
            call_tool("triage")
        self.assertEqual(getattr(ctx.exception, "code", None), "invalid_argument")
        # Direct dispatch works.
        payload = call_tool("triage", {"path": pe})
        self.assertEqual(payload["format"], "PE")
        payload = call_tool("strings", {"path": pe, "min_len": 10, "encoding": "ascii"})
        self.assertIn("FixtureEntry", {s["value"] for s in payload["strings"]})

    def test_serve_loop_with_in_memory_streams(self) -> None:
        server = MCPServer()
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode(),
            b"",
            b"   ",
            b"{broken json",
            b"\xff\xfe",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode(),
        ]
        stdin = io.BytesIO(b"\n".join(lines) + b"\n")
        stdout = io.BytesIO()
        rc = server.serve(stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)
        out_lines = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines()]
        self.assertEqual(len(out_lines), 4)
        self.assertEqual(out_lines[0]["id"], 1)
        self.assertEqual(out_lines[0]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(out_lines[1]["error"]["code"], -32700)
        self.assertEqual(out_lines[2]["error"]["code"], -32700)  # invalid UTF-8
        self.assertEqual(out_lines[3], {"jsonrpc": "2.0", "id": 2, "result": {}})


if __name__ == "__main__":
    unittest.main()
