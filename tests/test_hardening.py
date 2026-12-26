"""Regression tests for the T04-3 adversarial QA findings (F1-F10).

Covers regex safety (ReDoS/backrefs/oversized patterns), malformed JSON-RPC
hardening, NUL/surrogate paths, PE import amplification, overlapping-section
entropy budgets, Mach-O symbol/load-command caps, strings/IOC value caps, and
YARA-lite parser bombs. All binary bombs are synthesized in-test.
"""

from __future__ import annotations

import contextlib
import io
import json
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import ROOT, FixtureTestCase  # noqa: E402

from binlens_mcp.analysis import entropy_map, extract_strings, ioc_extract, triage  # noqa: E402
from binlens_mcp.errors import BinaryFormatError, FileAccessError, InvalidArgument  # noqa: E402
from binlens_mcp.formats import parse_binary  # noqa: E402
from binlens_mcp.mcp_tools import call_tool  # noqa: E402
from binlens_mcp.parsers import pe as pe_module  # noqa: E402
from binlens_mcp.regex_safety import RegexSafetyError, compile_safe_regex  # noqa: E402
from binlens_mcp.server import MCPServer, _valid_id  # noqa: E402
from binlens_mcp.util import EntropyBudget, open_binary  # noqa: E402
from binlens_mcp.yara_lite import scan_yara_lite  # noqa: E402
from unittest import mock  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic amplification bombs (self-contained, no external fixtures)
# ---------------------------------------------------------------------------


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _make_pe64(
    image: bytearray,
    sections: list[tuple[bytes, int, int, int, int, int]],
    dirs: list[tuple[int, int]] | None = None,
    entry_rva: int = 0x1000,
    size_of_image: int | None = None,
    size_of_headers: int = 0x200,
) -> bytes:
    dirs = dirs or []
    optional_size = 240
    if size_of_image is None:
        top = max(
            (vaddr + _align(max(vsize, 1), 0x1000) for _, vsize, vaddr, _, _, _ in sections),
            default=0x1000,
        )
        size_of_image = max(top, 0x1000)
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header += b"PE\x00\x00"
    header += struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, optional_size, 0x22)
    code_size = sum(raw_size for _, _, _, raw_size, _, _ in sections)
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, code_size, code_size, 0, entry_rva, 0x1000, 0x140000000,
        0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers, 0,
        3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    dir_bytes = bytearray(optional_size - 112)
    for i, (rva, size) in enumerate(dirs[: len(dir_bytes) // 8]):
        struct.pack_into("<II", dir_bytes, i * 8, rva, size)
    opt += bytes(dir_bytes)
    header += opt
    for name, vsize, vaddr, raw_size, raw_ptr, chars in sections:
        header += struct.pack(
            "<8sIIIIIIHHI",
            (name or b"")[:8].ljust(8, b"\x00"), vsize, vaddr, raw_size, raw_ptr, 0, 0, 0, 0, chars,
        )
    start = 0x188 + 40 * len(sections)
    if start > len(image):
        image.extend(b"\x00" * (start - len(image)))
    image[0:start] = header[:start]
    return bytes(image)


def _pe_import_bomb(n_descriptors: int, n_thunks: int) -> bytes:
    desc_table_size = (n_descriptors + 1) * 20
    dll_rva = 0x1000 + _align(desc_table_size, 8)
    dll = b"KERNEL32.dll\x00"
    thunk_rva = 0x1000 + _align(dll_rva - 0x1000 + len(dll), 8)
    thunk_off = thunk_rva - 0x1000
    descs = bytearray()
    for _ in range(n_descriptors):
        descs += struct.pack("<IIIII", thunk_rva, 0, 0, dll_rva, thunk_rva)
    descs += b"\x00" * 20
    content = bytearray(descs)
    content.extend(b"\x00" * (dll_rva - 0x1000 - len(content)))
    content.extend(dll)
    content.extend(b"\x00" * (thunk_off - len(content)))
    content.extend(struct.pack("<Q", 0x8000000000000001) * n_thunks)
    content.extend(b"\x00" * 8)
    raw_size = _align(len(content), 0x200)
    raw_off = 0x200
    image = bytearray(raw_off + raw_size)
    image[raw_off : raw_off + len(content)] = content
    return _make_pe64(
        image,
        [(b".rdata", len(content), 0x1000, raw_size, raw_off, 0x40000040)],
        dirs=[(0, 0), (0x1000, desc_table_size)],
        size_of_image=0x1000 + _align(len(content), 0x1000),
    )


def _pe_overlap_sections(n_sections: int, data_len: int) -> bytes:
    raw_off = _align(0x188 + 40 * n_sections, 0x200)
    image = bytearray(raw_off + data_len)
    pattern = bytes((i * 31 + 7) % 256 for i in range(min(data_len, 4096)))
    image[raw_off : raw_off + data_len] = (pattern * (data_len // len(pattern) + 1))[:data_len]
    sections = [
        (b".bomb", data_len, 0x1000 + i * 0x1000, data_len, raw_off, 0x40000040)
        for i in range(n_sections)
    ]
    return _make_pe64(image, sections, dirs=[], entry_rva=0x1000, size_of_headers=raw_off)


def _elf64_overlap_sections(n_sections: int, data_len: int, shift_offsets: bool = False) -> bytes:
    data_off = 0x100
    data_span = data_len + (n_sections if shift_offsets else 0)
    shoff = _align(data_off + data_span, 8)
    final = shoff + n_sections * 64
    image = bytearray(final)
    ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    image[0:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x400000 + data_off, 0, shoff, 0, 64, 56, 0, 64, n_sections, 0
    )
    pattern = bytes((i * 37 + 11) % 256 for i in range(4096))
    image[data_off : data_off + data_span] = (pattern * (data_span // len(pattern) + 1))[:data_span]
    for i in range(n_sections):
        off = data_off + (i if shift_offsets else 0)
        sh = struct.pack("<IIQQQQIIQQ", 0, 1, 0, 0x400000 + off, off, data_len, 0, 0, 1, 0)
        image[shoff + i * 64 : shoff + (i + 1) * 64] = sh
    return bytes(image)


def _macho64_overlap_sections(n_sections: int, data_len: int) -> bytes:
    cmdsize = 72 + 80 * n_sections
    data_off = _align(32 + cmdsize, 16)
    final = data_off + data_len
    image = bytearray(final)
    image[0:32] = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, cmdsize, 0, 0)
    seg = struct.pack(
        "<II16sQQQQiiII", 0x19, cmdsize, b"__DATA".ljust(16, b"\x00"),
        0x100000000, data_len, data_off, data_len, 7, 7, n_sections, 0,
    )
    image[32 : 32 + 72] = seg
    sect = struct.pack(
        "<16s16sQQIIIIIIII", b"__data".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"),
        0x100000000 + data_off, data_len, data_off, 0, 0, 0, 0, 0, 0, 0,
    )
    for i in range(n_sections):
        off = 32 + 72 + i * 80
        image[off : off + 80] = sect
    pattern = bytes((i * 29 + 3) % 256 for i in range(256))
    image[data_off:final] = (pattern * (data_len // 256 + 1))[:data_len]
    return bytes(image)


def _macho64_repeated_symtab(n_commands: int, nsyms: int, imports: bool = False) -> bytes:
    cmdsize = n_commands * 24
    symoff = _align(32 + cmdsize, 8)
    stroff = symoff + nsyms * 16
    strtab = b"\x00A\x00" if imports else b"\x00"
    final = stroff + len(strtab)
    image = bytearray(final)
    image[0:32] = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, n_commands, cmdsize, 0, 0)
    if imports:
        symbol = struct.pack("<IBBHQ", 1, 0x01, 0, 0, 0)
    else:
        symbol = struct.pack("<IBBHQ", 0, 0x00, 0, 0, 0)
    image[symoff:stroff] = symbol * nsyms
    image[stroff:final] = strtab
    cmd = struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, stroff, len(strtab))
    for i in range(n_commands):
        image[32 + i * 24 : 32 + (i + 1) * 24] = cmd
    return bytes(image)


def _macho64_tiny_commands(n_commands: int) -> bytes:
    cmdsize = n_commands * 8
    image = bytearray(32 + cmdsize)
    image[0:32] = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, n_commands, cmdsize, 0, 0)
    for i in range(n_commands):
        struct.pack_into("<II", image, 32 + i * 8, 0x40000000 + i, 8)
    return bytes(image)


# ---------------------------------------------------------------------------
# F1 / F10: regex safety
# ---------------------------------------------------------------------------


class RegexSafetyTests(FixtureTestCase):
    UNSAFE_PATTERNS = [
        "(a+)+$",
        "^(a+)+$",
        "(a*)*$",
        "(a+)*",
        "(?:a+){2}",
        "(a|aa)+$",
        "(?:foo|bar)+$",
        "a+a+$",
        ".*.*$",
        r"\w+\w+$",
        r"(a)\1",
        r"(?P<x>a)(?P=x)",
        "a{99999999999999999999}",
        "(a+){,}$",
        "(?:a|aa){,}$",
        "(?:a+){,2}",
        "a{,999999}",
        "(?:a+){,100000}",
        "(" * 1000 + "a" + ")" * 1000,
        "a" * 3000,
    ]

    def test_unsafe_regex_rejected_in_filter_and_yara(self) -> None:
        pe = self.path("fixture_pe64.exe")
        with tempfile.TemporaryDirectory() as tmp:
            blob = Path(tmp) / "redos.bin"
            blob.write_bytes(b"a" * 31 + b"!")
            for pattern in self.UNSAFE_PATTERNS:
                with self.subTest(pattern=pattern[:40]):
                    start = time.perf_counter()
                    with self.assertRaises(InvalidArgument) as ctx:
                        extract_strings(pe, min_len=1, encoding="ascii", filter=pattern)
                    self.assertEqual(ctx.exception.code, "invalid_argument")
                    with self.assertRaises(InvalidArgument):
                        call_tool("strings", {"path": pe, "filter": pattern})
                    with self.assertRaises(InvalidArgument) as ctx:
                        scan_yara_lite(
                            str(blob),
                            [{"name": "R", "strings": {"$r": {"type": "regex", "regex": pattern}}}],
                        )
                    self.assertEqual(ctx.exception.code, "invalid_argument")
                    if pattern == "(a+)+$":
                        with self.assertRaises(InvalidArgument):
                            scan_yara_lite(str(blob), "rule R { strings: $r = /(a+)+$/ condition: any of them }")
                    self.assertLess(time.perf_counter() - start, 0.5)

    def test_mcp_tool_errors_are_structured_for_unsafe_regex(self) -> None:
        pe = self.path("fixture_pe64.exe")
        server = MCPServer()
        for rid, (name, args) in enumerate(
            [
                ("strings", {"path": pe, "filter": "^(a+)+$"}),
                (
                    "scan_yara_lite",
                    {
                        "path": pe,
                        "rules": [{"name": "R", "strings": {"$r": {"type": "regex", "regex": "(a+)+$"}}}],
                    },
                ),
            ],
            start=1,
        ):
            response = server.handle_message(
                {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": args}}
            )
            self.assertNotIn("error", response)
            result = response["result"]
            self.assertTrue(result["isError"])
            self.assertEqual(result["structuredContent"]["error"]["code"], "invalid_argument")

    def test_safe_patterns_and_all_bundled_rule_packs_still_compile(self) -> None:
        for pattern in (
            r"Exit[A-Za-z]+",
            r"KERNEL32\.dll",
            r"(?i)User-Agent\s*:\s*[\x20-\x7e]{3,120}",
            r"(?:foo|bar)?",
            r"(?P<x>abc)+",
            r"\(a\+\)\+",
            r"a{2,5}?",
            r"(?:ab){2,3}",
            r"a{,5}",
            r"(?:ab){,3}",
            r"(?i)x{0,12}",
            r"foo.*bar.*baz",
            r"(?i)(?<![A-Za-z0-9])_readme\.txt\b",
        ):
            compile_safe_regex(pattern)
        packs = sorted((ROOT / "rules").glob("*.json"))
        self.assertGreaterEqual(len(packs), 5)
        total = 0
        for pack in packs:
            data = json.loads(pack.read_text(encoding="utf-8"))
            for rule in data["rules"]:
                if rule["type"] == "regex":
                    compile_safe_regex(rule["pattern"])
                    total += 1
        self.assertGreaterEqual(total, 30)

        pe = self.path("fixture_pe64.exe")
        safe = extract_strings(pe, min_len=4, encoding="ascii", filter=r"KERNEL|Fixture")
        self.assertTrue({"KERNEL32.dll", "FixtureEntry"} <= {s["value"] for s in safe["strings"]})
        yara = scan_yara_lite(pe, [{"name": "R", "regex": r"Exit[A-Za-z]+"}])
        self.assertTrue(yara["rules"][0]["matched"])

    def test_regex_compile_errors_never_leak(self) -> None:
        for pattern in ("[", "(", "a{2,1}", "a**", "*", r"\1"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(RegexSafetyError):
                    compile_safe_regex(pattern)


# ---------------------------------------------------------------------------
# F5: YARA-lite parser bombs
# ---------------------------------------------------------------------------


class YaraParserHardeningTests(FixtureTestCase):
    def test_parser_bombs_return_invalid_argument(self) -> None:
        pe = self.path("fixture_pe64.exe")
        nested_list: object = {"name": "R", "strings": {"$a": "x"}}
        for _ in range(400):
            nested_list = [nested_list]
        bombs: list[tuple[str, object]] = [
            ("cond_huge_int", [{"name": "R", "strings": {"$a": "x"}, "condition": "9" * 5000 + " of them"}]),
            ("cond_deep_parens", [{"name": "R", "strings": {"$a": "x"}, "condition": "(" * 1500 + "$a" + ")" * 1500}]),
            ("cond_deep_not", [{"name": "R", "strings": {"$a": "x"}, "condition": "not " * 2000 + "$a"}]),
            ("cond_unicode_e_acute", [{"name": "R", "strings": {"$a": "x"}, "condition": "\u00e9"}]),
            ("cond_unicode_superscript", [{"name": "R", "strings": {"$a": "x"}, "condition": "\u00b2 of them"}]),
            ("cond_unicode_fullwidth", [{"name": "R", "strings": {"$a": "x"}, "condition": "\uff21"}]),
            ("cond_unicode_ref", [{"name": "R", "strings": {"$a": "x"}, "condition": "\u03c0 and $a"}]),
            ("regex_nested_groups", [{"name": "R", "strings": {"$r": {"type": "regex", "regex": "(" * 1000 + "a" + ")" * 1000}}}]),
            ("regex_repeat_overflow", [{"name": "R", "strings": {"$r": {"type": "regex", "regex": "a{99999999999999999999}"}}}]),
            ("dsl_huge_int_cond", 'rule R { strings: $a = "hello" condition: ' + "9" * 5000 + " of them }"),
            ("dsl_huge_int_meta", "rule R { meta: n = " + "9" * 5000 + ' strings: $a = "x" condition: any of them }'),
            ("dsl_unicode_cond", 'rule R { strings: $a = "hello" condition: \u00e9 }'),
            ("dsl_nested_regex", "rule R { strings: $r = /" + "(" * 1000 + "a" + ")" * 1000 + "/ condition: any of them }"),
            ("rules_json_huge_int", '{"name":"R","x":' + "9" * 5000 + "}"),
            ("rules_json_deep_array", "[" * 5000 + "]" * 5000),
            ("rules_deep_list_nested", nested_list),
        ]
        for label, rules in bombs:
            with self.subTest(label=label):
                with self.assertRaises(InvalidArgument) as ctx:
                    call_tool("scan_yara_lite", {"path": pe, "rules": rules})
                self.assertEqual(ctx.exception.code, "invalid_argument")
                # Through the server, these are tool errors, never -32603.
                response = MCPServer().handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "scan_yara_lite", "arguments": {"path": pe, "rules": rules}},
                    }
                )
                self.assertNotIn("error", response)
                self.assertTrue(response["result"]["isError"])
                self.assertEqual(response["result"]["structuredContent"]["error"]["code"], "invalid_argument")

    def test_long_flat_condition_remains_bounded_and_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "hello.bin"
            sample.write_bytes(b"hello")
            condition = "$a and " * 16000 + "$a"
            start = time.perf_counter()
            result = scan_yara_lite(
                str(sample), [{"name": "R", "strings": {"$a": "hello"}, "condition": condition}]
            )
            self.assertEqual(result["matched_rule_count"], 1)
            self.assertLess(time.perf_counter() - start, 5.0)


# ---------------------------------------------------------------------------
# F6/F7/F2: paths and MCP transport hardening
# ---------------------------------------------------------------------------


class PathAndServerHardeningTests(FixtureTestCase):
    def test_nul_in_path_is_structured_for_every_tool(self) -> None:
        good = self.path("fixture_pe64.exe")
        bad = "a" + chr(0) + "b"
        calls = [
            ("triage", {"path": bad}),
            ("strings", {"path": bad}),
            ("imports", {"path": bad}),
            ("entropy_map", {"path": bad}),
            ("hexdump", {"path": bad}),
            ("disasm", {"path": bad}),
            ("ioc_extract", {"path": bad}),
            ("diff", {"a": bad, "b": good}),
            ("diff", {"a": good, "b": bad}),
            ("scan_yara_lite", {"path": bad, "rules": 'rule R { strings: $a = "x" condition: any of them }'}),
        ]
        for name, arguments in calls:
            with self.subTest(tool=name, arguments=list(arguments)):
                with self.assertRaises(InvalidArgument) as ctx:
                    call_tool(name, arguments)
                self.assertEqual(ctx.exception.code, "invalid_argument")
                self.assertIn("NUL", ctx.exception.message)
        with self.assertRaises(FileAccessError) as ctx:
            open_binary(bad)
        self.assertEqual(ctx.exception.code, "invalid_path")

    def test_mcp_survives_malformed_jsonrpc_lines_with_strict_json(self) -> None:
        good = self.path("fixture_pe64.exe")
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        surrogate_escape = "\\ud800"
        lines = [
            b"9" * 5000,
            ping,
            b'{"jsonrpc":"2.0","id":' + b"9" * 5000 + b',"method":"ping"}',
            b'{"jsonrpc":"2.0","id":3,"method":"ping","params":' + b"[" * 5000 + b"]" * 5000 + b"}",
            b'{"a":' * 5000 + b"1" + b"}" * 5000,
            ('{"jsonrpc":"2.0","id":"' + surrogate_escape + '","method":"ping"}').encode("ascii"),
            (
                '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"triage","arguments":{"path":"'
                + surrogate_escape
                + '"}}}'
            ).encode("ascii"),
            (
                '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"triage","arguments":{"path":"a\\u0000b"}}}'
            ).encode("ascii"),
            (
                '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"triage","arguments":{"path":"'
                + good.replace("\\", "\\\\")
                + '","'
                + surrogate_escape
                + '":1}}}'
            ).encode("ascii"),
            b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
            b'{"jsonrpc":"2.0","id":Infinity,"method":"ping"}',
            b'{"jsonrpc":"2.0","id":-Infinity,"method":"ping"}',
            b'{"jsonrpc":"2.0","id":1e999,"method":"ping"}',
            b'{"jsonrpc":"2.0","id":2,"method":"ping"}',
        ]
        raw = b"\n".join(lines) + b"\n"
        stdin = io.BytesIO(raw)
        stdout = io.BytesIO()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = MCPServer().serve(stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)
        self.assertNotIn("Traceback", stderr.getvalue())
        out_text = stdout.getvalue().decode("utf-8")
        self.assertNotIn(b"\x00", stdout.getvalue())
        strict = []
        for line in out_text.splitlines():
            obj = json.loads(line, parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)))
            strict.append(obj)
        self.assertEqual(len(strict), 14)
        # huge int bare -> parse error, then ping(1) succeeds.
        self.assertEqual(strict[0]["error"]["code"], -32700)
        self.assertIsNone(strict[0]["id"])
        self.assertEqual(strict[1], {"jsonrpc": "2.0", "id": 1, "result": {}})
        # huge int in id, deep array, deep object -> parse errors.
        for idx in (2, 3, 4):
            self.assertEqual(strict[idx]["error"]["code"], -32700)
            self.assertIsNone(strict[idx]["id"])
        # lone surrogate in id is echoed as an ASCII JSON escape and remains valid JSON.
        self.assertEqual(strict[5]["id"], "\ud800")
        self.assertIn("result", strict[5])
        # lone surrogate path / NUL path / lone surrogate arg key -> structured tool errors.
        for idx, expected_code in ((6, None), (7, "invalid_argument"), (8, "invalid_argument")):
            result = strict[idx]["result"]
            self.assertTrue(result["isError"])
            err = result["structuredContent"]["error"]
            if expected_code is not None:
                self.assertEqual(err["code"], expected_code)
            else:
                self.assertIn(err["code"], ("file_not_found", "invalid_path", "invalid_argument"))
        # NaN / Infinity / -Infinity ids are rejected as non-standard JSON; 1e999 is a bad id.
        for idx in (9, 10, 11):
            self.assertEqual(strict[idx]["error"]["code"], -32700)
            self.assertIsNone(strict[idx]["id"])
        self.assertEqual(strict[12]["error"]["code"], -32600)
        self.assertIsNone(strict[12]["id"])
        self.assertEqual(strict[13], {"jsonrpc": "2.0", "id": 2, "result": {}})
        # No non-standard JSON constants appear as raw tokens in output.
        for token in (":NaN", ":Infinity", ":-Infinity"):
            self.assertNotIn(token, out_text)

    def test_valid_id_requires_finite_number(self) -> None:
        self.assertTrue(_valid_id(None))
        self.assertTrue(_valid_id("abc"))
        self.assertTrue(_valid_id(0))
        self.assertTrue(_valid_id(1.5))
        self.assertFalse(_valid_id(True))
        self.assertFalse(_valid_id(float("nan")))
        self.assertFalse(_valid_id(float("inf")))
        self.assertFalse(_valid_id(float("-inf")))
        self.assertFalse(_valid_id([]))
        self.assertFalse(_valid_id({}))


# ---------------------------------------------------------------------------
# F3/F4/F8/F9: amplification, entropy, symbol, large-input bounds
# ---------------------------------------------------------------------------


class ParserAmplificationHardeningTests(FixtureTestCase):
    def test_pe_import_bomb_is_rejected_quickly(self) -> None:
        bomb = _pe_import_bomb(16, 8191)
        start = time.perf_counter()
        with self.assertRaises(BinaryFormatError) as ctx:
            parse_binary(bomb)
        self.assertEqual(ctx.exception.code, "import_limit_exceeded")
        self.assertLess(time.perf_counter() - start, 1.0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "import-bomb.exe"
            path.write_bytes(bomb)
            start = time.perf_counter()
            with self.assertRaises(BinaryFormatError) as ctx:
                triage(str(path))
            self.assertEqual(ctx.exception.code, "import_limit_exceeded")
            with self.assertRaises(BinaryFormatError):
                call_tool("imports", {"path": str(path)})
            self.assertLess(time.perf_counter() - start, 1.0)

    def test_overlapping_sections_are_fast_across_formats(self) -> None:
        cases = [
            ("pe", _pe_overlap_sections(300, 65536), 300),
            ("elf", _elf64_overlap_sections(300, 65536), 300),
            ("macho", _macho64_overlap_sections(300, 65536), 300),
        ]
        for label, data, expected_sections in cases:
            with self.subTest(format=label):
                start = time.perf_counter()
                parsed = parse_binary(data)
                elapsed = time.perf_counter() - start
                self.assertEqual(len(parsed["sections"]), expected_sections)
                self.assertLess(elapsed, 2.0)
                self.assertTrue(all("entropy" in sec for sec in parsed["sections"]))

    def test_entropy_budget_marks_sampled_and_skipped_entries(self) -> None:
        # Distinct overlapping section ranges exceed the 16 MiB per-file budget.
        parsed = parse_binary(_elf64_overlap_sections(400, 65536, shift_offsets=True))
        self.assertEqual(len(parsed["sections"]), 400)
        self.assertTrue(parsed["entropy_limited"])
        self.assertTrue(any(sec.get("entropy_skipped") for sec in parsed["sections"]))
        # Direct budget semantics: cache hit costs no extra budget; exhaustion skips.
        budget = EntropyBudget(16)
        data = bytes(range(16))
        first, sampled, skipped = budget.entropy(data, 0, 10)
        self.assertFalse(sampled or skipped)
        cached, sampled, skipped = budget.entropy(data, 0, 10)
        self.assertEqual(cached, first)
        self.assertFalse(sampled or skipped)
        _, sampled, skipped = budget.entropy(data, 0, 8)
        self.assertTrue(sampled)
        self.assertFalse(skipped)
        value, sampled, skipped = budget.entropy(data, 0, 4)
        self.assertEqual(value, 0.0)
        self.assertFalse(sampled)
        self.assertTrue(skipped)
        # PE parser uses the same budget flags.
        with mock.patch.object(pe_module, "DEFAULT_ENTROPY_BUDGET_BYTES", 128):
            pe_parsed = pe_module.parse_pe((self.fx / "fixture_pe64.exe").read_bytes())
        self.assertTrue(pe_parsed["entropy_limited"])
        self.assertTrue(pe_parsed["sections"][0].get("entropy_sampled"))
        self.assertTrue(pe_parsed["sections"][1].get("entropy_skipped"))
        self.assertTrue(pe_parsed["sections"][2].get("entropy_skipped"))

    def test_macho_symbol_and_load_command_caps(self) -> None:
        data = _macho64_repeated_symtab(20, 20000, imports=True)
        start = time.perf_counter()
        parsed = parse_binary(data)
        self.assertLess(time.perf_counter() - start, 2.0)
        sy = parsed["symbols"]
        self.assertTrue(sy["truncated"])
        self.assertTrue(sy["imports_truncated"])
        self.assertEqual(sy["declared_total"], 400_000)
        self.assertLessEqual(sy["total"], 200_000)
        self.assertLessEqual(len(sy["imports"]), 5000)
        self.assertLessEqual(len(parsed["load_commands"]), 128)

        tiny = _macho64_tiny_commands(5000)
        parsed_tiny = parse_binary(tiny)
        self.assertEqual(len(parsed_tiny["load_commands"]), 128)
        self.assertTrue(parsed_tiny["load_commands_truncated"])
        self.assertLessEqual(len(parsed_tiny["load_command_counts"]), 64)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tiny-cmds.macho"
            path.write_bytes(tiny)
            start = time.perf_counter()
            result = triage(str(path))
            self.assertLess(time.perf_counter() - start, 2.0)
            self.assertEqual(result["format"], "Mach-O")
            self.assertEqual(len(result["load_commands"]), 128)
            self.assertTrue(result["load_commands_truncated"])

    def test_large_strings_ioc_and_entropy_inputs_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big_a = Path(tmp) / "A-2mb.bin"
            big_a.write_bytes(b"A" * 2_000_000)
            start = time.perf_counter()
            strings = extract_strings(str(big_a), min_len=4, encoding="both")
            self.assertLess(time.perf_counter() - start, 2.0)
            self.assertEqual(strings["count"], 1)
            self.assertEqual(len(strings["strings"][0]["value"]), 4096)
            self.assertEqual(strings["strings"][0]["length"], 2_000_000)
            self.assertTrue(strings["strings"][0]["value_truncated"])
            self.assertEqual(strings["value_limit"], 4096)
            start = time.perf_counter()
            iocs = ioc_extract(str(big_a))
            self.assertLess(time.perf_counter() - start, 2.0)
            self.assertEqual(iocs["total_unique"], 0)
            self.assertFalse(iocs["truncated"])

            zeros = Path(tmp) / "zeros-2mb.bin"
            with open(zeros, "wb") as fh:
                fh.truncate(2_000_000)
            start = time.perf_counter()
            empty_strings = extract_strings(str(zeros))
            self.assertLess(time.perf_counter() - start, 2.0)
            self.assertEqual(empty_strings["count"], 0)
            self.assertEqual(ioc_extract(str(zeros))["total_unique"], 0)
            with self.assertRaises(InvalidArgument):
                entropy_map(str(zeros), 1)

            # Candidate-budget caps on string scanning.
            many = Path(tmp) / "many-strings.bin"
            many.write_bytes((b"aaaa" + bytes([0])) * 100_050)
            start = time.perf_counter()
            capped = extract_strings(str(many), min_len=4, encoding="ascii", filter="^zzzz$")
            self.assertLess(time.perf_counter() - start, 2.0)
            self.assertTrue(capped["truncated"])
            self.assertEqual(capped["count"], 0)
            start = time.perf_counter()
            capped_iocs = ioc_extract(str(many))
            self.assertLess(time.perf_counter() - start, 3.0)
            self.assertTrue(capped_iocs["truncated"])


if __name__ == "__main__":
    unittest.main()
