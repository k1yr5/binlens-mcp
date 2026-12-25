"""MCP stdio server: newline-delimited JSON-RPC 2.0 over stdin/stdout.

Implements the MCP ``initialize`` handshake, ``notifications/initialized``,
``ping``, ``tools/list``, and ``tools/call``. The server echoes the client's
requested protocol version when one is supplied and otherwise falls back to
``2024-11-05``. Protocol messages go to stdout; diagnostics go to stderr.
"""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any, BinaryIO, TextIO

from . import __version__
from .errors import BinLensError
from .mcp_tools import TOOL_HANDLERS, UnknownToolError, call_tool, list_tools

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "binlens-mcp"
SERVER_INSTRUCTIONS = (
    "binlens-mcp gives coding agents static binary triage for PE, ELF, and Mach-O files. "
    "Start with triage(path), then use strings, imports, entropy_map, ioc_extract, diff, "
    "hexdump, scan_yara_lite, and (with optional capstone) disasm as needed. "
    "All tools return structured JSON; expected failures are returned as tool results with isError=true."
)


def _error_response(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _result_response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _valid_id(value: Any) -> bool:
    return value is None or isinstance(value, str) or (isinstance(value, (int, float)) and not isinstance(value, bool))


class MCPServer:
    """Stateless-ish MCP request handler plus a blocking stdio loop."""

    def __init__(self) -> None:
        self.initialized = False
        self.initialized_notification_seen = False
        self.client_protocol_version: str | None = None

    # -- protocol methods --------------------------------------------------

    def _initialize(self, params: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None, _error_response(None, -32602, "Invalid params: initialize expects an object")
        requested = params.get("protocolVersion")
        version = requested if isinstance(requested, str) and requested else PROTOCOL_VERSION
        self.initialized = True
        self.client_protocol_version = version
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
            "instructions": SERVER_INSTRUCTIONS,
        }
        return result, None

    def _call_tool_result(self, request_id: Any, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            return _error_response(request_id, -32602, "Invalid params: tools/call expects an object")
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _error_response(request_id, -32602, "Invalid params: 'name' must be a non-empty string")
        if name not in TOOL_HANDLERS:
            return _error_response(request_id, -32602, f"Unknown tool: {name}", data={"tool": name})
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _error_response(request_id, -32602, "Invalid params: 'arguments' must be an object")
        try:
            payload = call_tool(name, arguments)
        except UnknownToolError as exc:
            return _error_response(request_id, -32602, exc.message, data=exc.to_dict())
        except BinLensError as exc:
            error_payload = {"error": exc.to_dict()}
            return _result_response(
                request_id,
                {
                    "content": [{"type": "text", "text": json.dumps(error_payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": error_payload,
                    "isError": True,
                },
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            traceback.print_exc(file=sys.stderr)
            return _error_response(
                request_id,
                -32603,
                f"Internal error while executing tool '{name}'",
                data={"detail": str(exc)},
            )
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        return _result_response(
            request_id,
            {
                "content": [{"type": "text", "text": text}],
                "structuredContent": payload,
                "isError": False,
            },
        )

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Handle one decoded JSON-RPC message; return a response or None for notifications."""

        if not isinstance(message, dict):
            return _error_response(None, -32600, "Invalid Request: expected a JSON object")
        has_id = "id" in message
        request_id = message.get("id")
        if has_id and not _valid_id(request_id):
            return _error_response(None, -32600, "Invalid Request: 'id' must be a string, number, or null")
        if message.get("jsonrpc") != "2.0":
            return _error_response(request_id if has_id else None, -32600, "Invalid Request: jsonrpc must be '2.0'")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _error_response(request_id if has_id else None, -32600, "Invalid Request: missing method")

        # Notifications never receive a response.
        if not has_id:
            if method == "notifications/initialized":
                self.initialized_notification_seen = True
            return None

        params = message.get("params")

        if method == "initialize":
            result, error = self._initialize(params)
            if error is not None:
                error["id"] = request_id
                return error
            assert result is not None
            return _result_response(request_id, result)

        if method == "notifications/initialized":
            self.initialized_notification_seen = True
            return _result_response(request_id, {})

        if method == "ping":
            return _result_response(request_id, {})

        if method == "tools/list":
            if params is not None and not isinstance(params, dict):
                return _error_response(request_id, -32602, "Invalid params: tools/list expects an object or no params")
            return _result_response(request_id, {"tools": list_tools()})

        if method == "tools/call":
            return self._call_tool_result(request_id, params)

        return _error_response(request_id, -32601, f"Method not found: {method}")

    def handle_payload(self, payload: Any) -> Any:
        """Handle a decoded JSON value (single request, notification, or batch)."""

        if isinstance(payload, list):
            if not payload:
                return _error_response(None, -32600, "Invalid Request: empty batch")
            responses: list[dict[str, Any]] = []
            for item in payload:
                response = self.handle_message(item)
                if response is not None:
                    responses.append(response)
            return responses if responses else None
        return self.handle_message(payload)

    # -- stdio transport ---------------------------------------------------

    @staticmethod
    def _write(out: BinaryIO | TextIO, response: Any) -> None:
        text = json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            out.write(text.encode("utf-8"))  # type: ignore[arg-type]
        except TypeError:
            out.write(text)  # type: ignore[arg-type]
        out.flush()  # type: ignore[union-attr]

    def serve(self, stdin: BinaryIO | TextIO | None = None, stdout: BinaryIO | TextIO | None = None) -> int:
        """Read newline-delimited JSON-RPC messages until EOF."""

        in_stream: Any = stdin if stdin is not None else sys.stdin.buffer
        out_stream: Any = stdout if stdout is not None else sys.stdout.buffer
        try:
            for raw_line in in_stream:
                if isinstance(raw_line, (bytes, bytearray)):
                    stripped = bytes(raw_line).strip()
                else:
                    stripped = raw_line.strip()
                if not stripped:
                    continue
                if isinstance(stripped, (bytes, bytearray)):
                    try:
                        text = bytes(stripped).decode("utf-8")
                    except UnicodeDecodeError as exc:
                        self._write(out_stream, _error_response(None, -32700, f"Parse error: invalid UTF-8 ({exc.reason})"))
                        continue
                else:
                    text = stripped
                try:
                    payload = json.loads(text)
                except json.JSONDecodeError as exc:
                    self._write(
                        out_stream,
                        _error_response(
                            None,
                            -32700,
                            f"Parse error: {exc.msg}",
                            data={"line": exc.lineno, "column": exc.colno, "pos": exc.pos},
                        ),
                    )
                    continue
                try:
                    response = self.handle_payload(payload)
                except Exception as exc:  # pragma: no cover - defensive boundary
                    traceback.print_exc(file=sys.stderr)
                    response = _error_response(None, -32603, "Internal error", data={"detail": str(exc)})
                if response is not None:
                    try:
                        self._write(out_stream, response)
                    except (BrokenPipeError, ConnectionResetError):
                        return 0
        except KeyboardInterrupt:
            return 0
        except (BrokenPipeError, ConnectionResetError):
            return 0
        return 0


def serve_stdio() -> int:
    """Entry point used by the CLI."""

    return MCPServer().serve()


def process_message(message: Any) -> dict[str, Any] | None:
    """Convenience wrapper used by tests and embedding code."""

    return MCPServer().handle_message(message)
