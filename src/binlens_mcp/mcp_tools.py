"""MCP tool schemas and dispatch for binlens-mcp."""

from __future__ import annotations

from typing import Any, Callable

from .analysis import (
    diff_binaries,
    disasm,
    entropy_map,
    extract_strings,
    get_imports,
    hexdump,
    ioc_extract,
    triage,
)
from .errors import BinLensError, InvalidArgument
from .yara_lite import scan_yara_lite


class UnknownToolError(BinLensError):
    code = "unknown_tool"


def _path_property(description: str = "Path to a local binary file (PE, ELF, or Mach-O).") -> dict[str, Any]:
    return {"type": "string", "description": description}


def _object_schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


_PATTERN_SPEC_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string", "description": "Optional pattern identifier when the pattern is inside the mapping form; e.g. '$a'."},
        "type": {"type": "string", "enum": ["string", "regex"], "default": "string"},
        "value": {"type": "string", "description": "Literal text or Python regex (without delimiters)."},
        "pattern": {"type": "string", "description": "Alias for 'value'."},
        "regex": {"type": "string", "description": "Alias for value when type is 'regex'."},
        "nocase": {"type": "boolean", "default": False},
        "ascii": {"type": "boolean", "default": True, "description": "String patterns: search raw ASCII/UTF-8 bytes."},
        "wide": {"type": "boolean", "default": False, "description": "String patterns: also search UTF-16LE bytes."},
        "multiline": {"type": "boolean", "default": False, "description": "Regex patterns only."},
        "dotall": {"type": "boolean", "default": False, "description": "Regex patterns only."},
    },
    "additionalProperties": False,
}

_PATTERN_SCHEMA = {
    "type": "object",
    "properties": {**_PATTERN_SPEC_SCHEMA["properties"], "id": {"type": "string", "description": "Pattern identifier such as '$a'."}},
    "required": ["id"],
    "anyOf": [{"required": ["value"]}, {"required": ["pattern"]}, {"required": ["regex"]}],
    "additionalProperties": False,
}

_RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string", "description": "Rule identifier."},
        "tags": {"type": "array", "items": {"type": "string"}},
        "meta": {"type": "object", "additionalProperties": True},
        "strings": {
            "description": "List of pattern objects, or an object mapping '$id' to a literal string/pattern object.",
            "anyOf": [
                {"type": "array", "items": _PATTERN_SCHEMA},
                {"type": "object", "additionalProperties": {"anyOf": [{"type": "string"}, _PATTERN_SPEC_SCHEMA]}},
            ],
        },
        "patterns": {
            "description": "Alias for 'strings'.",
            "anyOf": [
                {"type": "array", "items": _PATTERN_SCHEMA},
                {"type": "object", "additionalProperties": {"anyOf": [{"type": "string"}, _PATTERN_SPEC_SCHEMA]}},
            ],
        },
        "condition": {
            "type": "string",
            "default": "any of them",
            "description": "Boolean condition: 'any|all|none of them', 'N of them', $id references, and/or/not, parentheses, true, false.",
        },
        "regex": {"type": "string", "description": "Shorthand for a single-pattern regex rule (id '$a')."},
        "value": {"type": "string", "description": "Shorthand for a single-pattern string rule (id '$a')."},
        "pattern": {"type": "string", "description": "Alias for 'value'."},
        "type": {"type": "string", "enum": ["string", "regex"]},
        "nocase": {"type": "boolean"},
        "wide": {"type": "boolean"},
        "ascii": {"type": "boolean"},
        "multiline": {"type": "boolean"},
        "dotall": {"type": "boolean"},
    },
    "required": ["name"],
    "additionalProperties": False,
}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "triage",
        "description": (
            "Triage a PE, ELF, or Mach-O binary: format, architecture, bits, endianness, entry point, "
            "sections with sizes and Shannon entropy, MD5/SHA1/SHA256, and imphash-lite import fingerprint. "
            "Returns a structured error for unsupported or malformed files."
        ),
        "inputSchema": _object_schema({"path": _path_property()}, ["path"]),
        "annotations": {"title": "Binary triage", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "strings",
        "description": (
            "Extract printable strings from any file with byte offsets. Supports ASCII, UTF-16LE, or both "
            "(default both), a minimum length (default 4), and an optional regex filter. Unsafe/backtracking "
            "regexes (nested quantifiers, backreferences, >2048 chars) are rejected. Results are capped at 5000, "
            "each value at 4096 characters."
        ),
        "inputSchema": _object_schema(
            {
                "path": _path_property("Path to any local file."),
                "min_len": {"type": "integer", "minimum": 1, "maximum": 1024, "default": 4},
                "encoding": {"type": "string", "enum": ["ascii", "utf16le", "both"], "default": "both"},
                "filter": {"type": ["string", "null"], "description": "Optional Python regex; only matching strings are returned."},
            },
            ["path"],
        ),
        "annotations": {"title": "Extract strings", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "imports",
        "description": (
            "Show imports and exports. PE: import descriptors/thunks by DLL, export directory, resource summary. "
            "ELF: DT_NEEDED libraries, dynamic symbols split into imports/exports, and relocation summary with symbol names. "
            "Mach-O: linked dylibs and LC_SYMTAB undefined/defined external symbols."
        ),
        "inputSchema": _object_schema({"path": _path_property()}, ["path"]),
        "annotations": {"title": "Imports and exports", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "entropy_map",
        "description": (
            "Compute Shannon entropy per fixed-size block across any file (default 4096 bytes, min 64), "
            "returning blocks with offsets, the highest-entropy peaks, mean/max entropy, and a packing heuristic. "
            "At most 4096 blocks are listed; peaks and statistics cover the whole file."
        ),
        "inputSchema": _object_schema(
            {
                "path": _path_property("Path to any local file."),
                "block_size": {"type": "integer", "minimum": 64, "maximum": 1048576, "default": 4096},
            },
            ["path"],
        ),
        "annotations": {"title": "Entropy map", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "hexdump",
        "description": "Hex + ASCII dump of a byte range (16 bytes per line). Offset defaults to 0, length defaults to 256 (max 65536).",
        "inputSchema": _object_schema(
            {
                "path": _path_property("Path to any local file."),
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "length": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 256},
            },
            ["path"],
        ),
        "annotations": {"title": "Hex dump", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "disasm",
        "description": (
            "Disassemble up to 256 instructions at a symbol or offset using the optional 'capstone' package. "
            "symbol_or_offset accepts an export symbol name ('fixture_export'), 'entry', a file offset "
            "('0x200' or integer), or a virtual address ('vaddr:0x401000'). If capstone is not installed, "
            "returns a structured capstone_missing error with install instructions."
        ),
        "inputSchema": _object_schema(
            {
                "path": _path_property(),
                "symbol_or_offset": {
                    "description": "Symbol name, 'entry', file offset, or 'vaddr:0x...' address. Defaults to 'entry'.",
                    "anyOf": [{"type": "string"}, {"type": "integer"}],
                    "default": "entry",
                },
                "count": {"type": "integer", "minimum": 1, "maximum": 256, "default": 16},
            },
            ["path"],
        ),
        "annotations": {"title": "Disassemble", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "ioc_extract",
        "description": (
            "Extract indicators of compromise from raw file bytes and embedded ASCII/UTF-16LE strings: URLs, IPv4 addresses, "
            "domains (common file extensions filtered), Windows registry keys, emails, and Windows/Unix file paths."
        ),
        "inputSchema": _object_schema({"path": _path_property("Path to any local file.")}, ["path"]),
        "annotations": {"title": "Extract IOCs", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "diff",
        "description": (
            "Compare two binaries. Scores header similarity (format, arch, bits, endianness, entry point), "
            "section-name Jaccard similarity, and import-set Jaccard similarity, then combines them "
            "(30% header / 35% sections / 35% imports) into an overall similarity and verdict."
        ),
        "inputSchema": _object_schema(
            {"a": _path_property("Path to the first binary."), "b": _path_property("Path to the second binary.")},
            ["a", "b"],
        ),
        "annotations": {"title": "Diff binaries", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scan_yara_lite",
        "description": (
            "Match YARA-lite rules against raw bytes and report every hit with its byte offset. 'rules' can be YARA-like "
            "source text ('rule X { strings: $a = \"text\" wide nocase  $b = /regex/i  condition: any of them }') "
            "or an array of structured rule objects. Regex patterns with nested/ambiguous quantifiers, backreferences, "
            "or >2048 characters are rejected with invalid_argument; regex scanning is bounded to the first 16 MiB."
        ),
        "inputSchema": _object_schema(
            {
                "path": _path_property("Path to any local file."),
                "rules": {
                    "description": "YARA-lite source text, a single rule object, or an array of rule objects.",
                    "anyOf": [
                        {"type": "string"},
                        _RULE_SCHEMA,
                        {"type": "array", "items": _RULE_SCHEMA, "minItems": 1},
                    ],
                },
            },
            ["path", "rules"],
        ),
        "annotations": {"title": "YARA-lite scan", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
]

TOOLS_BY_NAME: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in TOOL_DEFINITIONS}

TOOL_HANDLERS: dict[str, Callable[..., dict[str, Any]]] = {
    "triage": triage,
    "strings": extract_strings,
    "imports": get_imports,
    "entropy_map": entropy_map,
    "hexdump": hexdump,
    "disasm": disasm,
    "ioc_extract": ioc_extract,
    "diff": diff_binaries,
    "scan_yara_lite": scan_yara_lite,
}


def list_tools() -> list[dict[str, Any]]:
    """Return MCP tool definitions (deep-copied for safety)."""

    import copy

    return copy.deepcopy(TOOL_DEFINITIONS)


def call_tool(name: str, arguments: Any = None) -> dict[str, Any]:
    """Validate arguments and execute a registered tool; raises BinLensError on failure."""

    if name not in TOOL_HANDLERS:
        raise UnknownToolError(f"Unknown tool: {name}", details={"tool": name})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise InvalidArgument("Tool 'arguments' must be a JSON object", details={"got": type(arguments).__name__})
    schema = TOOLS_BY_NAME[name]["inputSchema"]
    if schema.get("additionalProperties") is False:
        allowed = set(schema.get("properties", {}))
        unknown = sorted(set(arguments) - allowed)
        if unknown:
            raise InvalidArgument(
                f"Unknown argument(s) for tool '{name}': {', '.join(unknown)}",
                details={"tool": name, "unknown_arguments": unknown, "allowed_arguments": sorted(allowed)},
            )
    for required in schema.get("required", []):
        if required not in arguments:
            raise InvalidArgument(
                f"Missing required argument '{required}' for tool '{name}'",
                details={"tool": name, "missing_argument": required},
            )
    return TOOL_HANDLERS[name](**arguments)
