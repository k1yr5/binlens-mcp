# MCP Setup

`binlens-mcp` is a local **stdio** MCP server: your MCP client spawns one Python process, speaks
newline-delimited JSON-RPC 2.0 over stdin/stdout, and gets back nine read-only binary-analysis
tools. There is no HTTP port, no account, no API key, and no network access.

This page covers install, copy-paste config blocks for **Claude Code**, **Codex**, **OpenCode**,
and **Cursor**, a raw JSON-RPC session transcript, and the error shapes you will see when something
goes wrong.

## 1. Install

Requirements: Python 3.10 or newer and `pip`. The core has **zero third-party runtime dependencies**;
`capstone` is optional and only needed for the `disasm` tool.

```bash
pip install binlens-mcp                # core: all nine tools except disasm
pip install "binlens-mcp[disasm]"      # adds optional capstone for disasm
```

From a checkout of this repository (instead of a published package):

```bash
pip install -e .                       # or: pip install -e ".[disasm]"
```

Check the install:

```bash
binlens --version
# binlens 0.1.0
```

If `binlens` is not on your `PATH`, the causes are almost always:

- **pip user installs** put scripts in a per-user directory that is not on `PATH` by default
  (on Windows: `%APPDATA%\Python\Python3xx\Scripts`; on macOS: `~/Library/Python/3.x/bin`).
  Either add that directory to `PATH`, use an absolute path to `binlens-mcp` in your MCP config,
  or use the module form (`python -m binlens_mcp serve`, see below).
- **Virtual environments**: an MCP client started from a desktop icon does not inherit an activated
  venv. Use the venv's absolute `binlens-mcp` path (or its `python` with `-m binlens_mcp serve`).
- **Windows**: `pip` creates `binlens-mcp.exe` next to `python.exe`, so `"command": "binlens-mcp"`
  works without `cmd /c`. If you use the `py` launcher instead, pass `"args": ["-m", "binlens_mcp", "serve"]`.

### Ways to start the server

| Command | When to use |
| --- | --- |
| `binlens-mcp` | Installed console script. Takes no arguments and defaults to `serve`. **Recommended.** |
| `binlens serve` | Same server through the main CLI. |
| `python -m binlens_mcp serve` | Works whenever the package is importable; use `python.exe` / `py` on Windows if scripts are not on `PATH`. |
| `PYTHONPATH=/abs/path/to/binlens-mcp/src python -m binlens_mcp serve` | Run from a checkout **without installing**. Put `PYTHONPATH` in the client's `env` block. |

Note the asymmetry: `python -m binlens_mcp` with no arguments prints the CLI help, while the
`binlens-mcp` console script with no arguments starts the MCP server. Always pass `serve` to the
module form.

### Smoke test without an MCP client

The server reads stdin until end-of-file. Feed it two JSON lines and you should see two JSON lines
back (the `tools/list` line is long because it carries all nine tool schemas):

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | binlens-mcp
```

PowerShell equivalent:

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}',
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
) | binlens-mcp
```

## 2. Client configuration

All four clients launch a local stdio process. The examples below register the server under the
name **`binlens`**; that name is what clients use when namespacing tools (for example Claude Code
shows `mcp__binlens__triage`, OpenCode shows `binlens_triage`). Pick another name if you like, but
keep it short and free of spaces.

| Client | Project config | User/global config | Verify |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` in the project root | `~/.claude.json` (via `--scope user`) | `/mcp` in a session, `claude mcp list` |
| Codex | `.codex/config.toml` (trusted projects only) | `~/.codex/config.toml` (`%USERPROFILE%\.codex\config.toml` on Windows) | `codex mcp list`, `/mcp` in a session |
| OpenCode | `opencode.json` / `opencode.jsonc` or `.opencode/opencode.json(c)` | `~/.config/opencode/opencode.json(c)` | `opencode mcp list`, `/mcps` in the TUI |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | Customize → MCPs; Output panel → MCP Logs |

### Claude Code

Command line (recommended; add `--scope user` for all projects, omit it for a private local entry,
or use `--scope project` to write a shareable `.mcp.json`):

```bash
claude mcp add --scope project binlens -- binlens-mcp
```

Project file `.mcp.json` (commit this so teammates get the same server; Claude Code asks for
approval the first time):

```json
{
  "mcpServers": {
    "binlens": {
      "type": "stdio",
      "command": "binlens-mcp",
      "args": []
    }
  }
}
```

Verify with `claude mcp list` or `/mcp` inside a session. The nine tools appear as
`mcp__binlens__triage`, `mcp__binlens__strings`, `mcp__binlens__imports`,
`mcp__binlens__entropy_map`, `mcp__binlens__hexdump`, `mcp__binlens__disasm`,
`mcp__binlens__ioc_extract`, `mcp__binlens__diff`, and `mcp__binlens__scan_yara_lite`.

### Codex

Command line (writes to `~/.codex/config.toml`):

```bash
codex mcp add binlens -- binlens-mcp
```

Global config `~/.codex/config.toml` (`%USERPROFILE%\.codex\config.toml` on Windows):

```toml
[mcp_servers.binlens]
command = "binlens-mcp"
args = []
# Optional knobs documented by Codex:
# startup_timeout_sec = 10
# tool_timeout_sec = 60
# enabled = true
```

Project-scoped variant: put the same table in `.codex/config.toml` at the repository root. Codex
only loads a project-scoped file after you trust the project. Verify with `codex mcp list` or `/mcp`
inside a Codex session.

### OpenCode

OpenCode V2 keeps servers under `mcp.servers` (not directly under `mcp`). Add to `opencode.json` or
`opencode.jsonc` in the project root, or to the global `~/.config/opencode/opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "binlens": {
        "type": "local",
        "command": ["binlens-mcp"],
        "protocol": "legacy"
      }
    }
  }
}
```

- `"protocol": "legacy"`: OpenCode V2 probes new servers for the 2026-07-28 revision and falls back
  to the classic `initialize` handshake. `binlens-mcp` speaks the classic handshake, so pinning
  `legacy` skips the probe process.
- To disable the server without deleting it, add `"disabled": true` (OpenCode uses `disabled`, not
  `enabled`).
- CLI alternative: `opencode mcp add binlens -- binlens-mcp`, then `opencode mcp list`. Config edits
  apply live; `/reload` forces a full reload if needed.
- OpenCode exposes the tools as `binlens_triage`, `binlens_strings`, and so on. With Code Mode on
  (the default in V2) they are grouped under `tools.binlens.*`.

Preserve any unrelated keys already in `opencode.json`; only add the `mcp.servers.binlens` entry.

### Cursor

Project file `.cursor/mcp.json` (shareable) or global `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "binlens": {
      "type": "stdio",
      "command": "binlens-mcp",
      "args": []
    }
  }
}
```

Save the file, then check **Customize → MCPs** for a green/connected `binlens` entry; the nine tools
become available to the agent in Composer/Chat. If the server does not appear or errors, open the
Output panel and select **MCP Logs**. Cursor merges project and global `mcp.json`; the project entry
wins if both define `binlens`.

### Any client that speaks `mcpServers` JSON

Claude Desktop-style clients that accept an `mcpServers` object use the same entry as Claude Code.
If the console script is not on the client's `PATH`, use the module form and point at your checkout:

```json
{
  "mcpServers": {
    "binlens": {
      "type": "stdio",
      "command": "python",
      "args": ["-m", "binlens_mcp", "serve"],
      "env": {
        "PYTHONPATH": "/absolute/path/to/binlens-mcp/src"
      }
    }
  }
}
```

Omit `env` when the package is pip-installed. On Windows use `"command": "py"` or the absolute path
to `python.exe` if `python` is not on `PATH`.

## 3. Raw JSON-RPC session transcript

### Wire format

- Transport: **stdio**. Requests arrive on stdin, responses leave on stdout, diagnostics go to stderr.
- Framing: **newline-delimited JSON** — one UTF-8 JSON-RPC 2.0 object per line, terminated by `\n`.
  This server does **not** use LSP-style `Content-Length` headers.
- On stdout the server writes compact JSON (`separators=(",", ":")`) followed by `\n` and flushes
  after every message.
- Requests carry an `id`; responses echo it. Notifications (no `id`, such as
  `notifications/initialized`) get **no response**.
- The session below was captured from `binlens-mcp` 0.1.0 with the working directory set to the
  repository root, after generating the demo fixtures with
  `python tests/fixtures/gen_fixtures.py` (the sample is `tests/fixtures/generated/fixture_pe64.exe`,
  2,048 bytes).

Source requests are shown pretty-printed for readability, as are the responses. On the wire each
message is a single compact line; the exact raw stdout line for the `initialize` response was:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"binlens-mcp","version":"0.1.0"},"instructions":"binlens-mcp gives coding agents static binary triage for PE, ELF, and Mach-O files. Start with triage(path), then use strings, imports, entropy_map, ioc_extract, diff, hexdump, scan_yara_lite, and (with optional capstone) disasm as needed. All tools return structured JSON; expected failures are returned as tool results with isError=true."}}
```

### Step 1 — client → `initialize`

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2024-11-05",
    "capabilities": {},
    "clientInfo": { "name": "transcript-demo", "version": "1.0.0" }
  }
}
```

### Step 1 — server → `initialize` result

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2024-11-05",
    "capabilities": {
      "tools": { "listChanged": false }
    },
    "serverInfo": { "name": "binlens-mcp", "version": "0.1.0" },
    "instructions": "binlens-mcp gives coding agents static binary triage for PE, ELF, and Mach-O files. Start with triage(path), then use strings, imports, entropy_map, ioc_extract, diff, hexdump, scan_yara_lite, and (with optional capstone) disasm as needed. All tools return structured JSON; expected failures are returned as tool results with isError=true."
  }
}
```

The server echoes the `protocolVersion` supplied by the client and falls back to `2024-11-05` when
the client sends none. Many clients put that `instructions` string into the model's system context,
which is why it names the tools in a sensible order.

### Step 2 — client → `notifications/initialized`

```json
{ "jsonrpc": "2.0", "method": "notifications/initialized" }
```

No response is sent for a notification.

### Step 3 — client → `tools/list`

```json
{ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }
```

### Step 3 — server → `tools/list` result (abridged)

The real response contains nine complete tool objects (16,133 characters on one line for this
capture). The first element is shown in full; the other eight have the same shape — `name`,
`description`, `inputSchema`, `annotations` — and are summarized in the table below. The `...`
marker is not valid JSON and only stands in for the omitted tool objects.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "tools": [
      {
        "name": "triage",
        "description": "Triage a PE, ELF, or Mach-O binary: format, architecture, bits, endianness, entry point, sections with sizes and Shannon entropy, MD5/SHA1/SHA256, and imphash-lite import fingerprint. Returns a structured error for unsupported or malformed files.",
        "inputSchema": {
          "type": "object",
          "properties": {
            "path": {
              "type": "string",
              "description": "Path to a local binary file (PE, ELF, or Mach-O)."
            }
          },
          "required": ["path"],
          "additionalProperties": false
        },
        "annotations": {
          "title": "Binary triage",
          "readOnlyHint": true,
          "destructiveHint": false,
          "idempotentHint": true,
          "openWorldHint": false
        }
      },
      ...
    ]
  }
}
```

The nine tools (all annotated `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true`, `openWorldHint: false`):

| Tool | Title | Required arguments | Optional arguments (default) |
| --- | --- | --- | --- |
| `triage` | Binary triage | `path` | — |
| `strings` | Extract strings | `path` | `min_len` (4, range 1–1024), `encoding` (`"both"`; `"ascii"`, `"utf16le"`, `"both"`), `filter` (`null`; Python regex) |
| `imports` | Imports and exports | `path` | — |
| `entropy_map` | Entropy map | `path` | `block_size` (4096, range 16–1048576) |
| `hexdump` | Hex dump | `path` | `offset` (0), `length` (256, range 1–65536) |
| `disasm` | Disassemble | `path` | `symbol_or_offset` (`"entry"`), `count` (16, range 1–256) |
| `ioc_extract` | Extract IOCs | `path` | — |
| `diff` | Diff binaries | `a`, `b` | — |
| `scan_yara_lite` | YARA-lite scan | `path`, `rules` | — |

Unknown argument names are rejected (`additionalProperties: false` on every tool).

### Step 4 — client → `tools/call` for `triage`

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "triage",
    "arguments": {
      "path": "tests/fixtures/generated/fixture_pe64.exe"
    }
  }
}
```

### Step 4 — server → `tools/call` result

Every successful tool call returns three top-level fields inside `result`:

- `content[0].text` — the payload serialized as an indented JSON **string** (for text-only clients).
- `structuredContent` — the same payload as a JSON **object** (for typed clients).
- `isError` — `false` on success; `true` with an `error` payload on expected failures.

`content[0].text` is elided below because it is the same JSON as `structuredContent`, formatted with
`indent=2`. Everything else is exactly as returned.

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "<JSON string: identical object to structuredContent, indent=2>"
      }
    ],
    "structuredContent": {
      "path": "tests/fixtures/generated/fixture_pe64.exe",
      "format": "PE",
      "arch": "x86-64",
      "bits": 64,
      "endianness": "little",
      "entry_point": 5368713216,
      "entry_point_hex": "0x140001000",
      "file_size": 2048,
      "hashes": {
        "md5": "6dc1c257487907a70133cdf4b9d732fd",
        "sha1": "cc0ae10bd9cbaef367d7f66c36e96637cdeb1585",
        "sha256": "a7835723abaa9697f4fec2e7a59bf0edc2b8bc4d71362b86e4d1d24ee6e6a40a"
      },
      "imphash_lite": "f9ade0aa18f660a34a4fa23392e21838",
      "import_token_count": 1,
      "overall_entropy": 1.6409,
      "high_entropy_threshold": 7.2,
      "high_entropy_sections": [],
      "likely_packed": false,
      "sections": [
        {
          "index": 0,
          "name": ".text",
          "virtual_address": 4096,
          "virtual_size": 28,
          "raw_offset": 512,
          "raw_size": 512,
          "characteristics": 1610612768,
          "flags": ["CNT_CODE", "MEM_EXECUTE", "MEM_READ"],
          "entropy": 0.5091
        },
        {
          "index": 1,
          "name": ".rdata",
          "virtual_address": 8192,
          "virtual_size": 255,
          "raw_offset": 1024,
          "raw_size": 512,
          "characteristics": 1073741888,
          "flags": ["CNT_INITIALIZED_DATA", "MEM_READ"],
          "entropy": 2.3174
        },
        {
          "index": 2,
          "name": ".rsrc",
          "virtual_address": 12288,
          "virtual_size": 111,
          "raw_offset": 1536,
          "raw_size": 512,
          "characteristics": 1073741888,
          "flags": ["CNT_INITIALIZED_DATA", "MEM_READ"],
          "entropy": 0.6961
        }
      ],
      "subsystem": "WINDOWS_CUI",
      "timestamp": 1694498816,
      "image_base": 5368709120,
      "image_base_hex": "0x140000000",
      "size_of_image": 16384,
      "linker_version": "14.0",
      "imports_summary": {
        "dll_count": 1,
        "import_count": 1,
        "export_count": 1,
        "resource_count": 1
      },
      "resources": {
        "count": 1,
        "types": { "RCDATA": 1 },
        "total_size": 23,
        "malformed_entries": 0
      },
      "data_directories": [
        { "index": 0, "name": "Export", "rva": 8292, "size": 75, "offset": 1124 },
        { "index": 1, "name": "Import", "rva": 8192, "size": 40, "offset": 1024 },
        { "index": 2, "name": "Resource", "rva": 12288, "size": 111, "offset": 1536 }
      ]
    },
    "isError": false
  }
}
```

### Replay the whole session

With `tests/fixtures/generated/fixture_pe64.exe` present (bash/zsh):

```bash
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"transcript-demo","version":"1.0.0"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"triage","arguments":{"path":"tests/fixtures/generated/fixture_pe64.exe"}}}'
} | binlens-mcp
```

You get exactly three stdout lines (ids `1`, `2`, `3`); the notification produces nothing.

## 4. Error shapes

There are two distinct failure layers. Clients surface them differently, and agent prompts should
tell the model which is which.

### Tool-level errors: `result.isError: true`

Expected analysis failures — missing file, unsupported format, malformed header, missing capstone,
bad argument — are **not** JSON-RPC errors. They come back as a normal `tools/call` result with
`isError: true` and an `error` object (`code`, `message`, optional `details`) in both
`structuredContent` and `content[0].text`. Real example (calling `triage` on a path that does not
exist):

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\n  \"error\": {\n    \"code\": \"file_not_found\",\n    \"message\": \"File not found: tests/fixtures/generated/garbage.bin\",\n    \"details\": {\n      \"path\": \"tests/fixtures/generated/garbage.bin\"\n    }\n  }\n}"
      }
    ],
    "structuredContent": {
      "error": {
        "code": "file_not_found",
        "message": "File not found: tests/fixtures/generated/garbage.bin",
        "details": { "path": "tests/fixtures/generated/garbage.bin" }
      }
    },
    "isError": true
  }
}
```

Common tool error codes:

| Code | Meaning |
| --- | --- |
| `invalid_argument` | Wrong type, out-of-range value, unknown argument, bad regex, or YARA-lite parse error |
| `file_not_found`, `permission_denied`, `not_a_file`, `file_read_error`, `file_access_error` | Path could not be read as a regular file |
| `empty_file` | Zero-byte input |
| `unsupported_format` | Magic bytes are not PE, ELF, or Mach-O (or a Java class file using `CAFEBABE`) |
| `invalid_pe`, `invalid_elf`, `invalid_macho`, `truncated_binary` | Format recognized but headers/tables are malformed or cut off |
| `offset_out_of_range`, `unmapped_address` | `hexdump` offset or `disasm` target lies outside file / mapped addresses |
| `symbol_not_found`, `symbol_not_addressable`, `entry_point_not_available` | `disasm` target lookup failed or has no file-backed bytes |
| `unsupported_arch` | Capstone (`disasm`) cannot decode the binary's architecture |
| `capstone_missing` | `disasm` called without the optional `capstone` package; `details.install` and `details.install_extra` carry install hints |
| `disasm_failed` | Capstone raised while decoding the requested bytes |

### Protocol-level errors: JSON-RPC `error` object

Malformed requests never reach a tool. They return a JSON-RPC `error` with a numeric code instead
of a `result`. Real example (unknown tool name):

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "error": {
    "code": -32602,
    "message": "Unknown tool: no_such_tool",
    "data": { "tool": "no_such_tool" }
  }
}
```

| JSON-RPC code | When |
| --- | --- |
| `-32700` | Line is not valid JSON or not valid UTF-8 (`Parse error`) |
| `-32600` | Not a JSON object, missing/wrong `jsonrpc` ("2.0"), missing `method`, bad `id`, or empty batch (`Invalid Request`) |
| `-32601` | Unknown method, for example `resources/list` or `prompts/list` (`Method not found`) |
| `-32602` | `tools/call` without a valid tool `name`, an unknown tool, non-object `arguments`, or non-object `initialize` / `tools/list` params (`Invalid params`) |
| `-32603` | Unexpected internal exception; a traceback is written to stderr (`Internal error`) |

Supported methods: `initialize`, `notifications/initialized` (notification), `ping`, `tools/list`,
and `tools/call`. Batches (JSON arrays) are accepted; every request in the batch gets a response,
and a batch containing only notifications produces no output.

## 5. Troubleshooting

| Symptom | Fix |
| --- | --- |
| Client shows the server as failed / "command not found" | The client cannot see your shell `PATH`. Use an absolute path to `binlens-mcp` (or to the venv's `python`) in `command`. |
| Server exits immediately when run by hand | Expected: it reads stdin until EOF. Run it through an MCP client or the smoke test above. |
| Connected, but `disasm` returns `capstone_missing` | `pip install "binlens-mcp[disasm]"` (or `pip install capstone`) into the **same** Python environment the client launches. |
| Tools return `file_not_found` for a relative path | Relative paths resolve against the server process's working directory, which your client chooses. Prefer absolute paths in agent prompts. |
| `scan_yara_lite` reports a parse error near `\ufeffrule` | The rules file was saved as UTF-8 **with BOM** (common with Windows PowerShell 5.1 `Set-Content -Encoding utf8`). Re-save as UTF-8 without BOM or ASCII. |
| OpenCode shows no tools | Confirm the entry is under `mcp.servers` (V2 shape), not directly under `mcp`, and check `opencode mcp list`. |
| Edited config is ignored | Claude Code and Cursor read MCP config at startup — reload/restart them. OpenCode V2 reloads config live; use `/reload` if it does not. |

For the security model behind these recommendations, see [SECURITY.md](../SECURITY.md) and
[docs/FAQ.md](FAQ.md).
