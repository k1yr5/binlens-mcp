# binlens-mcp

> **Your agent can read code. Give it eyes for everything else.**

![binlens-mcp banner](assets/banner.svg)

[![CI](https://github.com/k1yr5/binlens-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/k1yr5/binlens-mcp/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![MCP stdio](https://img.shields.io/badge/MCP-stdio%20%7C%202024--11--05-6f42c1)](#30-second-mcp-setup)
[![Core dependencies: 0](https://img.shields.io/badge/core%20dependencies-0-success)](#requirements)
[![Tests: 79 passing](https://img.shields.io/badge/tests-79%20passing-brightgreen)](#testing)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**binlens-mcp** is a zero-dependency Model Context Protocol server and CLI that lets a coding agent triage PE, ELF, and Mach-O binaries from inside the editor or terminal it already lives in. One command exposes structured tools for headers, sections, entropy, hashes, imports/exports, strings, IOCs, diffs, hexdumps, YARA-lite scans, and (with optional Capstone) disassembly. Everything runs locally on the file you point it at. No daemon, no API key, no upload.

```text
> why does samples/fixture_pe64.exe embed a URL? triage it, check entropy, and pull indicators.

[triage]         PE · x86-64 · 64-bit · entry 0x140001000 · imphash-lite f9ade0aa... · 3 sections
[imports]        KERNEL32.dll!ExitProcess · export FixtureEntry · 1 RCDATA resource
[entropy_map]    max block entropy 2.3174 bits/byte · packing_suspected=false
[ioc_extract]    https://fixture.example.com/binlens-pe · 203.0.113.9 · contact@fixture.example.com
[scan_yara_lite] Embedded_URL matched at offset 0x4b0 (regex) and $wide_scheme (ascii)

It's a small console PE: low-entropy sections (not packed), a single ExitProcess import,
and a URL/e-mail/IP trio embedded in .rdata. No network APIs are imported, so the URL is
probably fetched by a script, a second stage, or the loader. Want me to hexdump .rdata or
diff it against another build?
```

That transcript is reproducible with the generated fixtures — see [Example agent session](#example-agent-session).

## Why now

Two shifts make this the right moment for binlens-mcp.

1. **Agents graduated from autocomplete to operators.** In 2026, `rea` became GitHub's #1 repository of the year with roughly **+508k stars**, the clearest signal yet that the center of gravity has moved from "write this function for me" to "run my stack for me." Agents now open PRs, debug CI, provision infrastructure, and chase incidents.
2. **MCP became the default plug for tools.** The Model Context Protocol turned "give the agent access to X" into a small stdio server instead of a bespoke integration. There are MCP servers for browsers, databases, tickets, and logs.

But the oldest, largest corpus of software — **compiled binaries** — is still mostly invisible to coding agents. They can read the source of a dependency; they cannot tell you why `updater.exe` is 4 MB, which DLLs it pulls in, where it beacons, or whether a "critical patch" is packed. They have no idea what to do with a mysterious `.bin` attached to an incident.

`binlens-mcp` closes that gap with the first-pass triage a human analyst does with `file`, `strings`, `objdump`, `ent`, `yara`, and a hex viewer open at once — delivered as structured JSON, byte offsets, and stable error codes an agent can actually reason about.

## Requirements

- Python **3.10+** (tested on 3.10, 3.12, 3.13 across Linux, macOS, and Windows)
- No runtime dependencies. The PE, ELF, and Mach-O parsers, entropy math, IOC extraction, and YARA-lite engine use only the standard library.
- Optional: `capstone>=5.0` for the `disasm` tool. Without it, `disasm` returns a structured `capstone_missing` error with install instructions — nothing else breaks.

## Install

```bash
pip install binlens-mcp
# optional disassembly:
pip install "binlens-mcp[disasm]"
```

From source:

```bash
git clone https://github.com/k1yr5/binlens-mcp
cd binlens-mcp
pip install -e ".[disasm]"
```

Try it without downloading a sample (fixtures are synthesized byte by byte, for any OS):

```bash
python tests/fixtures/gen_fixtures.py --out samples
binlens triage samples/fixture_pe64.exe
binlens-mcp serve        # MCP stdio server
```

Both entry points are installed: `binlens` (CLI) and `binlens-mcp` (MCP server; defaults to `serve` when called with no arguments).

## 30-second MCP setup

The canonical config in every client is just:

```json
{
  "command": "binlens-mcp",
  "args": ["serve"]
}
```

Pick your client:

### Claude Code

```bash
claude mcp add binlens -- binlens-mcp serve
```

Or drop this in `.mcp.json` at your project root (also in [`examples/mcp/claude_code.mcp.json`](examples/mcp/claude_code.mcp.json)):

```json
{
  "mcpServers": {
    "binlens": {
      "command": "binlens-mcp",
      "args": ["serve"]
    }
  }
}
```

### Codex

Append to `~/.codex/config.toml` (also in [`examples/mcp/codex.config.toml`](examples/mcp/codex.config.toml)):

```toml
[mcp_servers.binlens]
command = "binlens-mcp"
args = ["serve"]
```

### OpenCode

Merge into `opencode.json` (project) or `~/.config/opencode/opencode.json` (global) — also in [`examples/mcp/opencode.json`](examples/mcp/opencode.json). OpenCode 2 keeps servers under `mcp.servers`; `"protocol": "legacy"` pins the classic MCP `initialize` handshake so OpenCode skips probing for newer revisions:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "binlens": {
        "type": "local",
        "command": ["binlens-mcp", "serve"],
        "protocol": "legacy"
      }
    }
  }
}
```

Or let the CLI write it: `opencode mcp add binlens -- binlens-mcp serve`, then check with `opencode mcp list`.

### Cursor

Copy to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global) — also in [`examples/mcp/cursor.mcp.json`](examples/mcp/cursor.mcp.json):

```json
{
  "mcpServers": {
    "binlens": {
      "command": "binlens-mcp",
      "args": ["serve"]
    }
  }
}
```

> **PATH tip for GUI clients.** If a client cannot find `binlens-mcp` (common on Windows or with pyenv/uv-managed Pythons), use the interpreter directly: `"command": "/absolute/path/to/python", "args": ["-m", "binlens_mcp", "serve"]`. Then ask your agent: *"Triage `./samples/fixture_pe64.exe` and tell me what it imports and whether it looks packed."*

## Example agent session

Reproduce locally:

```bash
python tests/fixtures/gen_fixtures.py --out samples
```

```text
User
  Triage samples/fixture_pe64.exe. Is it packed? What does it import, and what
  indicators are embedded? Then pull IOCs from samples/iocs.bin and check the
  PE against examples/rules/beacon.yar.

Agent → triage(path="samples/fixture_pe64.exe")
  format: PE   arch: x86-64   bits: 64   endianness: little
  entry_point: 0x140001000   file_size: 2048
  sha256: a7835723abaa9697f4fec2e7a59bf0edc2b8bc4d71362b86e4d1d24ee6e6a40a
  imphash_lite: f9ade0aa18f660a34a4fa23392e21838
  sections: .text 0.5091 · .rdata 2.3174 · .rsrc 0.6961 (bits/byte)
  likely_packed: false

Agent → imports(path="samples/fixture_pe64.exe")
  KERNEL32.dll!ExitProcess (hint 0)
  export: fixture.dll!FixtureEntry @ RVA 0x1000 (ordinal 1)
  resources: 1 × RCDATA

Agent → entropy_map(path="samples/fixture_pe64.exe", block_size=512)
  overall 1.6409 · mean 1.4308 · max 2.3174 bits/byte · high_entropy_blocks: 0
  packing_suspected: false

Agent → ioc_extract(path="samples/fixture_pe64.exe")
  urls:    https://fixture.example.com/binlens-pe
  ipv4:    203.0.113.9
  domains: fixture.example.com
  emails:  contact@fixture.example.com

Agent → ioc_extract(path="samples/iocs.bin")
  22 unique indicators
  urls:    https://malware.example.org/gate.php?id=42 · http://198.51.100.23:8080/beacon
           ftp://203.0.113.7/drop.bin · https://wide.example.net/beacon
  ipv4:    198.51.100.23 · 203.0.113.7 · 203.0.113.99
  domains: c2.example.net · example.net · fixture.example.com · malware.example.org · wide.example.net
  registry: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
            HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc · HKLM\Software\WideFixture
  emails:  admin@fixture.example.com · wide-user@example.net
  paths:   C:\Users\Public\dropper.exe · D:\Temp\wide_payload.exe
           \\fileserver\share\payload.dll · /usr/local/bin/beacon · /etc/cron.d/persistence

Agent → scan_yara_lite(path="samples/fixture_pe64.exe", rules=<examples/rules/beacon.yar>)
  Embedded_URL        MATCH   0x4b0  $url          regex  https://fixture.example.com/binlens-pe
                              0x4b0  $wide_scheme  ascii  https://
  Pe_Console_Fixture  MATCH   0x44a  $exit         ascii  ExitProcess
                              0x456  $kernel32     ascii  KERNEL32.dll
  Packer_Telltale     no match

Answer
  The PE is a tiny 64-bit console executable with one import (ExitProcess), one export
  (FixtureEntry), and three low-entropy sections — not packed. The embedded URL/IP/email
  are the only clear indicators, and no network APIs are imported, so the URL is likely
  fetched by a script or a second stage. The iocs.bin blob is much noisier: a C2 URL with a
  PHP gate, an FTP drop, a registry Run key, and both ASCII and UTF-16LE strings. I'd pivot
  on malware.example.org, 198.51.100.23, and 203.0.113.99.
```

`ioc_extract` deliberately filters common file-extension suffixes (`.dll`, `.json`, `.log`, `.so`, `.dylib`, ...) and URL path segments so `KERNEL32.dll` and `gate.php` do not show up as domains. See [Scope and limitations](#scope-and-limitations) for the honest edges.

## Tools

All tools return a structured JSON object. MCP `tools/call` wraps it as both `structuredContent` and a pretty-printed JSON `content[0].text`; the CLI prints human-readable tables unless `--json` is passed.

| Tool | Arguments | What it returns |
| --- | --- | --- |
| `triage` | `path` | `format`, `arch`, `bits`, `endianness`, `entry_point`, `file_size`, `hashes` (MD5/SHA1/SHA256), `imphash_lite`, overall + per-section entropy, `likely_packed` / high-entropy sections, format-specific summaries (PE subsystem/dirs/resources, ELF type/interpreter/needed libs/segments, Mach-O load commands/dylibs/universal slices). |
| `strings` | `path`, `min_len=4`, `encoding="both"` (`ascii` \| `utf16le` \| `both`), `filter` (safe Python regex) | Strings with byte `offset`, `offset_hex`, `encoding`, `length`, `value` (values capped at 4096 chars with `value_truncated`). At most 5000 results; `truncated` flag. Unsafe/backtracking filters are rejected with `invalid_argument`. Works on any file. |
| `imports` | `path` | PE: imports grouped by DLL with hints/ordinals, export directory (forwarders included), resource summary. ELF: `DT_NEEDED`, `SONAME`, RPATH/RUNPATH, undefined/defined dynamic symbols, relocation counts by section and type with symbol names. Mach-O: dylibs, undefined external imports, defined external exports. |
| `entropy_map` | `path`, `block_size=4096` (64..1048576) | Every block's offset/size/Shannon entropy (up to 4096 listed), `top_peaks` (8 highest-entropy blocks across the whole file), mean/min/max/overall entropy, `high_entropy_blocks` (≥ 7.2), `packing_suspected`. Works on any non-empty file. |
| `hexdump` | `path`, `offset=0`, `length=256` (1..65536) | 16-bytes-per-line `lines` with `offset`, `offset_hex`, `hex`, `ascii`; clamped at EOF with `truncated: true`. |
| `disasm` | `path`, `symbol_or_offset="entry"`, `count=16` (1..256) | Up to 256 decoded instructions (`address`, `address_hex`, `bytes`, `mnemonic`, `op_str`, `text`) using optional Capstone. Accepts an export symbol, `entry`, a file offset (`"0x200"` or `512`), or `"vaddr:0x..."`. Without Capstone: structured `capstone_missing` error naming the install command. |
| `ioc_extract` | `path` | Deduplicated, sorted `urls`, `ipv4`, `domains`, `registry_keys`, `emails`, `file_paths`, plus `counts` and `total_unique`. Scans ASCII and UTF-16LE strings in any file. |
| `diff` | `a`, `b` | Header field matches, section-name Jaccard, import-set Jaccard, per-section size/entropy pairs, `similarity`, `verdict` (`identical` / `near-identical` / `similar` / `different`). |
| `scan_yara_lite` | `path`, `rules` | Matched rules and every pattern hit with byte `offset`, `offset_hex`, `length`, `encoding` (`ascii`, `utf16le`, or `regex`), and `matched` preview. `rules` is YARA-like source text **or** an array/object of structured rules. |

### Protocol details

- Transport: **stdio**, newline-delimited JSON-RPC 2.0 (one JSON object per line). A single stdout line is written per request; diagnostics go to stderr.
- Methods: `initialize`, `notifications/initialized` (notification, never answered), `ping`, `tools/list`, `tools/call`. Notifications receive no response. Unknown methods return JSON-RPC `-32601`; unknown tools return `-32602`; parse errors return `-32700`; batches are supported.
- Protocol version: the server echoes the client's requested `protocolVersion` when one is provided and falls back to `"2024-11-05"` otherwise. Capabilities advertise `tools.listChanged = false`; tool annotations mark every tool read-only.
- Server identity: `binlens-mcp` `0.1.0`. `tools/list` includes JSON Schemas for every argument, `additionalProperties: false`, and defaults.
- Tool failures: expected failures (missing file, unsupported/garbage binary, invalid regex, missing Capstone) come back as a **tool result** with `isError: true` and:
  ```json
  {"error": {"code": "unsupported_format", "message": "...", "details": {"magic_hex": "...", "file_size": 777}}}
  ```
  Protocol-level mistakes (bad JSON-RPC envelope, unknown tool/method) are JSON-RPC errors. Unexpected server exceptions become `-32603` and are logged to stderr only.

### `scan_yara_lite` rules

YARA-like source (also in [`examples/rules/beacon.yar`](examples/rules/beacon.yar)):

```yara
rule Embedded_URL {
  meta:
    author = "you"
  strings:
    $url = /https?:\/\/[A-Za-z0-9._\/:-]{4,}/
    $wide_scheme = "https://" wide ascii
    $upx = "UPX!" nocase
  condition:
    any of them
}
```

Structured JSON form (handy when an agent generates rules):

```json
[
  {
    "name": "Embedded_URL",
    "strings": [
      {"id": "$url", "type": "regex", "value": "https?://[A-Za-z0-9._/:-]{4,}"},
      {"id": "$wide", "type": "string", "value": "https://", "wide": true, "ascii": true}
    ],
    "condition": "any of them"
  }
]
```

- **String patterns:** UTF-8/ASCII by default; modifiers `nocase`, `ascii`, `wide`/`utf16le`, `ascii: false` + `wide: true` for UTF-16LE only. In YARA-lite source, `\xNN` escapes stand for raw bytes and `wide`/`utf16le` alone searches UTF-16LE only (`wide ascii` searches both encodings). Literal searches report overlapping matches and `matched` shows the original-case text.
- **Regex patterns:** Python `re` syntax on a latin-1 view of the first 16 MiB of the file (so character offsets equal byte offsets; `regex_scan_truncated` warns when a larger file was cut). Flags `i`/`m`/`s` or fields `nocase`, `multiline`, `dotall`. Patterns that match the empty string are rejected. `wide` is not supported on regex patterns. To prevent catastrophic backtracking, patterns are rejected with `invalid_argument` when they contain backreferences, a repeated group containing a quantifier or alternation (`(a+)+`, `(a|aa)+`), adjacent overlapping heavy quantifiers (`a+a+`, `.*.*`), repetition counts above 1024, or more than 2048 characters; compiler `RecursionError`/`OverflowError` is converted to the same structured error. The same checks apply to `strings` filters.
- **Conditions:** `any of them`, `all of them`, `none of them`, `N of them`, `$id` references, `and`, `or`, `not`, parentheses, `true`, `false`. Duplicate rule names, duplicate pattern ids, unknown references, and malformed rules fail with `invalid_argument` naming the rule.
- **Inputs accepted:** DSL text, a single rule object, an array of rule objects, or a JSON string containing one of those. In structured rules, `strings`/`patterns` may be a list (`{"id","type","value",...}`) or a mapping (`{"$a": "literal", "$b": {"regex": "..."}}`); `{ "name": "X", "regex": "..." }` is shorthand for a single pattern.
- **Limits:** 1000 rules, 512 patterns per rule, 1000 hits per pattern (`truncated: true` on the rule when capped).

### `imphash-lite`

`imphash-lite` is a transparent, cross-format import fingerprint: **MD5 of comma-joined lowercase tokens**.

- **PE:** `<dll stem>.<function>` per thunk (e.g. `kernel32.exitprocess`; ordinals become `kernel32.ordinal7`).
- **ELF:** `lib:<needed soname>` for each `DT_NEEDED`, then `sym:<undefined dynamic symbol>`.
- **Mach-O:** `lib:<dylib>` for each loaded dylib, then `sym:<undefined external symbol>`.

The generated PE fixture hashes `"kernel32.exitprocess"` → `f9ade0aa18f660a34a4fa23392e21838`. No imports still hashes the empty string (`d41d8cd98f00b204e9800998ecf8427e`). `imports` includes the token list (capped at 2000 tokens) so you can audit or re-implement the hash.

### `diff` scoring

`similarity = 0.30 × header_score + 0.35 × section_score + 0.35 × import_score`

- `header_score`: fraction of 5 fields that match — `format`, `arch`, `bits`, `endianness`, `entry_point`.
- `section_score`: Jaccard similarity of section-name sets (1.0 when both binaries have no sections).
- `import_score`: Jaccard similarity of `imphash-lite` token sets (1.0 when both sets are empty).
- Verdict: `identical` when SHA-256 matches; otherwise `near-identical` (≥ 0.85), `similar` (≥ 0.55), or `different`.
- A PE64 fixture vs its variant with one extra import scores **0.825** (`similar`): header 1.0, sections 1.0, imports 0.5. Top-level aliases `header_similarity`, `section_similarity`, `import_similarity`, and `overall_similarity` mirror the nested objects.

## CLI

`binlens` exposes the same engine with human-readable tables by default and `--json` on every command (before or after the subcommand). Exit code is `0` on success, `1` on a binlens error, `2` on argparse usage errors. In `--json` mode errors are printed to stdout as `{"error": {...}}`; in human mode they go to stderr.

| Command | Description |
| --- | --- |
| `binlens triage PATH` | Format, headers, sections, hashes, imphash-lite, packing hint. |
| `binlens strings PATH [--min-len N] [--encoding ascii\|utf16le\|both] [--filter REGEX]` | Strings table with offsets. |
| `binlens imports PATH` | Imports/exports/resources (PE), libraries + dynsym + relocations (ELF), dylibs + symbols (Mach-O). |
| `binlens entropy PATH [--block-size N]` | Entropy summary, top peaks, blocks table. |
| `binlens ioc PATH` | IOCs grouped by category. |
| `binlens diff A B` | Header/section/import comparison and similarity score. |
| `binlens hexdump PATH [--offset N] [--length N]` | Classic hex + ASCII dump (`--offset` accepts decimal or `0x` hex). |
| `binlens disasm PATH [TARGET] [--count N]` | Disassembly via optional Capstone (human table or structured error). |
| `binlens scan PATH --rules FILE` | YARA-lite scan using rules from a UTF-8 file. |
| `binlens serve` | Start the MCP stdio server. |

```bash
$ binlens triage samples/fixture_pe64.exe
File:          samples/fixture_pe64.exe
Format:        PE (x86-64, 64-bit, little-endian)
Entry point:   0x140001000 (5368713216)
File size:     2048 bytes
MD5:           6dc1c257487907a70133cdf4b9d732fd
SHA1:          cc0ae10bd9cbaef367d7f66c36e96637cdeb1585
SHA256:        a7835723abaa9697f4fec2e7a59bf0edc2b8bc4d71362b86e4d1d24ee6e6a40a
imphash-lite:  f9ade0aa18f660a34a4fa23392e21838  (1 import tokens)
Entropy:       1.6409 bits/byte
Packed hint:   no
Subsystem:     WINDOWS_CUI
Image base:    0x140000000
Linker:        14.0
COFF time:     1694498816 (0x65000000)
Imports:       1 DLL(s), 1 function(s), 1 export(s), 1 resource(s)

Sections
Name   | Address | VirtSize | RawSize | RawOffset | Entropy | Flags
-------+---------+----------+---------+-----------+---------+------------------------------
.text  |  0x1000 |     0x1c |   0x200 |     0x200 |  0.5091 | CNT_CODE,MEM_EXECUTE,MEM_READ
.rdata |  0x2000 |     0xff |   0x200 |     0x400 |  2.3174 | CNT_INITIALIZED_DATA,MEM_READ
.rsrc  |  0x3000 |     0x6f |   0x200 |     0x600 |  0.6961 | CNT_INITIALIZED_DATA,MEM_READ
...
```

```bash
$ binlens hexdump samples/fixture_pe64.exe --offset 0x200 --length 32
File: ...\fixture_pe64.exe (2048 bytes)  offset=0x200  length=32
00000200  48 31 c0 c3 42 49 4e 4c  45 4e 53 5f 54 45 58 54  |H1..BINLENS_TEXT|
00000210  5f 46 49 58 54 55 52 45  5f 36 34 00 00 00 00 00  |_FIXTURE_64.....|

$ binlens ioc samples/iocs.bin --json
{ "path": "samples/iocs.bin", "total_unique": 22, "urls": [...], ... }

$ binlens --json triage samples/garbage.bin   # global flag also works; exit code 1
{
  "error": {
    "code": "unsupported_format",
    "message": "Unrecognized binary format; binlens supports PE, ELF, and Mach-O",
    "details": {"magic_hex": "...", "file_size": 777}
  }
}
```

`python -m binlens_mcp <command>` is equivalent to `binlens <command>`. `python -m binlens_mcp serve` is equivalent to `binlens-mcp serve`.

## Docs and bundled rule packs

| Path | What is inside |
| --- | --- |
| [`docs/MCP_SETUP.md`](docs/MCP_SETUP.md) | Client-by-client setup (Claude Code, Codex, OpenCode, Cursor), manual JSON-RPC smoke tests, protocol-version notes, and a troubleshooting table. |
| [`docs/FAQ.md`](docs/FAQ.md) | Twelve questions on execution safety, supported formats, stripped binaries, Capstone, large files, the MCP transport, untrusted samples, archives, `imphash_lite` vs `pefile`, false positives, and adding tools or rules. |
| [`docs/SHOWCASE.md`](docs/SHOWCASE.md) and [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | Four worked agent workflows (unknown executable, packed sample, IOC sweep, variant diff) plus a 45-second demo script and talk track. |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Honest comparison against `rea`, Ghidra headless, `objdump`/`readelf`/`pefile`, and IDA — including where each is stronger. |
| [`docs/PITCH.md`](docs/PITCH.md) | Taglines, verified blurbs, and repository topic suggestions. |
| [`rules/README.md`](rules/README.md) | Five scanner-neutral JSON rule packs (65 rules total: packers, crypto constants, suspicious APIs, network indicators, ransomware notes), their schema, and a mapping to `scan_yara_lite` / `binlens scan`. |
| [`launch/LAUNCH.md`](launch/LAUNCH.md) | Show HN, X thread, Reddit drafts (r/ReverseEngineering, r/netsec, r/LocalLLaMA), and title hooks. |
| [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Release notes, vulnerability disclosure policy, and community standards. |

The `rules/*.json` packs use a scanner-neutral schema (with `id`, `pattern`, `type`, `encoding`, `severity`, tags, and cluster metadata). `scan_yara_lite` consumes YARA-lite source or structured rule objects; `rules/README.md` gives the exact field mapping, case-sensitivity notes, and cluster examples for translating packs or your own rules.

## Architecture

```mermaid
flowchart LR
    CC[Claude Code] -->|MCP stdio JSON-RPC 2.0| MCP[binlens-mcp server]
    CX[Codex] -->|MCP stdio JSON-RPC 2.0| MCP
    OC[OpenCode] -->|MCP stdio JSON-RPC 2.0| MCP
    CU[Cursor] -->|MCP stdio JSON-RPC 2.0| MCP
    HU[Human in a terminal] --> CLI[binlens CLI]
    MCP --> REG[mcp_tools registry<br/>JSON Schemas + argument validation]
    REG --> ANA
    CLI --> ANA[Analysis layer<br/>triage · strings · imports · entropy_map<br/>hexdump · ioc_extract · diff · scan_yara_lite]
    ANA --> PE[PE / COFF parser]
    ANA --> ELF[ELF 32/64 parser]
    ANA --> MO[Mach-O thin + fat parser]
    ANA --> YL[YARA-lite engine]
    ANA -. optional extra .-> CS[Capstone disassembler]
    PE --> BIN[(Local binary<br/>never uploaded)]
    ELF --> BIN
    MO --> BIN
    ANA --> OUT[Structured JSON<br/>or human tables]
    ERR[BinLensError hierarchy<br/>stable error codes] -.-> MCP
    ERR -.-> CLI
```

Design choices worth knowing:

- **Parser core does no I/O.** `parse_pe`, `parse_elf`, and `parse_macho` take `bytes` and return plain dictionaries, so they are easy to fuzz and embed. Bounds checks raise `BinaryFormatError` (`invalid_pe`, `invalid_elf`, `invalid_macho`, `truncated_binary`, `unsupported_format`, `empty_file`) — never raw `struct.error` or `IndexError`.
- **Streaming where it matters.** `entropy_map` streams blocks (and keeps whole-file statistics + top peaks even when it stops listing blocks after 4096), `hexdump` reads only the requested slice, and `disasm` slices at most `count × 16` bytes.
- **One schema, two surfaces.** Tool handlers in `analysis.py` are shared by the CLI and MCP registry, so defaults, limits, and error codes cannot drift between them.
- **Optional means optional.** `capstone` is imported lazily inside `disasm`; every other tool works with a bare Python install.

### What is parsed

| Format | Covered |
| --- | --- |
| **PE / COFF** | DOS header + `e_lfanew`, PE signature, COFF header, optional header PE32 (`0x10b`) and PE32+ (`0x20b`), 16 data directories, section table (including COFF string-table long names), import descriptors + ILT/IAT thunks (names, hints, ordinals), export directory (names, ordinals, RVAs, forwarders), resource directory tree summary (named/id types, leaf data entries, sizes, malformed-entry count). |
| **ELF** | 32/64-bit, little and big endian, extended section/program counts (`e_shnum == 0`, `PN_XNUM`, `SHN_XINDEX`), section table + `.shstrtab`, program headers, `.interp` / `PT_INTERP`, `.dynamic` (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`), `.dynsym` with linked string table (imports/exports, bind/type/visibility), `SHT_REL`/`SHT_RELA` relocations with symbol names and summaries by section/type. |
| **Mach-O** | Thin 32/64-bit little and big endian; universal/fat headers (32-bit and 64-bit fat arch tables) with the first slice parsed in depth and file-absolute offsets; `LC_SEGMENT` / `LC_SEGMENT_64` with sections, zerofill handling, and per-section entropy; `LC_MAIN` entry point mapped through segments; `LC_LOAD_DYLIB` family + `LC_ID_DYLIB`; `LC_SYMTAB` (`nlist`/`nlist_64`) split into undefined imports and defined external exports. Unknown load commands are listed and counted. |

## Scope and limitations

binlens is a **triage** tool, not a disassembler-first RE suite, debugger, unpacker, or sandbox. It never executes a target.

- **No unpacking/emulation.** High entropy or UPX markers are hints, not proof. Packed samples need a real unpacking workflow.
- **PE:** delay-load imports, bound imports, Authenticode certificate parsing, version-resource decoding, TLS callbacks, and CLR metadata are not parsed (they appear only as data-directory entries / resource counts). Imports are read from the import directory and thunks; forwarded exports are reported as forwarder strings, not resolved.
- **ELF:** dynamic symbols come from `.dynsym`; `.symtab` is not used for triage exports or disasm symbol lookup. Strip binaries with no section headers get segments, interpreter, and entry point, but dynamic tags/relocations/symbols that require section tables are not reconstructed from `PT_DYNAMIC` alone. Architecture-specific relocation names cover x86, x86-64, ARM, AArch64, and RISC-V; other types fall back to `RELOC_<n>`.
- **Mach-O:** universal binaries report all slices but only slice 0 is parsed in depth. Chained fixups, export tries, `LC_DYLD_INFO`, code signatures, and `LC_UNIXTHREAD` entry extraction are future work; an executable without `LC_MAIN` reports `entry_point: 0` and `disasm(..., "entry")` returns `entry_point_not_available`.
- **YARA-lite is not YARA.** There are no hex byte patterns, modules, `filesize`/`pe` sections, `at`/`in` constraints, or includes. Regex uses Python `re` semantics on a latin-1 view; a hostile regex can be slow, so only feed rules you trust.
- **`disasm` scope.** Depends on Capstone; architecture/mode mapping covers common x86/x86-64, ARM/Thumb/ARM64, MIPS, PowerPC, RISC-V, s390x, SPARC, m68k, BPF, and LoongArch targets, and returns `unsupported_arch` or `disasm_failed` cleanly otherwise. It disassembles linearly from one seed address; it is not a control-flow-aware function dumper.
- **IOC extraction is heuristic.** It scans printable ASCII and UTF-16LE strings, filters common file-extension TLD false positives (`.dll`, `.exe`, `.so`, `.json`, `.php`, ...), and parses URL/email hostnames explicitly so paths do not become domains. It does not defang output, validate reputation, or decode base64/UTF-32/other code pages.
- **Output caps and parser limits:** `strings` returns at most 5000 results and 4096 chars per value, and bounds scanned candidates (100k candidates / 4M chars); `ioc_extract` inspects at most 4096 chars per string and 50k candidates (`truncated` flag); `entropy_map` lists 4096 blocks (stats/peaks cover the whole file); ELF dynsym imports/exports 5000 each; relocations 5000 entries; YARA-lite 1000 hits per pattern. Parser amplification guards cap PE imports at 4096 functions / 512 descriptors per file (structured `import_limit_exceeded`), bound per-file section/segment entropy hashing to 16 MiB with caching and `entropy_sampled`/`entropy_skipped` flags, cap ELF/Mach-O section tables at 4096, and cap Mach-O symbol scanning at 200k entries plus 128 recorded load commands (`load_commands_truncated`). Capped results carry `truncated` flags. Each MCP tool result is returned in one response, so very large binaries produce bounded results by design.
- **Not a security boundary.** The server reads whatever path the calling agent sends, with your user's permissions. stdio only, local only — do not bridge it to untrusted remote callers without your own path policy.

## Testing

```bash
python -m unittest discover -s tests -v
# or, if you prefer pytest:
pytest
```

- **79 tests** (stdlib `unittest`; pytest-compatible), no network, no downloaded samples. `tests/fixtures/gen_fixtures.py` synthesizes valid PE32/PE32+, ELF32/ELF64 little-endian, ELF64 big-endian s390x, Mach-O 32-bit big-endian PowerPC, Mach-O 64-bit x86-64, a universal Mach-O with two slices, ASCII+UTF-16LE IOC blobs, and malformed inputs, byte by byte. `tests/test_hardening.py` adds regression tests for regex backtracking/parser bombs, malformed JSON-RPC lines and strict JSON, NUL paths, PE import bombs, overlapping-section entropy budgets, Mach-O symbol/load-command caps, and large-input bounds.
- **Coverage:** all parsers (PE32/PE32+, ELF 32/64 and both endiannesses, thin/fat Mach-O), every analysis tool including overlapping YARA-lite matches, regex conditions, rule errors and output caps, every CLI command in human and `--json` modes, and the MCP server round-trip over real pipes (`initialize` → `notifications/initialized` → `ping` → `tools/list` → `tools/call` for all nine tools, protocol errors, tool errors, batches, parse errors).
- **Robustness checks** truncate each fixture at many boundaries and flip bytes, requiring parsers to either succeed or raise `BinaryFormatError` — never leak raw exceptions.
- **`disasm`** has a deterministic fake-Capstone unit test plus an optional real-Capstone test that is skipped when the extra is not installed. The Capstone-missing path is always tested with a patched import.
- **CI** (`.github/workflows/ci.yml`) runs the suite on Ubuntu, Windows, and macOS for Python 3.10, 3.12, and 3.13, both before and after installing optional Capstone, then smoke-tests the `binlens` and `binlens-mcp` console scripts.

If no Python is available on your machine, nothing here is verified; on Python 3.10+ the commands above are the full check.

## Security and privacy

- **Nothing leaves your machine.** No sockets, no telemetry, no package-version checks, no VirusTotal lookups.
- **Read-only.** binlens opens target files with `rb` and only computes over bytes. It never writes next to a sample, sets no hooks, and executes nothing from the target.
- **No shell interpolation.** Tool arguments are JSON values; MCP argument keys are validated against each tool's schema (`additionalProperties: false`); unexpected keys and missing required keys are rejected before any file I/O.
- **Regex input is validated early** and produces `invalid_argument` with the compiler message.
- This is a local developer tool, not a hardened multi-tenant service. Run it under the account whose files you are willing to let the agent read.

## Roadmap

**Shipped in 0.1.0**

- [x] Pure-Python PE32/PE32+, ELF 32/64 (LE/BE), Mach-O thin/fat parsers with bounds-checked structured errors
- [x] MCP stdio server (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, batches, protocol-version echo/fallback)
- [x] Nine tools: `triage`, `strings`, `imports`, `entropy_map`, `hexdump`, `disasm`, `ioc_extract`, `diff`, `scan_yara_lite`
- [x] CLI with human tables and `--json` on every command
- [x] Synthesized cross-platform fixtures, 79-test unittest suite, CI matrix, example configs and demo script

**Next**

- [ ] PE: delay-load imports, Authenticode certificate table summary, version/manifest resource decoding, TLS callbacks
- [ ] ELF: `PT_DYNAMIC`-only parsing for section-header-stripped binaries, `.symtab` + DWARF-less function symbols for `disasm`, GNU build-id notes, symbol versions
- [ ] Mach-O: export trie + chained fixups, `LC_UNIXTHREAD` entry extraction, selectable universal slice (`slice=1`) and per-slice triage
- [ ] YARA-lite: hex byte patterns `{ 4D 5A ?? 00 }`, `any of ($a*)` sets, `at`/`in` offset constraints, regex timeout guard
- [ ] `diff`: fuzzy function/basic-block matching for stripped variants, section content hashes, optional normalized-edit-distance mode
- [ ] Optional richer extras kept out of core: `lief`/`pefile` cross-check tests, MCP resources for repeated samples, SARIF/JSONL export for incident notes
- [ ] Publish to PyPI and add a `uvx` one-liner

Ideas and PRs are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Related: sentinel-rt, skein

binlens-mcp is built by the same crew as:

- **[sentinel-rt](https://github.com/k1yr5/sentinel-rt)** — runtime guardrails for agents that act on real systems. Use it to bound what an agent can do; use binlens-mcp to help it understand what it is looking at.
- **[skein](https://github.com/k1yr5/skein)** — reproducible, inspectable agent workflows. Pair it with binlens-mcp when binary triage needs to be a repeatable step instead of a one-off chat.

If you are building the "agent that actually operates software" stack, these three are designed to sit side by side.

## Star the repo

If binlens-mcp saved you a VM, replaced a five-tab `file`/`strings`/`objdump`/`ent`/`yara` shuffle, or finally gave your agent an answer about that mystery binary:

**⭐ [Star k1yr5/binlens-mcp](https://github.com/k1yr5/binlens-mcp)**, share it with one agent builder, and open an issue with the parser or tool you want next. A star is the fastest way to fund the next fixture and the next parser.

## License

[MIT](LICENSE) © 2026 binlens-mcp contributors.
