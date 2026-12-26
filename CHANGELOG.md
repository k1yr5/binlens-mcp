# Changelog

All notable changes to binlens-mcp are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- YARA-lite string literals now match the raw byte for `\xNN` escapes at or above `0x80`
  (they were UTF-8 encoded as U+0080..U+00FF before, so `$a = "\x90"` never matched byte `90`).
  `wide`/`utf16le` on its own now searches UTF-16LE only unless `ascii` is also listed, matching
  YARA and the structured `wide: true, ascii: false` fields.
- `scan_yara_lite` and `binlens scan --rules` accept rule text that starts with a UTF-8 BOM,
  as written by Windows PowerShell 5.1 and some Windows editors.
- The regex safety scanner now recognises `{,n}` and `{,}` repetition counts. Python's `re`
  reads both as quantifiers (0 to n, 0 to unbounded), but the scanner only matched `{m,n}`
  with a minimum, so nested or unbounded patterns written that way (`(a+){,}`, `a{,999999}`)
  passed validation and compiled. They are rejected like `(a+)+` now.

## [0.1.0] - 2026-12-25

First public release: static binary triage for coding agents over MCP, plus a matching CLI.

### Added

- **MCP server** (`binlens serve`): newline-delimited JSON-RPC 2.0 over stdio with the `initialize`
  handshake, `ping`, `tools/list`, and `tools/call`. Tool definitions carry read-only annotations,
  and expected failures come back as structured tool errors (`isError: true`) instead of tracebacks.
- **MCP tools and matching CLI commands**:
  - `triage` - format, headers, sections, hashes, and an import-hash summary.
  - `strings` - printable ASCII and/or UTF-16LE strings with offsets, minimum length, and optional
    regex filter.
  - `imports` - format-appropriate import, export, library, and relocation information.
  - `entropy_map` - per-block Shannon entropy profile with the highest-entropy peaks.
  - `ioc_extract` - URLs, IPv4 addresses, domains, registry keys, email addresses, and file paths.
  - `diff` (`diff_binaries`) - header, section-name, and import comparison of two binaries with an
    overall similarity score.
  - `hexdump` - bounded hex and ASCII dump of any byte range.
  - `scan_yara_lite` - dependency-free YARA-lite engine that matches literal strings
    (`nocase`, `ascii`, `wide`/`utf16le`) and Python regular expressions against raw bytes, with
    `any/all/none of them`, `N of them`, and boolean conditions, returning byte offsets and hits.
  - `disasm` - disassembly around a symbol or offset using optional `capstone`; returns a clear
    structured error when capstone is not installed.
- **Parsers** (pure Python, standard library only):
  - PE/COFF (PE32 and PE32+) with DOS, COFF, and optional headers, data directories, section table,
    imports, exports including forwarders, and a resource-tree summary.
  - ELF (32/64-bit, little or big endian) with program and section headers, dynamic symbols,
    `DT_NEEDED`/`DT_SONAME`/`RPATH`/`RUNPATH`, and relocation sections.
  - Mach-O (thin 32/64-bit either endianness, plus fat/universal headers with slice table and
    first-slice detail) with segments, sections, `LC_MAIN`, dylibs, and symbol imports/exports.
- **Rule packs** in `rules/` with 65 rules: `packers.json` (16), `crypto-constants.json` (6),
  `suspicious-apis.json` (15), `network-indicators.json` (10), and `ransomware-notes.json` (18).
  `rules/README.md` documents the JSON pack schema, matching semantics, cluster tags, and how to
  translate packs for `scan_yara_lite`.
- **CLI**: `binlens` with `triage`, `strings`, `imports`, `entropy`, `ioc`, `diff`, `hexdump`,
  `disasm`, `scan`, and `serve` subcommands, human-readable or `--json` output, and `--version`.
- **Project documentation and templates**: `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.1), `CHANGELOG.md`, GitHub issue forms for bug reports, feature requests, and rule
  pack issues or proposals, and a pull request template.
- **Test fixtures**: a generator for synthetic minimal PE, ELF, and Mach-O samples so tests never
  depend on real malware.

### Security

- Samples are opened read-only as regular files and only parsed as bytes; nothing is executed,
  loaded, or written.
- Parsers use bounded table and entry limits and raise structured errors on malformed or truncated
  input; the rule scanner caps rules, patterns, hits per pattern, and preview length.
- Runtime has no third-party dependencies; `capstone` is optional and used only for `disasm`.
