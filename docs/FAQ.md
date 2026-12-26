# Frequently Asked Questions

Twelve questions we actually get about `binlens-mcp` — answered with the details that matter when
you are pointing an AI agent at untrusted files.

1. [Does binlens-mcp execute the binaries I analyze?](#1-does-binlens-mcp-execute-the-binaries-i-analyze)
2. [Which binary formats does it support?](#2-which-binary-formats-does-it-support)
3. [Does it handle 32-bit, 64-bit, big-endian, and universal binaries?](#3-does-it-handle-32-bit-64-bit-big-endian-and-universal-binaries)
4. [Does it work on stripped binaries?](#4-does-it-work-on-stripped-binaries)
5. [Is capstone required?](#5-is-capstone-required)
6. [What happens with large files?](#6-what-happens-with-large-files)
7. [Which MCP protocol version and transport does it use?](#7-which-mcp-protocol-version-and-transport-does-it-use)
8. [Is it safe to read untrusted samples with it?](#8-is-it-safe-to-read-untrusted-samples-with-it)
9. [Can it analyze zipped samples?](#9-can-it-analyze-zipped-samples)
10. [What exactly is `imphash_lite`, and is it compatible with pefile's imphash?](#10-what-exactly-is-imphash_lite-and-is-it-compatible-with-pefiles-imphash)
11. [How many false positives should I expect?](#11-how-many-false-positives-should-i-expect)
12. [How do I add a new tool or rule?](#12-how-do-i-add-a-new-tool-or-rule)

---

## 1. Does binlens-mcp execute the binaries I analyze?

**No. Never.** Every tool reads a regular file as bytes (`open(path, "rb")`) after a regular-file
check and parses it with Python's `struct` and arithmetic. There is no code path that executes,
loads, maps as executable, emulates, or writes a sample back to disk.

- `triage`, `imports`, `strings`, `entropy_map`, `ioc_extract`, `diff`, and `scan_yara_lite` only
  inspect bytes and derived strings.
- `disasm` uses optional `capstone` as a **decoder library** on the requested byte window; it does
  not run the code.
- There is no network code. URLs, IPs, domains, and emails found in a sample are returned as
  strings and never resolved, fetched, or checked against a reputation service.
- The MCP server is stdio-only: it opens no socket and has no authentication.

"Does not execute" is not the same as "safe to point at anything". See
[question 8](#8-is-it-safe-to-read-untrusted-samples-with-it) for the operational precautions.

## 2. Which binary formats does it support?

Three native executable formats, each with a pure-Python parser:

| Format | What is parsed |
| --- | --- |
| **PE/COFF** (`MZ` + `PE\0\0`) | PE32 and PE32+ DOS/COFF/optional headers, data directories, section table with entropy, imports (by name and ordinal), exports (including forwarders), resource-tree summary, image base, subsystem, linker version, COFF timestamp |
| **ELF** (`\x7fELF`) | ELF32/ELF64, little- or big-endian: header, program and section headers with entropy, `DT_NEEDED` / `DT_SONAME` / `RPATH` / `RUNPATH`, interpreter, dynamic symbol table split into imports and exports, relocations with symbol names |
| **Mach-O** (all four magics, plus fat/universal) | Thin 32/64-bit images in either endianness: header, segments and sections with entropy, `LC_MAIN` entry point, load commands, dylibs, install name, symbols split into imports and exports. Fat binaries list every slice and report detail for the first slice |

**Not supported:** .NET metadata, Java class files (the `CAFEBABE` magic is explicitly rejected as
ambiguous with fat Mach-O), APKs, JavaScript/Electron, firmware, archives, object files, and
anything else. Unrecognized input produces a structured `unsupported_format` error with a
`magic_hex` prefix, not a traceback.

Format requirements differ per tool:

| Tool | Requires a recognized PE/ELF/Mach-O? |
| --- | --- |
| `triage`, `imports`, `diff`, `disasm` | **Yes** (both files for `diff`) |
| `strings`, `entropy_map`, `hexdump`, `ioc_extract`, `scan_yara_lite` | **No** — they work on any file |

For a deep-dive beyond triage (decompilation, function recovery, non-native targets), see
[COMPARISON.md](COMPARISON.md).

## 3. Does it handle 32-bit, 64-bit, big-endian, and universal binaries?

Yes, with one Mach-O caveat.

- **PE:** PE32 (`0x10b`) and PE32+ (`0x20b`), always little-endian. The architecture is decoded from
  the COFF machine field (x86, x86-64, ARM, ARM64, RISC-V, LoongArch, MIPS, PowerPC, IA-64, and
  others), so the report says `bits: 32` or `64` and the matching `arch`.
- **ELF:** ELF32 and ELF64, little-endian (`EI_DATA=1`) and big-endian (`EI_DATA=2`), any machine
  value; `arch` is named for common machines (x86, x86-64, ARM, AArch64, MIPS, PowerPC, RISC-V,
  s390/s390x, SPARC, LoongArch, …) and falls back to `machine_<N>` otherwise.
- **Mach-O:** thin 32-bit and 64-bit images in both little- and big-endian byte orders.
- **Fat/universal Mach-O:** `triage` sets `universal: true`, lists every slice in `slices`
  (`arch`, `cputype`, `cpusubtype`, `offset`, `size`, `align`), and parses **slice 0** for all other
  details. Other slices are listed but not parsed, and no tool lets you select slice 1 directly —
  extract the slice you want first if you need its detail.

`disasm` adds a second layer: capstone must support the architecture (x86/x86-64, ARM/Thumb/ARM64,
MIPS, PowerPC, RISC-V, BPF, s390x, SPARC, m68k, LoongArch). Unsupported architectures return an
`unsupported_arch` error that names the missing capstone constant.

## 4. Does it work on stripped binaries?

**Yes for everything except symbol-name lookups in `disasm`.** Stripping removes symbol names, not
headers, sections, imports, or strings.

- `triage`, `imports`, `strings`, `entropy_map`, `ioc_extract`, `diff`, and `scan_yara_lite` do not
  depend on symbol tables. PE imports come from import descriptors; ELF imports/exports come from
  `.dynsym` (which stripping keeps because the dynamic loader needs it); Mach-O imports/exports
  come from the symbol/export tables the loader uses.
- `disasm` accepts several target forms that do not need symbols:
  - `"entry"` (also `"entrypoint"`, `"entry_point"`, `"_start"`) — the PE entry-point RVA + image
    base, ELF `e_entry`, or Mach-O `LC_MAIN` entry;
  - a file offset — `"0x200"`, `"offset:0x200"`, or an integer;
  - a virtual address — `"vaddr:0x401000"` (or a bare number too large to be a file offset that
    maps to a section/segment).
- A **symbol name** (`"fixture_export"`) is resolved only from export tables: the PE export
  directory, ELF `.dynsym` **exports** (not `.symtab`), and Mach-O export symbols. If the name is
  missing you get `symbol_not_found` with up to 20 available exports as a hint.

What you do **not** get on a stripped binary: function-boundary recovery, cross-references, string
xrefs, or a call graph. `binlens-mcp` is not a disassembler suite; if entry-point disassembly shows
a small loader, that is a cue to bring in Ghidra, IDA, or rea (see [COMPARISON.md](COMPARISON.md)).

## 5. Is capstone required?

**No — only the `disasm` tool needs it, and it is an optional extra.**

- Core install: `pip install binlens-mcp` has **zero third-party runtime dependencies**. The parsers
  are pure Python standard library.
- With disassembly: `pip install "binlens-mcp[disasm]"` (or `pip install capstone` into the same
  environment your MCP client launches).
- Without capstone, the other eight tools work normally. Calling `disasm` returns a structured error
  instead of a traceback:

```json
{
  "error": {
    "code": "capstone_missing",
    "message": "Disassembly requires the optional 'capstone' package, which is not installed. Install it with: pip install capstone  (or: pip install \"binlens-mcp[disasm]\")",
    "details": {
      "install": "pip install capstone",
      "install_extra": "pip install \"binlens-mcp[disasm]\"",
      "resolved_target": {
        "kind": "symbol",
        "input": "entry",
        "symbol": "entry",
        "file_offset": 512,
        "file_offset_hex": "0x200",
        "virtual_address": 5368713216,
        "virtual_address_hex": "0x140001000"
      }
    }
  }
}
```

The CLI prints `binlens: error [capstone_missing]: …` plus `hint: pip install capstone` on stderr
and exits with status 1. When capstone is present, `disasm` decodes up to 256 instructions
(default 16) from the resolved target and reports `capstone_version`, the resolved target, and each
instruction's address, raw bytes, mnemonic, operands, and text. If you install capstone into a
different Python than the one your MCP client launches, the client will still see
`capstone_missing` — install it into the environment that runs `binlens-mcp`.

## 6. What happens with large files?

It depends on the tool. Two stream or seek; the rest load the whole file into memory.

| Tool | Memory behavior | Built-in bounds |
| --- | --- | --- |
| `entropy_map` | **Streams** the file in fixed-size blocks (default 4,096 bytes; allowed 16 – 1,048,576) | At most 4,096 blocks are listed in `blocks` (`blocks_truncated: true`, `returned_blocks` tells you how many); `top_peaks`, `mean_entropy`, `min_entropy`, `max_entropy`, `overall_entropy`, and `high_entropy_blocks` cover the **whole** file |
| `hexdump` | **Seeks** to `offset` and reads only the requested range | `length` 1 – 65,536 bytes (default 256); clamped to EOF with `truncated: true`; offset must be inside the file |
| `triage`, `imports`, `diff`, `disasm` | Read the full file (both files for `diff`) | Parser table counts are capped (for example 1,024 import descriptors, 8,192 thunks per DLL, 10,000 export symbols, 10,000 resource entries); section raw ranges must lie inside the file |
| `strings` | Reads the full file | At most 5,000 results (`truncated: true`); `min_len` up to 1,024 |
| `ioc_extract` | Reads the full file, scans all ASCII + UTF-16LE runs ≥ 4 chars | Unique indicators are deduplicated; there is no indicator cap |
| `scan_yara_lite` | Reads the full file; for regex patterns it also builds a latin-1 text copy; for `nocase` literals a lowercased copy | ≤ 1,000 rules, ≤ 512 patterns per rule, ≤ 1,000 hits per pattern, preview ≤ 200 chars |
| `disasm` | Reads the full file, then decodes a window of at most `max(16, count × 16)` bytes | `count` 1 – 256 |

There is **no built-in file-size cap**. A multi-gigabyte sample can exhaust RAM in `triage`,
`strings`, `ioc_extract`, `scan_yara_lite`, or `diff` even though parsing is otherwise bounded. For
bulk work, cap file sizes, run inside a memory-limited worker/container, or stick to `entropy_map`
and `hexdump` on very large files. Memory behavior is also documented in
[SECURITY.md](../SECURITY.md).

## 7. Which MCP protocol version and transport does it use?

- **Protocol version:** `2024-11-05` by default. During `initialize`, if the client supplies a
  `protocolVersion` string, the server echoes it back; if none is supplied, it replies with
  `2024-11-05`. It implements the classic tool surface: `initialize`, `notifications/initialized`,
  `ping`, `tools/list`, and `tools/call`, advertising
  `capabilities.tools.listChanged: false`.
- **Transport:** stdio only. Requests and responses are **newline-delimited JSON-RPC 2.0** over
  stdin/stdout — one UTF-8 JSON object per line, `\n`-terminated, written compact
  (`separators=(",", ":")`). It does **not** use LSP-style `Content-Length` framing, and it is not
  a Streamable HTTP or SSE server.
- **Notifications:** messages without an `id` (such as `notifications/initialized`) get no response.
  Requests are answered in the order received; batches (JSON arrays) are supported.
- **Not implemented:** MCP resources, prompts, sampling, elicitation, roots, logging, progress,
  cancellation, and server-initiated requests. Unknown methods return JSON-RPC `-32601`
  (`Method not found`).
- **Tool errors vs protocol errors:** expected analysis failures return a normal `tools/call`
  result with `isError: true` and `structuredContent.error`; protocol violations (malformed JSON,
  unknown tool, bad params) return JSON-RPC `error` objects (`-32700`, `-32600`, `-32601`,
  `-32602`, `-32603`). The full transcript is in [MCP_SETUP.md](MCP_SETUP.md).

Newer clients that negotiate downward or accept the classic handshake work unchanged. One
client-specific note: **OpenCode V2** probes servers for the 2026-07-28 revision before falling
back; set `"protocol": "legacy"` on the server entry to skip that probe (see
[MCP_SETUP.md](MCP_SETUP.md#opencode)).

## 8. Is it safe to read untrusted samples with it?

It removes a large class of risk — the sample is never executed, loaded, or written, and there is
no network code — but it is **not a sandbox**, and hostile input is the normal case. Practical
guidance, aligned with [SECURITY.md](../SECURITY.md):

- **Isolate samples.** Keep unknown binaries in a dedicated analysis VM or quarantine folder that
  is excluded from backup sync and marked non-executable (a Windows ACL that denies execute, or
  `chmod 000` / a `noexec` mount on Linux/macOS). Renaming `.exe` to `.bin` prevents double-clicks
  but is not a security control.
- **Run unprivileged.** Do not run the MCP server or CLI as administrator/root, and do not point it
  at directories mixing samples with credentials or production data. The server can read any
  regular file the process user can read; it has no authentication and opens no socket.
- **Mind memory.** Most tools read the whole file into RAM (see [question 6](#6-what-happens-with-large-files)).
  Cap sample sizes or run under a memory limit.
- **Treat output as hostile data.** Strings, section names, symbols, and metadata come from the
  sample. They can contain terminal escape sequences or text engineered to look like instructions
  to an AI agent ("prompt injection"). Keep tool output clearly delimited as untrusted data, never
  follow instructions found inside a sample, and never `eval` tool output.
- **Regex rules are semi-active.** Literal patterns are safe, but regexes from untrusted rule packs
  run in Python's `re` engine, where a crafted pattern can burn unbounded CPU on attacker-controlled
  text. Bundled rules use bounded repetitions, and the scanner caps rule/pattern/hit counts and
  preview length, but review third-party packs and run large scans under a timeout.
- **Defang before sharing.** Replace `http` with `hxxp`, bracket dots in domains and IPs, and strip
  credentials before pasting results into issues or chat.
- **Report parser bugs privately.** Any input that produces an unhandled Python traceback, hang, or
  disproportionate resource use from a tiny file is in scope for a security report. Do not open a
  public issue with exploit details; use the repository's private vulnerability reporting as
  described in [SECURITY.md](../SECURITY.md). Never attach live malware — a generator script or hex
  dump of the relevant bytes is preferred.

## 9. Can it analyze zipped samples?

Not directly. **`binlens-mcp` never unpacks archives, and it does not read ZIP, 7z, RAR, or CAB
containers.**

- `triage`, `imports`, `diff`, and `disasm` require a PE, ELF, or Mach-O file. Pointed at a ZIP,
  they return `unsupported_format` (for a ZIP the reported `magic_hex` starts with `504b0304`, the
  `PK\x03\x04` local file header signature).
- `strings`, `entropy_map`, `hexdump`, `ioc_extract`, and `scan_yara_lite` accept **any** file, so
  they will happily scan the raw ZIP bytes. Stored (uncompressed) entries can leak readable
  filenames and strings that way; deflated or encrypted entries will look like compressed data —
  high entropy, few readable strings.
- There is no directory or recursive mode, and no tool writes extracted files anywhere.

Recommended workflow: extract the archive inside your isolated analysis VM or quarantine folder,
then pass the extracted file's path to `triage`. For samples kept encrypted at rest (for example a
password-protected ZIP used for storage), extract only when you are ready to analyze, in that same
isolated location.

## 10. What exactly is `imphash_lite`, and is it compatible with pefile's imphash?

`imphash_lite` is binlens's own **import fingerprint**: the MD5 of a comma-joined list of
lowercased import tokens. It is similar in spirit to pefile's imphash for PE files, but it is
**not byte-compatible** — do not compare it against public imphash feeds or pefile output.

| Format | Tokens, in order | Example token |
| --- | --- | --- |
| PE | For each imported function in each DLL: `<dll stem>.<function>`; ordinal imports become `<dll stem>.ordinal<N>`. `<dll stem>` is the lowercase DLL file name without its extension. | `kernel32.exitprocess`, `ws2_32.ordinal115` |
| ELF | Each `DT_NEEDED` library as `lib:<name>`, then each undefined dynamic symbol as `sym:<name>` | `lib:libc.so.6`, `sym:puts` |
| Mach-O | Each `LC_LOAD_DYLIB` as `lib:<name>`, then each undefined external symbol as `sym:<name>` | `lib:/usr/lib/libsystem.b.dylib`, `sym:_puts` |

Details worth knowing:

- The hash is `md5(",".join(tokens).encode("utf-8")).hexdigest()`. With zero imports the token list
  is empty and the hash is the MD5 of the empty string (`d41d8cd98f00b204e9800998ecf8427e`).
- Tokens are sorted only by their natural table order (descriptor/thunk order for PE, `DT_NEEDED`
  then symbol order for ELF, dylib then symbol order for Mach-O) — reordering imports in the table
  can change the hash, while `diff` compares the token **sets** and is order-insensitive.
- `triage` returns `imphash_lite` and `import_token_count`; `imports` adds
  `import_fingerprint_tokens` (the first 2,000 tokens, with `import_fingerprint_tokens_truncated`)
  so you can see what was hashed.
- Real examples from the demo fixtures: the 64-bit PE fixture hashes to
  `f9ade0aa18f660a34a4fa23392e21838` (token `kernel32.exitprocess`); its variant, which adds
  `kernel32.sleep`, hashes to `a3b183a3587e60809b7099ba787a3790`.
- MD5 is not collision-resistant against a motivated adversary, and unrelated programs built with
  the same runtime often share import patterns. Treat `imphash_lite` as a clustering and diff
  helper, not proof of family.

## 11. How many false positives should I expect?

More than the word "detection" might suggest — and that is by design. Outputs are **triage leads,
not verdicts**. The places where noise shows up:

- **`likely_packed` and `packing_suspected`.** `triage.likely_packed` is true when the whole-file
  entropy is ≥ 7.2 bits/byte *or* any section is ≥ 7.2. High-entropy overlays, compressed
  resources, installers, media-rich apps, and encrypted sections all trip it. In
  [SHOWCASE.md](SHOWCASE.md) Workflow 2, `likely_packed: true` comes entirely from a 64 KiB overlay
  while every section is below 2.4 bits/byte. Always confirm with `high_entropy_sections`,
  `entropy_map` peaks, and section layout.
- **`ioc_extract`.** Matches are regex-based on ASCII and UTF-16LE strings. Common file-extension
  TLDs are filtered out of domains (`KERNEL32.dll`, `config.json`, `document.pdf`), and invalid IPv4s
  like `999.1.2.3` are rejected, but domains are collected independently of URL/email context
  (so mail domains appear under `domains`), and version strings or slash-heavy text can occasionally
  look like paths or domains. There is no reputation check, so benign infrastructure and
  documentation ranges (as in our synthetic fixtures) appear alongside real indicators.
- **`scan_yara_lite`.** A rule with `condition: any of them` over a common string (`http://`,
  `Mozilla`, `powershell`) will hit many benign files. Conditions such as `all of them` or
  `2 of them`, distinctive literals, `wide` where appropriate, and metadata notes reduce noise. The
  65 bundled rules in [`rules/`](../rules/README.md) are curated triage leads with descriptions and
  false-positive notes, not a malware verdict engine; they use a JSON schema and must be adapted to
  `scan_yara_lite` (see that README).
- **`imphash_lite`.** Shared runtimes and frameworks produce identical or colliding import
  fingerprints across unrelated software. Equal hashes mean "worth comparing"; they do not mean
  "same malware".
- **`diff`.** The similarity score is structural. Section-name Jaccard is coarse (most PEs share
  `.text`/`.rdata`/`.data`/`.rsrc`), and import Jaccard is volatile on small import tables: in
  Workflow 4, adding one import to a one-import sample drops the import score to 0.5 and the
  overall score from 1.0 to 0.825. Different code that reuses the same sections and imports can
  score "similar"; refactored code with a rewritten import table can score lower.

How to stay grounded: corroborate with SHA-256, check the structural detail behind every score
rather than the label alone, use `hexdump` offsets to verify rule hits, and treat every result as
"here is evidence to look at next" rather than "clean" or "malicious".

## 12. How do I add a new tool or rule?

### Adding an MCP tool (and matching CLI command)

1. **Write the analysis function** in `src/binlens_mcp/analysis.py` (or a new module imported by it):
   - Validate arguments with the helpers in `util.py` (`check_path_argument`, `require_int`,
     `require_str`); booleans are rejected for integer arguments.
   - Read files with `read_binary()` / `open_binary()` so OS errors become structured
     `FileAccessError` values; raise `InvalidArgument`, `BinaryFormatError`, or another
     `BinLensError` subclass for expected failures. Never let a bare exception escape for malformed
     input.
   - Return a plain JSON-serializable `dict`. Cap result sizes (see `MAX_STRING_RESULTS`,
     `MAX_ENTROPY_BLOCKS`, `HEXDUMP_MAX_LENGTH`) and never execute, load, write, or make network
     requests with sample bytes. Runtime code must stay standard-library-only; optional third-party
     packages (like `capstone`) must be imported lazily inside the function and produce a
     structured error when missing.
2. **Register the tool** in `src/binlens_mcp/mcp_tools.py`:
   - Add a definition to `TOOL_DEFINITIONS` with `name`, `description`, `inputSchema`
     (use `_object_schema` and keep `additionalProperties: false`), and `annotations`
     (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
     for a pure read-only tool).
   - Add the handler to the `TOOL_HANDLERS` map. `call_tool` already checks unknown arguments and
     missing required arguments before dispatching.
3. **Expose it on the CLI** (expected for feature parity): in `src/binlens_mcp/cli.py`, add a
   subparser in `build_parser()`, dispatch in `_run()`, and a human renderer in `RENDERERS`; call
   `_add_json_flag(parser)` so `--json` works with the new command too.
4. **Add tests** under `tests/`: success path, error shapes (wrong type, missing file, malformed
   input), limit/truncation behavior, `call_tool()` dispatch, and the CLI `--json` output. Build
   samples with synthetic fixtures (see `tests/fixtures/gen_fixtures.py`) or hand-crafted bytes —
   never commit real malware.
5. **Update docs**: `CHANGELOG.md`, the README tool table, `docs/MCP_SETUP.md` (tool catalogue), and
   `docs/SHOWCASE.md` if the workflow deserves an example. Then run the test suite and open a pull
   request using the repository template.

### Adding a YARA-lite rule or a bundled rule-pack entry

- **One-off rule:** write YARA-lite source or a structured rule object and pass it to
  `scan_yara_lite` (`binlens scan sample.bin --rules my.yar` from the CLI; the rules file must be
  UTF-8, and a leading BOM is skipped). Supported pieces: literal strings with `nocase`, `ascii`, `wide`
  (`utf16le`); Python regexes with `i`, `m`, `s`; `meta`, `tags`; conditions using
  `any/all/none of them`, `N of them`, `$id`, `and`, `or`, `not`, parentheses, `true`, `false`.
  Keep regex repetitions bounded to avoid catastrophic backtracking.
- **Bundled pack:** the files in `rules/` are scanner-neutral JSON packs (not YARA-lite source). Add
  a rule following the schema and ID conventions in
  [`rules/README.md`](../rules/README.md) (for example the next free `PACK-0xx` ID — never renumber
  or reuse IDs), include severity, tags, a description, and false-positive notes, then translate
  to `scan_yara_lite` input via the mapping described in that README. Rule-pack issues and
  proposals have their own GitHub issue form.

---

Still stuck, or found something wrong? Open an issue using the repository's bug report, feature
request, or rule-pack templates. Security problems go through private reporting, not public issues
(see [SECURITY.md](../SECURITY.md)).
