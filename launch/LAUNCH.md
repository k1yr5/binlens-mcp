# Launch kit — binlens-mcp

Everything below assumes the repository lives at `https://github.com/starforge-crew/binlens-mcp`. If you publish under a different owner or name, update links in `README.md`, `pyproject.toml`, and these drafts first.

Pre-flight checklist:

- [ ] `python -m unittest discover -s tests -v` is green with and without `capstone` installed.
- [ ] `pip install -e .` in a clean venv exposes `binlens` and `binlens-mcp`, and all four example MCP configs start a session.
- [ ] Publish `binlens-mcp` to PyPI (or switch the install lines to "from source" until it is live).
- [ ] Create a `v0.1.0` tag + GitHub release; upload nothing containing real malware.
- [ ] Generate a short terminal GIF or asciinema: `python examples/demo.py samples/fixture_pe64.exe` (about 15 seconds).
- [ ] Pin a comment with the install command and docs link; answer parser edge cases with issues, not DM threads.

---

## 5 title hooks

1. **Your agent can read code. Give it eyes for everything else.**
2. **Reverse-engineer any binary from your coding agent, over MCP.**
3. **What if Claude Code could run `file`, `strings`, `objdump`, and `yara` in one tool call?**
4. **binlens-mcp: zero-dependency PE/ELF/Mach-O triage for coding agents**
5. **Agents can read your source. They can't read your binaries. Yet.**

Backups for Show HN: `Show HN: binlens-mcp – binary triage for coding agents over MCP` · `Show HN: A zero-dependency MCP server that reads PE, ELF, and Mach-O`.

---

## Show HN

**Title:** Show HN: binlens-mcp – binary triage for coding agents over MCP

**URL:** https://github.com/starforge-crew/binlens-mcp

**Body:**

Hi HN,

Coding agents are great at reading source code and almost helpless when you hand them a binary. `file` gives one line, `strings` gives ten thousand, `objdump` gives a wall of text, and the agent has to glue it together with shell pipelines it may not be allowed to run.

binlens-mcp is a stdio MCP server (plus a CLI) that gives Claude Code, Codex, OpenCode, and Cursor structured binary triage in one tool call. Point it at a PE, ELF, or Mach-O file and it returns JSON: format/arch/entry point, sections with entropy, MD5/SHA1/SHA256, `imphash-lite`, imports/exports, strings with byte offsets, entropy blocks and peaks, hex dumps, extracted IOCs, a similarity diff, YARA-lite rule hits, and optional Capstone disassembly.

What makes it a little different:

- **Zero runtime dependencies.** The PE, ELF, and Mach-O parsers are pure Python (`struct` and friends), so `pip install binlens-mcp` is the whole setup. Capstone is an optional extra only for `disasm`; without it you get a structured error with the install command.
- **Structured errors, not tracebacks.** Garbage files, truncated headers, and bad arguments come back as stable codes (`unsupported_format`, `invalid_pe`, `capstone_missing`, ...). The test-suite truncates and mutates every fixture to make sure raw `struct.error` never leaks.
- **Local and read-only.** No sockets, no uploads, no execution. Tool schemas reject unknown arguments. It opens files `rb` and does math on bytes.
- **Deterministic fixtures.** No real malware in the repo: `tests/fixtures/gen_fixtures.py` synthesizes valid PE32/PE32+, ELF32/ELF64 (little and big endian), thin and fat Mach-O, and ASCII/UTF-16LE IOC blobs byte by byte, so the suite runs identically on Linux, macOS, and Windows.

Try it in about 30 seconds:

```bash
pip install binlens-mcp
claude mcp add binlens -- binlens-mcp serve
python tests/fixtures/gen_fixtures.py --out samples   # from a git clone; or point it at your own binary
binlens triage samples/fixture_pe64.exe
python examples/demo.py samples/fixture_pe64.exe      # watch the MCP round-trip
```

Example output (trimmed):

```
Format:        PE (x86-64, 64-bit, little-endian)
Entry point:   0x140001000
imphash-lite:  f9ade0aa18f660a34a4fa23392e21838
Packed hint:   no
Sections
.text  | 0x1000 | 0x1c  | 0x200 | 0x200 | 0.5091 | CNT_CODE,MEM_EXECUTE,MEM_READ
.rdata | 0x2000 | 0xff  | 0x200 | 0x400 | 2.3174 | CNT_INITIALIZED_DATA,MEM_READ
.rsrc  | 0x3000 | 0x6f  | 0x200 | 0x600 | 0.6961 | CNT_INITIALIZED_DATA,MEM_READ
```

What it is deliberately **not**: a Ghidra/IDA replacement, a debugger, an unpacker, or a sandbox. It does first-pass triage and hands the agent offsets and facts to reason about. YARA-lite is a small string/regex engine inspired by YARA, not a full YARA implementation. ELF `.symtab`, Mach-O export tries, and PE delay imports are roadmap items; the README lists the edges.

The "why now" is simple: `rea` just took 2026's #1 repo spot (+508k stars) and MCP became the default way to plug agents into tools, yet compiled software is still mostly opaque to them. This is a small attempt to fix the "opaque" part without asking anyone to upload samples.

I'd love feedback on three things: (1) parser edge cases on real-world binaries you throw at it, (2) triage fields an agent consistently wants that aren't there yet, and (3) MCP client config quirks, especially on Windows. Issues and PRs welcome — and a star helps more people find it.

---

## X / Twitter thread

**1/**
Your coding agent can read code.
Give it eyes for everything else.

Today: binlens-mcp — an MCP server that lets Claude Code, Codex, OpenCode & Cursor triage PE, ELF, and Mach-O binaries locally.

Pure Python. Zero runtime deps. No uploads. 🧵

**2/**
Why now: `rea` just finished 2026 as GitHub's #1 repo (+508k stars), and MCP became the default way agents reach outside their sandbox.

Agents can read a dependency's source. They still can't tell you why `updater.exe` beacons. Binaries are the blind spot.

**3/**
One tool call → structured JSON:

• triage: headers, sections, entropy, hashes, imphash-lite
• strings + offsets (ASCII/UTF-16LE)
• imports/exports + ELF relocations
• entropy_map, hexdump, diff, IOC extract
• scan_yara_lite
• optional Capstone disasm

**4/**
Real output on the generated PE fixture:

Format: PE x86-64, 64-bit, little-endian
Entry point: 0x140001000
imphash-lite: f9ade0aa18f660a34a4fa23392e21838
Packed hint: no
.text 0.5091 · .rdata 2.3174 bits/byte

No shell pipeline. Just facts an agent can reason about.

**5/**
The parsers are pure stdlib Python (`struct`, `hashlib`, `json`, `re`).

PE32/PE32+ with imports, exports, resources. ELF 32/64, both endiannesses, dynsym + relocations. Mach-O thin + universal.

Capstone is optional — only for `disasm`, with a clean error when absent.

**6/**
Built for agents:

• failures are structured codes (unsupported_format, invalid_pe, capstone_missing)
• JSON Schemas reject unknown args
• read-only, local, no network, executes nothing
• tests synthesize their own PE/ELF/Mach-O fixtures — no real malware, any OS

**7/**
Install + wire it up in 30 seconds:

```
pip install binlens-mcp
claude mcp add binlens -- binlens-mcp serve
```

Codex, OpenCode, Cursor configs + a CLI (`binlens triage|strings|imports|entropy|ioc|diff|hexdump --json`) are in the README.

**8/**
It's v0.1.0: a fast triage layer, not a Ghidra replacement. Roadmap is in the README.

If you want your agent to stop guessing about binaries:
⭐ https://github.com/starforge-crew/binlens-mcp

Built alongside sentinel-rt & skein. Feedback and parser edge cases welcome.

---

## Reddit — r/ReverseEngineering

**Title:** BinLens: pure-Python PE/ELF/Mach-O triage over MCP (open source, no runtime deps)

**Body:**

I spend a lot of time doing the first five minutes of binary triage — `file`, `strings`, `objdump -p`, an entropy view, a YARA rule, a hexdump — and then pasting the useful bits into an LLM. Lately the LLM is the one doing the triage, so I wrapped those steps into an MCP server so agents can call them directly and get JSON back.

Repo: https://github.com/starforge-crew/binlens-mcp (MIT, Python 3.10+)

What's actually implemented (no stubs):

- **PE:** DOS/COFF/optional header (PE32 + PE32+), data directories, sections, import descriptors/thunks (names + ordinals), export directory incl. forwarders, resource tree summary.
- **ELF:** 32/64-bit, LE/BE, section + program headers, `.interp`, `.dynamic` (`DT_NEEDED`, `DT_SONAME`, RPATH/RUNPATH), `.dynsym`, `REL`/`RELA` relocations with symbol names and per-section/type summaries.
- **Mach-O:** thin 32/64 LE/BE + fat headers (slices listed, first parsed), segments/sections (zerofill handled), `LC_MAIN`, dylib load commands, `LC_SYMTAB`.
- **Tools:** `triage`, `strings` (ASCII/UTF-16LE + offsets + regex filter), `imports`, `entropy_map`, `hexdump`, `ioc_extract`, `diff` (header/section/import Jaccard score), `scan_yara_lite` (string/regex DSL or JSON rules with offsets), `disasm` (optional Capstone; clean error without it).
- **CLI:** same engine with tables by default and `--json` everywhere.

Example on the generated fixture (every test fixture is synthesized in `tests/fixtures/gen_fixtures.py` — no real samples):

```
$ binlens triage samples/fixture_pe64.exe
Format:        PE (x86-64, 64-bit, little-endian)
Entry point:   0x140001000
imphash-lite:  f9ade0aa18f660a34a4fa23392e21838
Sections
.text  | ... | entropy 0.5091 | CNT_CODE,MEM_EXECUTE,MEM_READ
.rdata | ... | entropy 2.3174 | CNT_INITIALIZED_DATA,MEM_READ
.rsrc  | ... | entropy 0.6961 | CNT_INITIALIZED_DATA,MEM_READ
```

Things I'd specifically call unfinished, so nobody is surprised:

- No unpacking, emulation, or execution. Entropy/markers are hints only.
- PE delay imports / authenticode / version resources aren't parsed yet.
- ELF symbol lookup for `disasm` is `.dynsym` only; `.symtab` isn't used.
- Fat Mach-O lists all slices but only parses slice 0.
- YARA-lite supports string/regex patterns, `nocase`/`wide`, regex flags, and boolean conditions (`any/all/none/N of them`, `$a and not $b`, parentheses). No hex patterns, no modules, no `at`/`in`.
- `disasm` is linear from one seed and needs `pip install capstone`.
- Test suite: 64 unittest tests incl. truncation/mutation checks, real MCP round-trips over pipes, and fixtures for PE32/PE32+, ELF32/64 LE+BE, Mach-O 32/64/fat.

Questions for this sub: what triage facts do you always check first that aren't in the list above? And if you throw it at some real-world MSVC/MinGW/clang binaries and hit a parser edge case, I'd love the error code and header layout as an issue. Stars help, but harsh edge-case reports help more.

---

## Reddit — r/netsec

**Title:** Show and tell: BinLens – local, read-only MCP binary triage for agents (no uploads, no execution)

**Body:**

Sharing a tool I built for local static triage with coding agents. It's a stdio MCP server + CLI called `binlens-mcp` (MIT, Python 3.10+, zero runtime dependencies).

Repo: https://github.com/starforge-crew/binlens-mcp

**Threat model / opsec posture**

- Everything runs on the analyst's machine. No network calls, no telemetry, no upload, no API keys.
- Target files are opened `rb` and parsed in-process; nothing is executed, loaded, or written next to the sample.
- MCP schemas forbid unknown argument keys; all path arguments are validated; failures return structured codes (`unsupported_format`, `invalid_pe`, `capstone_missing`, ...) instead of stack traces.
- It is not a sandbox: the server can read whatever the user running it can read. Keep it local (stdio only) and don't expose it to untrusted callers.

**What it extracts**

- `triage`: format/arch/bits/endianness/entry, MD5/SHA1/SHA256, imphash-lite, per-section and overall entropy, packing heuristics, format-specific summaries.
- `imports`: PE import descriptors/thunks + exports/forwarders + resource summary; ELF `DT_NEEDED`/`DT_SONAME`, dynsym imports/exports, relocations by section/type with symbols; Mach-O dylibs and undefined/defined external symbols.
- `strings`: ASCII/UTF-16LE with real byte offsets and regex filter.
- `ioc_extract`: URLs, IPv4, domains, registry keys, emails, Windows/UNC/Unix file paths from ASCII and UTF-16LE strings, deduped. We filter file-extension TLD false positives (`.dll`, `.so`, `.json`, `.php`, ...) and mask URL/email spans before generic domain matching so `KERNEL32.dll` and URL path segments don't pollute the domain list.
- `scan_yara_lite`: a small string/regex rule engine with offsets, weighted strings, regex flags, `nocase`/`wide`, and boolean conditions. Not full YARA.
- `entropy_map`, `hexdump`, `diff`, and optional Capstone `disasm`.

**How it's tested**

`tests/fixtures/gen_fixtures.py` synthesizes PE32, PE32+, ELF32/ELF64 little-endian, ELF64 big-endian, Mach-O 32-bit BE, Mach-O 64-bit, universal Mach-O, and mixed ASCII/UTF-16LE IOC blobs from bytes — no real malware, no external fixtures. 64 unittest tests cover parsers, every analysis tool, every CLI command in human/JSON modes, and MCP round-trips over real pipes. Truncation and single-byte-mutation tests assert parsers only emit `BinaryFormatError` (or parse), never raw `struct.error`/`IndexError`.

**Representative output (generated fixture)**

```
$ binlens ioc samples/iocs.bin
IOCs: 22 unique (urls=4, ipv4=3, domains=5, registry_keys=3, emails=2, file_paths=5)
URLs: https://malware.example.org/gate.php?id=42, http://198.51.100.23:8080/beacon, ...
Registry keys: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater, ...
```

**Known gaps**

PE delay imports, Authenticode/version-resource parsing, ELF `PT_DYNAMIC`-only reconstruction, Mach-O export trie/chained fixups, hex YARA patterns, and any unpacking/emulation. High entropy is a heuristic, not a verdict. The README has the full list.

If you triage real samples with it, I'm most interested in malformed-header cases (return the `code` + `details`), missing triage fields, and IOC false positives/negatives. Repo: https://github.com/starforge-crew/binlens-mcp

---

## Reddit — r/LocalLLaMA

**Title:** I gave local coding agents eyes for binaries: binlens-mcp (MCP server, zero runtime deps)

**Body:**

Local coding agents are getting good at reading and editing repos, but ask one to inspect a random `.exe`, `.so`, or `.dylib` and it either refuses, runs `strings | head` and guesses, or wants to upload the file somewhere. I wanted a fully local, structured way for a local model to do binary triage, so I built **binlens-mcp**.

Repo: https://github.com/starforge-crew/binlens-mcp (MIT, Python 3.10+)

**Why it fits local setups**

- **No cloud, no API keys, no telemetry.** MCP over stdio; the model talks to the server through whatever local client you already use (Claude Code, Codex, OpenCode, Cursor, etc.).
- **Zero runtime dependencies.** `pip install -e .` and you're done; parsers for PE, ELF, and Mach-O are pure stdlib Python. No native build headaches on Windows/macOS/Linux.
- **Optional Capstone** (`pip install "binlens-mcp[disasm]"`) only if you want the `disasm` tool. Without it, the agent gets a structured `capstone_missing` error telling it how to install — instead of crashing.
- **Agent-friendly outputs.** Structured JSON, byte offsets, stable error codes, JSON Schemas with `additionalProperties: false`, read-only tool annotations. Tool outputs are capped (5000 strings, 4096 entropy blocks, etc.) so one call can't blow up your context window with a 2 GB binary.
- **CLI too.** Same engine in `binlens triage|strings|imports|entropy|ioc|diff|hexdump|scan|disasm`, with `--json` everywhere.

**Nine tools:** `triage` (headers, sections + entropy, hashes, imphash-lite), `strings` (ASCII/UTF-16LE + regex filter), `imports` (PE imports/exports/resources; ELF dynsym/relocations; Mach-O dylibs/symbols), `entropy_map`, `hexdump`, `ioc_extract` (URLs, IPv4, domains, registry keys, emails, paths), `diff` (header/section/import similarity), `scan_yara_lite` (string/regex rules with offsets, DSL or JSON), `disasm` (Capstone).

Example agent prompt on the bundled synthesized fixture:

```
> triage samples/fixture_pe64.exe, check if it's packed, and pull any embedded IOCs

PE · x86-64 · 64-bit · entry 0x140001000 · imphash-lite f9ade0aa...
sections: .text 0.5091 · .rdata 2.3174 · .rsrc 0.6961 → likely_packed: false
imports: KERNEL32.dll!ExitProcess; export FixtureEntry; 1 RCDATA resource
IOCs: https://fixture.example.com/binlens-pe · 203.0.113.9 · contact@fixture.example.com
```

**Honest limits:** it's static triage, not a decompiler or unpacker. YARA-lite is a subset (no hex patterns/modules). ELF uses `.dynsym`, fat Mach-O parses slice 0, PE delay imports aren't parsed yet. Everything is listed in the README.

**30-second setup** (after `pip install binlens-mcp`):

```bash
claude mcp add binlens -- binlens-mcp serve
# or .mcp.json / codex config.toml / opencode.json / .cursor/mcp.json — snippets in README + examples/mcp/
```

Tested with 64 stdlib unittest tests (parser fixtures generated in-repo, MCP round-trips over pipes). If you try it with a local model via any MCP client, I'd love to hear what the model does with the outputs and which tool it reaches for that's missing. A star on GitHub genuinely helps: https://github.com/starforge-crew/binlens-mcp
