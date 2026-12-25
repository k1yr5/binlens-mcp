# Comparison: binlens-mcp vs. Other Reverse-Engineering Tooling

`binlens-mcp` is deliberately small. It is a **static first-pass toolkit for coding agents**: nine
read-only tools that answer "what is this file, what does it import, what strings and indicators
does it carry, is anything packed, and how do these two samples relate?" — with zero third-party
runtime dependencies.

It is not a decompiler, not a debugger, and not a platform for analyzing JavaScript apps, mobile
packages, or firmware. This page compares it honestly against four alternatives an agent-driven
team is likely to reach for:

- **rea** (`morluto/rea`, `rea-agents` on npm) — the breakout reverse-engineering MCP/CLI project of
  2026, with 500k+ GitHub stars at the time of writing.
- **Ghidra headless** — NSA's open-source SRE suite driven from scripts or a headless analyzer.
- **objdump / readelf / pefile scripts** — the classic shell-and-glue stack.
- **IDA** (IDA Pro / Home + Hex-Rays, via IDAPython, `idat`/idalib, or third-party MCP bridges).

**Scope of this comparison.** It reflects each project's publicly documented capabilities as of
**2026-12-25** and the actual behavior of `binlens-mcp` 0.1.0. No head-to-head benchmark was run, and
the other tools move fast — check their docs before making a decision. Where a competitor is
stronger, the table says so.

## Matrix

Legend: **Yes** = built in and documented; **Via provider / Via script** = possible, but supplied by
an external engine or your own code; **No** = not supported by the tool itself.

| Capability | binlens-mcp | rea | Ghidra headless | objdump / readelf / pefile scripts | IDA |
| --- | --- | --- | --- | --- | --- |
| **Primary form** | MCP stdio server + `binlens` CLI | MCP server + CLI (`rea-agents`), setup wizard, bundled agent workflow | Headless analyzer (`analyzeHeadless`) + scripts; GUI | Unix CLI tools + Python scripting library | Commercial GUI + headless (`idat`/idalib) + IDAPython; third-party MCP bridges |
| **Runtime & install** | Python 3.10+, `pip install binlens-mcp`; core has **zero** third-party deps; optional `capstone` | Node.js 22/24/26 + npm (`npx rea-agents setup`); native analysis needs a provider (Hopper, Ghidra, IDA, or Kuna) | Java (supported JDK) + Ghidra distribution | binutils packages + Python + `pefile` | Commercial installer + license; plugins/bridges separately |
| **Native binary formats** | PE/COFF (PE32, PE32+), ELF (32/64, LE/BE), Mach-O (thin 32/64 either endianness + fat/universal headers) | Broad, mostly through providers: native binaries, ELF/PE/Mach-O layouts, Go, GPU code, plus non-native targets below | Very broad: PE, ELF, Mach-O, and many more via loaders/extensions | `objdump`/`readelf`: ELF (objdump also partially PE/Mach-O); `pefile`: PE only | PE, ELF, Mach-O, COFF, and many other loaders |
| **Non-native targets** (JS/Electron, .NET, APK, firmware, pcaps, websites, runtime) | No | **Yes** — a major strength: JS/Electron, .NET, Android APK/signatures, firmware, pcap, HAR, websites, Go, GPU, PyInstaller, process capture, Frida/GDB/Rizin runtime | Some via extensions/scripts; not an agent workflow out of the box | No (separate tools per target) | .NET (via plugin), some firmware/embedded; not web/pcap suites |
| **One-call triage** (format, arch, bits, entry, sections + entropy, MD5/SHA-1/SHA-256, import fingerprint) | **Yes** — `triage` returns all of it as structured JSON | Depends on provider/command | No single call; you write or run a script/extension | No; you write the glue | No; IDAPython script required |
| **Strings** | Built in: ASCII + UTF-16LE, byte offsets, min length, Python regex filter; capped at 5,000 results | Native strings via provider; JS/Electron string analysis built in | Via script (Jython/Java) | `strings` + custom post-processing | Built-in UI + IDAPython |
| **Imports, exports, relocations** | Built in for PE (imports/exports incl. forwarders/resources), ELF (DT_NEEDED, dynsym, relocations with symbols), Mach-O (dylibs, symbols) | Via provider; built-in Go/ELF layout metadata | Yes, via loader + scripts | `pefile` (PE), `readelf -d -r -s` (ELF), `objdump -p` (PE/Mach-O) | Yes |
| **Per-block entropy map** | **Yes** — `entropy_map` with top peaks and packing heuristic; `entropy` CLI | Not a headline feature; provider-dependent | Via script/plugin | Via `pefile` + custom code | Via plugin/script |
| **IOC extraction** (URLs, IPv4, domains, registry keys, emails, file paths) | **Yes** — `ioc_extract`, deduplicated and bucketed | Strings/symbols via provider; no dedicated IOC tool advertised | Via script | DIY regex pipeline | DIY script/plugin |
| **YARA-style scanning** | Built in: YARA-lite (literals with `nocase`/`ascii`/`wide`, Python regexes, basic conditions, byte offsets); 65 bundled JSON rules (scanner-neutral schema) | Not a YARA engine; relies on providers/workflows | Not built in; integrate YARA separately | Call `yara` CLI separately | Plugins / external YARA |
| **Diff two binaries** | Built in: `diff` scores header, section-name Jaccard, import Jaccard + `imphash_lite`; verdicts `identical` / `near-identical` / `similar` / `different` | Some comparisons (for example .NET build comparisons); general native diff via providers | Version Tracking (deep, heavyweight) | DIY or BinDiff-style plugins | BinDiff/Diaphora, or scripts |
| **Disassembly** | Optional `capstone`: up to 256 instructions at `entry`, an exported symbol, file offset, or virtual address | **Yes** via providers (Ghidra/IDA/Hopper/Kuna) | **Yes** (full disassembler) | **Yes** (`objdump -d`) | **Yes** |
| **Decompilation (pseudo-C)** | **No** | **Yes**, through Ghidra, IDA, Hopper, or Kuna providers | **Yes** (built-in decompiler) | No | **Yes** (Hex-Rays Decompiler; not in IDA Free) |
| **Functions, call graph, xrefs, types, patching** | **No** — no function-boundary recovery, no CFG, no xrefs, no patching | **Yes** via native providers (pseudocode, assembly, calls, references) | **Yes** — its core strength | Minimal (symbol tables, relocation entries) | **Yes** — its core strength |
| **Dynamic / runtime analysis** | **No** — never executes, loads, or emulates a sample | **Yes** — Frida, GDB/Rizin (Linux), process/terminal capture, recorded network activity | Emulation possible via P-code scripting; no live debugger | No | Debugger (GUI) + tracing |
| **Agent-native MCP** | **Yes** — 9 tools, stdio JSON-RPC, read-only annotations, structured errors, uniform JSON | **Yes** — MCP server, setup for many agents, compact schema profiles, retained Evidence, opt-in HTTP listener | No built-in MCP; community bridges/scripts | No; wrap the CLI yourself | Third-party MCP bridges/plugins |
| **Output shape for agents** | Compact JSON in `structuredContent` + text copy; matching CLI `--json`; stable error codes | Evidence objects with findings, limits, retained context | Script-defined | Text (parse it yourself) + JSON from `pefile` | Bridge/script-defined |
| **Execution model on samples** | Pure-Python parsers run in-process on raw bytes; no native analysis engine; no network code | Local MCP; delegates native parsing to selected provider with your user permissions; runtime tools do run targets; rea states it is **not** a sandbox | JVM process parses the binary; complex, historically a CVE surface | Native parsers/scripts on the sample bytes | Native analysis process; plugin surface |
| **License / cost** | MIT, free | MIT, free; providers may be commercial (IDA, Hopper) and must be licensed separately | Apache 2.0, free | binutils GPL, `pefile` MIT, free | Commercial license (IDA Pro + Hex-Rays); IDA Free is limited |
| **Sweet spot** | Fast, auditable, dependency-free static triage inside any Python-capable agent environment; malware-triage first pass; IOC sweeps; CI checks | Broad multi-target investigations and deep native analysis when you already have (or will install) a real RE engine | Thorough scripted or interactive deep analysis at zero license cost | Quick one-offs and pipelines you fully control | Professional deep RE, decompilation, large-program navigation |

## What each alternative is better at

### rea

- **Breadth.** rea is a different category of project: one MCP for native binaries, JavaScript and
  Electron apps, websites, .NET assemblies, Android APKs and signatures, firmware, packet captures,
  Go binaries, GPU code, PyInstaller bundles, and recorded runtime behavior. `binlens-mcp` analyzes
  three native executable formats and nothing else.
- **Depth through providers.** rea can drive Ghidra, IDA, Hopper, or Kuna for pseudocode, symbols,
  calls, and references, and Frida/GDB/Rizin for live inspection. `binlens-mcp` does not decompile,
  does not recover functions, and only disassembles a short window if you install capstone.
- **Evidence workflow.** rea returns evidence, retained context, and stated limits, and its setup
  installs a matching agent workflow. `binlens-mcp` returns structured JSON and a short server
  `instructions` string — lighter, but less opinionated.
- **Ecosystem.** It is the most-starred project in this space for a reason: broad agent support, a
  setup wizard, registry listing, and an active community. `binlens-mcp` is v0.1.0 with a much
  smaller surface.

### Ghidra headless

- **Real program understanding.** Full disassembly, decompiler, data types, cross-references, call
  graphs, version tracking, and a scripting API. `binlens-mcp` has none of that.
- **Format coverage.** Loaders/extensions cover far more than PE, ELF, and Mach-O.
- **Trade-offs.** It brings a JDK and a large distribution, starts slowly per project, and has no
  built-in MCP layer — an agent needs a bridge or pre-written headless scripts. For a quick "what
  is this file and is it packed?", driving headless Ghidra is heavy; `binlens-mcp` is one structured
  JSON call (and one `pip install`).

### objdump / readelf / pefile scripts

- **Ubiquity and precision.** These are the tools most analysts already have. `pefile` gives deep PE
  structure access; `readelf`/`objdump` expose ELF sections, symbols, relocations, and
  disassembly; they are free, battle-tested, and easy to script.
- **Trade-offs.** There is no uniform schema across formats; `readelf` is ELF-only, `pefile` is
  PE-only, and Mach-O needs yet another tool. An agent has to build and maintain parsing glue for
  hashes, entropy, IOC extraction, diffing, and errors — exactly the glue `binlens-mcp` packages as
  nine stable tools. On the other hand, if you only ever analyze ELF and already have scripts,
  you may not need us.

### IDA

- **The professional standard.** The best-in-class decompiler, debugger, type system, and plugin
  ecosystem, plus a large body of existing IDAPython and BinDiff/Diaphora workflows.
- **Trade-offs.** Commercial licensing cost, a heavy desktop-class footprint, and MCP support only
  through third-party bridges or your own scripts. For an agent that just needs triage, hashes, and
  IOCs on a sample in a pipeline, IDA is the wrong weight class — and `binlens-mcp` will never
  replace it for deep human RE.

## What `binlens-mcp` is better at

- **Zero-dependency install.** `pip install binlens-mcp` on Python 3.10+; no Node runtime, no JDK,
  no native engine, no commercial license. Useful in locked-down CI runners, containers, and
  air-gapped analysis VMs where installing Ghidra or Node is not practical.
- **Auditable attack surface.** Every parser is pure Python using `struct` on bytes; there is no
  native engine in the loop, no network code, and the MCP server speaks stdio only. That does not
  make it a sandbox — see [SECURITY.md](../SECURITY.md) — but the code path from sample to JSON is
  small enough to read in an afternoon.
- **One schema for three formats.** PE, ELF, and Mach-O produce uniform JSON shapes (`triage`,
  `diff`, error objects), so an agent does not need format-specific prompts or glue.
- **Agent-first MCP surface.** Nine small tools with read-only annotations, `additionalProperties:
  false`, structured `isError` payloads instead of tracebacks, and a matching CLI with `--json` for
  every tool.
- **Built-in triage extras.** Per-block entropy mapping, IOC bucketing, structural diff scoring,
  and a dependency-free YARA-lite scanner with offline rules — the tasks that usually get
  re-implemented as ad-hoc scripts in every agent session.

## Which should you use?

| Your situation | Start with |
| --- | --- |
| "What is this file? Is it packed? Give me hashes, imports, and IOCs." | **binlens-mcp** (`triage` → `entropy_map` → `ioc_extract`) |
| "Same family or new variant?" for two PE/ELF/Mach-O samples | **binlens-mcp** (`diff`), then deeper tools if code changed |
| Triage in CI or a locked-down Python-only environment | **binlens-mcp** |
| "Decompile this function and explain the algorithm." | Ghidra headless, IDA, or **rea** with a provider |
| JavaScript/Electron, .NET, APK, firmware, pcap, or website analysis | **rea** (or the target-specific tool) |
| You already have IDA and need deep interactive RE | **IDA** |
| You need a quick shell one-off on ELF with tools already installed | **objdump / readelf** |
| You want first-pass triage now and deep dives later | **binlens-mcp first, then rea / Ghidra / IDA** |

They compose well: let `binlens-mcp` do cheap, structured first-pass triage on every sample, and
hand only the interesting ones to a decompiler-backed tool.

## Honest limitations of `binlens-mcp`

- **No decompiler, no function recovery, no CFG, no cross-references, no patching.**
- **Disassembly is shallow and optional:** at most 256 instructions from one target, requires
  `capstone`; symbol lookup uses export tables only (export directory for PE, `.dynsym` exports for
  ELF, export symbols for Mach-O), so stripped binaries are navigated by entry point, offset, or
  virtual address.
- **No unpacking, no emulation, no execution, no sandboxing.**
- **No byte-level or semantic diff:** `diff` compares header fields, section names/sizes/entropies,
  and import-token sets. Similar code with rewritten imports scores differently; different code
  with copied imports scores alike. Treat the score as a lead, not proof.
- **No file carving or archive unpacking:** ZIP/7z/installers are inspected as raw bytes only.
- **Memory behavior:** most tools read the whole file into memory (`entropy_map` streams in blocks;
  `hexdump` seeks to the requested range), and there is no built-in size cap. Multi-gigabyte
  samples need your own wrapper or resource limits.
- **YARA-lite is not YARA:** no hex strings, no module support, no `entrypoint`, no full condition
  grammar; user-supplied regexes run under Python's `re` without a timeout.
- **Scope:** PE/ELF/Mach-O only, v0.1.0 maturity, single-maintainer-team velocity. Pin a version
  and read [CHANGELOG.md](../CHANGELOG.md).

For setup instructions see [MCP_SETUP.md](MCP_SETUP.md); for worked examples see
[SHOWCASE.md](SHOWCASE.md).
