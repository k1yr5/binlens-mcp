# Pitch Kit

Copy-paste lines for README headers, release posts, social cards, and conference lightning talks.
All English, no fluff, no claims that [COMPARISON.md](COMPARISON.md) does not back up.

- [10 taglines](#10-taglines)
- [3 blurbs (each ≤ 280 characters)](#3-blurbs-each--280-characters)
- [How to use them](#how-to-use-them)

## 10 taglines

| # | Tagline | Best for |
| --- | --- | --- |
| 1 | **Reverse-engineer any binary from your agent over MCP.** | Primary one-liner (README, social preview, title cards) |
| 2 | **Look inside any binary. Never run it.** | Security-minded audiences; demo hook |
| 3 | **PE, ELF, Mach-O — triaged in a single tool call.** | Agent builders who want the concrete payoff |
| 4 | **Your agent's lens on compiled code.** | Brand line under the wordmark; merch-free zone, keep it text |
| 5 | **Static binary triage without the toolchain.** | Developers tired of installing Ghidra/Node/IDA just to inspect one file |
| 6 | **Nine read-only tools. Zero runtime dependencies. One `pip install`.** | README install section; CI and air-gapped environments |
| 7 | **From unknown exe to IOCs without leaving the chat.** | Malware triage / incident-response posts |
| 8 | **Packed or padded? Entropy tells the story.** | Teaser for Workflow 2 in [SHOWCASE.md](SHOWCASE.md) |
| 9 | **The binary is data. Treat it that way.** | Philosophy slide; pairs with the security section |
| 10 | **No Ghidra. No Node. No execution. Just answers.** | Short video caption; contrast with heavier stacks |

## 3 blurbs (each ≤ 280 characters)

Character counts include spaces and punctuation and were verified on the exact strings below.

### Blurb 1 — General / README intro (264 characters)

> binlens-mcp gives coding agents nine read-only tools for PE, ELF, and Mach-O binaries over MCP: triage, strings, imports, entropy maps, hexdumps, IOC extraction, diff, YARA-lite scans, and optional disasm. Pure Python stdlib, local, and it never executes a sample.

### Blurb 2 — Security and incident response (242 characters)

> Triage an unknown binary from your agent session. binlens-mcp pulls hashes, sections, entropy peaks, imports, IOCs, and YARA-lite hits from PE, ELF, and Mach-O files — read-only, local, zero runtime dependencies, and it never runs the sample.

### Blurb 3 — Launch and social (214 characters)

> Your agent can read a binary without running it. binlens-mcp is a pure-Python MCP server and CLI for static PE/ELF/Mach-O triage: 9 tools, structured JSON, no Ghidra, no Node, no telemetry. pip install binlens-mcp.

## How to use them

- **README header:** tagline #1 as the H1 subtitle, then blurb #1 in the intro, then the install
  block (`pip install binlens-mcp`) and tagline #6 as the closing line of the quickstart.
- **GitHub repository description:** use tagline #1; keep **Topics** to
  `mcp`, `reverse-engineering`, `static-analysis`, `pe`, `elf`, `macho`, `malware-analysis`,
  `ai-agents`, `claude-code`, `codex`, `opencode`, `python`.
- **Show HN / launch post:** title from tagline #1 or #2; first comment opens with blurb #1, then
  one sentence of honesty ("It is not a decompiler; it is the first five minutes of triage"), a
  link to [SHOWCASE.md](SHOWCASE.md), and the 45-second demo from [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Social post (single post):** blurb #3 plus the banner image (`assets/banner.svg` or
  `assets/social-preview.svg`) and a link to the setup guide.
- **Security / IR audience:** lead with tagline #2, blurb #2, and Workflow 3 (IOC extraction) from
  [SHOWCASE.md](SHOWCASE.md).
- **Lightning-talk slide 1:** tagline #5 or #10 over the dark grid background with the lens mark.
  Slide 2: the four workflow headlines from [SHOWCASE.md](SHOWCASE.md) as four quadrants.
- **Keep it honest:** say "nine read-only tools" (not "all of YARA" or "a Ghidra replacement"),
  say "capstone optional" whenever disassembly is mentioned, and never imply a sample is executed
  or sandboxed — it is parsed as bytes and nothing more. See [COMPARISON.md](COMPARISON.md) and
  [SECURITY.md](../SECURITY.md).
