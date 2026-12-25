# Security Policy

binlens-mcp is a static binary triage tool: a Python standard-library MCP server, CLI, and parser
collection that reads PE, ELF, and Mach-O files as bytes and never executes them. It is built to be
pointed at files you did not create, so hostile input is the normal case. This page explains which
versions get fixes, how to report a problem, how to handle untrusted samples safely, and how the
parsers are fuzzed.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (latest release: 0.1.0) | Yes. Security fixes land in the latest 0.1.x release. |
| Unreleased commits and pre-release snapshots | No. Reproduce on the latest release before reporting. |

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a suspected vulnerability.**

Use GitHub's private vulnerability reporting on this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** and fill in the advisory form.

If private reporting is unavailable to you, open a minimal public issue asking the maintainers for a
private channel, and share no exploit details until one is arranged.

A useful report includes:

- **Affected version** (`binlens --version`) and the interface involved: MCP server, CLI, a specific
  tool (`triage`, `strings`, `scan_yara_lite`, and so on), a parser, or a rule pack.
- **Environment**: operating system, Python version, and whether optional `capstone` is installed.
- **Minimal input**: the smallest sample or request that triggers the problem. For a crafted binary,
  a hex dump of the relevant bytes or a generator script is better than a large attachment.
- **Observed behaviour**: unhandled Python exception or traceback, hang, memory growth, wrong
  offsets, silently truncated output, or anything else unexpected.
- **Impact**: what an attacker could achieve, for example crashing an agent's MCP session with a
  malformed sample or forging a "clean" triage result.
- **Any mitigation** you found.

Never attach live malware. Reduce samples to synthetic or non-functional bytes; if that is
impossible, describe the structure and provide a SHA-256 plus a link to a public analysis report.

### What to expect

- We aim to acknowledge a report within **3 business days** and give an initial assessment within
  **10 business days**.
- We will keep you updated while we confirm the issue, prepare a fix, and coordinate disclosure.
  Timelines depend on severity and complexity, and we will tell you if one slips.
- The default disclosure date is **90 days** after the report, or sooner once a fixed release is
  available. We are happy to credit you in the release notes and advisory unless you prefer
  otherwise.

### In scope

- **Unexpected crashes on untrusted input.** Any input that produces an unhandled Python exception
  (anything other than a structured `BinLensError`) in a parser, tool, CLI command, or MCP request
  handler.
- **Resource exhaustion from small inputs.** Tiny or compressed-looking files that declare huge
  section, import, export, symbol, resource, or relocation counts and cause disproportionate CPU
  time, memory growth, or unbounded loops. Size that simply reflects the file you asked to scan
  (loading a multi-gigabyte file into RAM) is documented behaviour, covered below.
- **Bounds and consistency bugs.** Reports whose offsets, lengths, or slices fall outside the file,
  negative or wrapping offsets, or a format detector that misclassifies one format as another and
  then trusts attacker-controlled fields.
- **Filesystem boundary issues.** Following symlinks or special files where only regular files are
  intended, reading or writing paths the caller did not name, or a rule pack or MCP request causing
  any write outside the requested output.
- **Rule scanner and rule packs.** Regular expressions from untrusted packs that hang the scanner
  (catastrophic backtracking), pattern or condition parsing that escapes its sandbox, packs that
  crash `scan_yara_lite`, and bundled rules that fire on broad benign content in a way that makes
  the pack unsafe to enable by default.
- **Prompt injection carried by analyzed files.** Strings, section names, symbols, and metadata are
  attacker-controlled. If a tool output or bundled rule causes binlens-mcp itself to execute
  instructions or take actions from sample content rather than returning data, report it.
- **Dependency integrity.** The runtime is standard-library only. A change that silently adds a
  third-party runtime dependency, or makes optional `capstone` load in a surprising way, is worth
  reporting.

### Out of scope

- **Executing a sample.** binlens-mcp never runs samples. An infection that follows from launching a
  sample with another program is not a binlens-mcp vulnerability.
- **Detection quality.** Missed detections and noisy rules are handled through the rule pack issue
  template, not the security advisory process, unless the rule causes a crash or hang.
- **Vulnerabilities in Python, GitHub, or optional capstone.** Report those to the respective
  projects; we will update our pinning once a fix is available.
- **Public indicators extracted from samples.** binlens-mcp reports URLs, domains, and onion
  addresses as text and never contacts them. Opening such an indicator yourself is outside the tool.

## Handling untrusted binaries safely

### What the tool does and does not do

- Samples are opened with `open(path, "rb")` after a regular-file check, read as bytes, and parsed
  with `struct` and Python arithmetic. There is no code path that executes, loads, maps as
  executable, disassembles natively, or writes a sample.
- There is no network code. Indicators found in a sample are returned as strings; binlens-mcp never
  resolves, fetches, or validates them over the network.
- The MCP server speaks newline-delimited JSON-RPC over stdio only. It opens no listening socket and
  has no authentication; it can read any regular file the process user can read.
- Disassembly uses optional `capstone` as a decoder library on bytes; it does not run anything.

### Recommended analysis workflow

1. **Isolate samples.** Keep unknown binaries on a dedicated analysis VM or a quarantine folder that
   is excluded from backup sync and marked non-executable (on Windows, a folder ACL that denies
   execute; on Linux/macOS, `chmod 000` on the file or a `noexec` mount for the folder). Renaming
   `.exe` to `.bin` reduces accidental double-clicks but is not a security control.
2. **Do not run binlens-mcp with elevated privileges**, and do not point it at directories that mix
   samples with credentials or production data. The MCP server inherits the permissions of the user
   who started it; configure your MCP client's working directory and file access accordingly.
3. **Mind memory.** `read_binary` loads a file completely into memory, and several tools keep
   derived structures in memory too. For bulk triage, cap file sizes and run in a memory-limited
   worker or container; a multi-gigabyte sample can exhaust RAM even though the parsers bound what
   they allocate per table.
4. **Treat tool output as hostile data.** Strings, section names, symbols, and rule descriptions
   derived from a sample can contain terminal escape sequences, misleading text, or instructions
   aimed at an AI agent that reads the JSON ("prompt injection"). Pass results to the agent as
   clearly delimited untrusted data, do not follow links found in samples, and never `eval` tool
   output. In terminals, render untrusted strings through a sanitizer or pager rather than raw.
5. **Defang before sharing.** Replace `http` with `hxxp`, wrap `.onion` and domains in brackets, and
   strip credentials before pasting results into issues.
6. **Store samples encrypted** when archiving (password-protected ZIP/7z) and never commit them to
   this repository. Tests use synthetic fixtures generated by `tests/fixtures/gen_fixtures.py`.
7. **Rule packs are data, but regex rules are semi-active.** A regex from an untrusted pack runs
   inside Python's `re` engine, where a crafted pattern (nested quantifiers over attacker-controlled
   text) can consume unbounded CPU. Bundled rules use bounded repetitions, and the scanner caps
   rules (`MAX_RULES`), patterns per rule (`MAX_PATTERNS_PER_RULE`), hits per pattern
   (`MAX_HITS_PER_PATTERN`), and preview length (`MAX_PREVIEW_CHARS`). Review third-party packs
   before use and run large scans under a timeout.

## Fuzzing the parsers

### Invariants to assert

For any byte string, fuzzing should confirm that:

1. `parse_binary(data)` raises only `BinLensError` subclasses (or succeeds); never `struct.error`,
   `IndexError`, `OverflowError`, `MemoryError`, or `RecursionError` escaping to the caller.
2. Every offset, length, and slice reported in the result lies inside `len(data)`; no negative
   lengths, no silent wraparound.
3. Attacker-declared counts (sections, segments, import descriptors, thunks, symbols, resources,
   relocations, load commands, fat slices) never drive work or allocation beyond the parser's caps.
4. Time and memory stay bounded for inputs of the same size, and the same bytes always produce the
   same result.

### Entry points to fuzz

- `binlens_mcp.formats.parse_binary(data)` and `detect_format(data)` (dispatch across formats).
- `binlens_mcp.parsers.pe.parse_pe(data)`, `parsers.elf.parse_elf(data)`,
  `parsers.macho.parse_macho(data)` directly, so the format detector cannot hide parser bugs.
- `yara_lite` rule parsing and scanning: rule source text, structured rule objects, conditions, and
  sample bytes, including patterns that hit the scanner's caps.
- String extraction, IOC extraction, and diff helpers that take raw bytes or parsed structures.
- The MCP request layer with malformed JSON, wrong types, unknown tools, deeply nested rule objects,
  and oversized frames.

### Running a coverage-guided fuzzer

The parsers are pure functions over bytes, which makes them easy to fuzz with
[Atheris](https://github.com/google/atheris) (libFuzzer-style coverage-guided fuzzing for Python).
Install it in a separate fuzzing virtualenv (it is not a runtime dependency) and run a harness such
as:

```python
import sys

import atheris

from binlens_mcp.errors import BinLensError
from binlens_mcp.formats import parse_binary


def test_one_input(data: bytes) -> None:
    try:
        parse_binary(data)
    except BinLensError:
        pass  # structured rejections are the expected outcome for most inputs


atheris.Setup(sys.argv, test_one_input)
atheris.Fuzz()
```

- **Seed corpus:** start from the synthetic PE, ELF, and Mach-O files written by
  `tests/fixtures/gen_fixtures.py`, plus minimal hand-written headers. Coverage jumps quickly once
  `e_lfanew`, section/segment counts, data-directory sizes, `e_phnum`/`e_shnum`, and Mach-O
  `ncmds`/`sizeofcmds`/fat-arch counts are mutated.
- **Dictionary tokens:** format magic values (`MZ`, `PE\0\0`, `\x7fELF`, `\xfe\xed\xfa\xce`,
  `\xca\xfe\xba\xbe`), machine types, and data-directory indices help the fuzzer reach deep branches.
- **See also** [Hypothesis](https://hypothesis.readthedocs.io/) for property-based tests in CI:
  generate structured header dictionaries plus random truncations and assert the invariants above.
- **Run settings:** fuzz with `python -X dev` and `PYTHONMALLOC=debug`, under a wall-clock timeout
  and memory limit (container or OS job object). Keep a corpus of valid seeds; discard only inputs
  that fail outside the code under test.
- **Triage crashes:** minimize with libFuzzer's minimizer, decide whether the input violates an
  invariant or is expected structured rejection, add the minimized bytes as a regression test under
  `tests/`, and fix the parser before closing the fuzzing finding. Never commit real malware as a
  crash test case; minimized fuzzer inputs are normally synthetic enough, but review them.
- **Nightly runs and OSS-Fuzz:** run a short fuzzing session in a scheduled workflow once the parser
  API is stable, and consider OSS-Fuzz onboarding as the project grows. Findings that violate the
  invariants above should be reported through the private advisory process.
