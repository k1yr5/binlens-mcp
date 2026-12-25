# Contributing to binlens-mcp

Thanks for wanting to make coding agents less blind to binaries. Contributions of parsers, analyses, docs, fixtures, and bug reports are all welcome.

## Ground rules

- **Core stays stdlib-only.** Runtime dependencies in `pyproject.toml` must stay empty. Optional features (currently `capstone` for `disasm`) go behind an extra and must fail with a clear structured error when the extra is missing.
- **Never execute or upload the sample.** binlens is a static, local-only tool. Do not add code that runs a target binary, makes network calls, or sends file contents anywhere.
- **Structured errors beat tracebacks.** Expected failures (missing file, malformed header, bad argument, missing capstone) raise a `BinLensError` subclass with a stable `code`. Add a `code` assertion when you add a new failure mode.
- **No real malware in the repo.** Fixtures are synthesized by `tests/fixtures/gen_fixtures.py`; keep it that way so tests run on every OS without external downloads.
- **Python 3.10+.** Avoid 3.11+-only syntax and stdlib APIs in package code.

## Development setup

```bash
git clone https://github.com/starforge-crew/binlens-mcp
cd binlens-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
python -m pip install -e ".[disasm,dev]"
```

The test-suite uses only `unittest` from the standard library, so you can also skip installing extras and run it directly:

```bash
python -m unittest discover -s tests -v
```

Generate demo samples at any time:

```bash
python tests/fixtures/gen_fixtures.py --out samples
binlens triage samples/fixture_pe64.exe
binlens serve        # MCP stdio server; or: binlens-mcp serve
```

With `pytest` installed, `pytest` runs the same tests.

## What to test when you change something

| Change | Tests to add or update |
| --- | --- |
| Parser (PE / ELF / Mach-O) | `tests/test_parsers.py` + a synthesized fixture in `tests/fixtures/gen_fixtures.py` if a new layout is needed |
| Analysis tool | `tests/test_analysis.py` (success, limits, and at least one structured error) |
| CLI command or renderer | `tests/test_cli.py` (human *and* `--json` output, plus error exit code) |
| MCP server / tool schema | `tests/test_mcp.py` (pipe round-trip and `tools/list` schema assertions) |
| Docs only | No test change needed; run the suite once anyway |

The suite includes truncation and single-byte-mutation checks: parsers are expected to raise `BinaryFormatError` (or parse successfully) but never leak `struct.error`, `IndexError`, `UnicodeDecodeError`, and friends. Please keep that property when editing parser loops.

## Style

- Keep functions small and explicit; parse offsets with named unpacked fields rather than magic indices where practical.
- Use type hints on public functions and `from __future__ import annotations`.
- JSON keys are `snake_case`. Offsets are integers plus an `*_hex` companion when useful to humans.
- Human CLI output should stay readable in an 100-column terminal; machine-readable truth belongs in `--json` / `structuredContent`.
- No emoji in code or CLI output. (Docs and launch posts can be a little louder.)

## Adding a new MCP tool

1. Implement the analysis in `src/binlens_mcp/analysis.py` (or a dedicated module) returning a JSON-serializable dict.
2. Register a schema plus handler in `src/binlens_mcp/mcp_tools.py` (`TOOL_DEFINITIONS` and `TOOL_HANDLERS`). Validate arguments and raise `InvalidArgument` with a useful message.
3. If it deserves a CLI command, add it in `src/binlens_mcp/cli.py` with a human renderer and `--json` support.
4. Add tests in `tests/test_analysis.py`, `tests/test_cli.py`, and `tests/test_mcp.py`.
5. Update the tool table in `README.md`.

## Adding parser coverage

Good next targets (see the roadmap in the README):

- PE: delay-load imports, authenticode certificate table summary, version resources, TLS callbacks.
- ELF: `PT_DYNAMIC`-only binaries without section headers, `.symtab` lookup for `disasm`, GNU build-id notes, symbol versions.
- Mach-O: chained fixups, export trie, `LC_UNIXTHREAD` entry extraction, universal slices beyond the first.
- YARA-lite: hex byte patterns, `any of ($a*)` sets, `at`/`in` offset constraints.

When adding a fixture variant, make it deterministic (no timestamps from the clock, no randomness without a fixed seed) and keep the file size small.

## Reporting bugs and security issues

- Open a GitHub issue with the command or MCP request, expected vs actual output, and the Python version/OS. Do **not** attach real malware; reduce the sample or describe the header layout.
- For a security issue in binlens itself (for example a parser crash on a crafted file), open a private security advisory on GitHub if available, or email the maintainers listed on the repository profile.

## Pull requests

- One logical change per PR; include a short "why" and the test command you ran.
- Update `README.md` when user-visible behavior, schemas, or limits change.
- By contributing, you agree your contribution is licensed under the MIT License (see `LICENSE`).

Thanks for helping agents see the other 50 years of software.
