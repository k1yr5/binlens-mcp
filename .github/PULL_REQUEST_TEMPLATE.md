## Summary

<!-- What does this pull request change, and why? Keep it to a sentence or two. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] New feature or MCP tool
- [ ] Parser improvement (PE / ELF / Mach-O)
- [ ] Rule pack change (`rules/`)
- [ ] Documentation
- [ ] Tests or CI
- [ ] Refactor or performance work with no behaviour change

## What changed

<!-- Bullet the important changes. For parser or scanner changes, name the functions and formats affected. -->

-

## Testing

<!-- List the commands you ran and what you observed. -->

- [ ] Added or updated tests for the changed behaviour
- [ ] Existing test suite passes locally
- [ ] Exercised the change through both the CLI and the MCP tool path (if applicable)
- [ ] Tested a malformed or truncated input for parser and scanner changes

## Rule pack checklist (only for `rules/` changes)

- [ ] `rules/<pack>.json` is valid JSON and every rule carries exactly the nine documented fields
- [ ] Every regex compiles, cannot match the empty string, and uses bounded repetitions
- [ ] Each new or changed rule was tested against a positive sample and against benign look-alikes
- [ ] Patterns are ASCII source with `\xNN` byte escapes; `type` and `encoding` are accurate
- [ ] Rule IDs are unique and no existing ID was renumbered or reused
- [ ] Counts in `rules/README.md` and the `Unreleased` section of `CHANGELOG.md` are updated
- [ ] No live malware, victim data, or sensitive indicators are included

## Compatibility and security

- [ ] No new mandatory runtime dependencies (the runtime stays Python standard library only)
- [ ] Samples are only read as bytes; nothing is executed, loaded, or written
- [ ] New inputs (headers, counts, offsets, rule text) are bounds-checked and fail with a structured `BinLensError`
- [ ] Public tool schemas, CLI flags, or output fields changed? Documented in `CHANGELOG.md` and the README

## Notes for reviewers

<!-- Sample output, screenshots, open questions, or follow-up issues. -->
