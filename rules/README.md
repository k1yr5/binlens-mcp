# BinLens Rule Packs

This directory contains the JSON rule packs bundled with `binlens-mcp`. Each file is one pack of
string and regular-expression rules for static triage of PE, ELF, and Mach-O binaries. Rules only
describe bytes to look for; nothing in a pack is executed, and scanning a sample never runs it.

The packs use a small, scanner-neutral JSON schema documented below. The `scan_yara_lite` tool
speaks a slightly different dialect (YARA-lite source or structured rule objects), so see
[Adapting to `scan_yara_lite`](#adapting-to-scan_yara_lite) for the field mapping and a ready-to-use
translator.

## Bundled packs

| File | `pack` | ID prefix | Rules | Focus |
| --- | --- | --- | --- | --- |
| `packers.json` | `packers` | `PACK` | 16 | UPX, MPRESS, ASPack, Themida/WinLicense, VMProtect, NsPack, PECompact, Enigma Protector |
| `crypto-constants.json` | `crypto-constants` | `CRYPTO` | 6 | AES S-box prefix, SHA-256 and MD5 initial constants, ChaCha20 sigma, RC4 markers |
| `suspicious-apis.json` | `suspicious-apis` | `API` | 15 | Win32 API clusters (injection, hollowing, hooks, CryptoAPI, anti-debug) and recovery-inhibition commands |
| `network-indicators.json` | `network-indicators` | `NET` | 10 | URLs, User-Agent strings, Telegram Bot API, Tor `.onion` addresses, Stratum mining |
| `ransomware-notes.json` | `ransomware-notes` | `RANSOM` | 18 | Ransom-note filenames, encrypted-file extensions, note phrases, onion and wallet indicators |

65 rules in total. Every rule is original content written for this project and is meant as a
triage lead, not a verdict: read each `description` for false-positive notes.

## Schema

A pack is a single UTF-8 JSON object:

```json
{
  "pack": "example",
  "version": "1.0",
  "rules": [
    {
      "id": "EX-001",
      "name": "Example literal marker",
      "pattern": "UPX!",
      "type": "literal",
      "encoding": "ascii",
      "severity": "medium",
      "tags": ["packer", "example"],
      "description": "Four-byte UPX signature."
    },
    {
      "id": "EX-002",
      "name": "Example regex with a raw-byte escape",
      "pattern": "\\x7fELF",
      "type": "regex",
      "encoding": "ascii",
      "severity": "info",
      "tags": ["example", "magic"],
      "description": "ELF magic. \\x7f is a raw-byte regex escape; in JSON source the backslash is doubled."
    }
  ]
}
```

### Top-level fields

| Field | Type | Meaning |
| --- | --- | --- |
| `pack` | string | Pack name; equals the file name without `.json`. |
| `version` | string | Pack version, `"major.minor"`. Bump the minor version for added or retuned rules, the major version when the schema or semantics change. |
| `rules` | array | One or more rule objects (at least one). |

### Rule fields

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique within the pack: uppercase pack prefix, hyphen, three digits (`PACK-001`). IDs are never reused or renumbered. |
| `name` | string | Short human-readable label shown in scan results. |
| `pattern` | string | The bytes to find: literal text for `"literal"`, a Python `re` regular expression for `"regex"`. Always ASCII source text; raw bytes are written as `\xNN` regex escapes. |
| `type` | `"regex"` or `"literal"` | How `pattern` is interpreted. `literal` means exact bytes, no metacharacters, no case folding. |
| `encoding` | `"ascii"`, `"utf16le"`, or `"both"` | Which byte view(s) of the file to match: one-byte (ASCII/latin-1) view, UTF-16LE wide strings, or both. |
| `severity` | `"info"`, `"low"`, `"medium"`, or `"high"` | Triage weight: `info` = context only (dual-use constants); `low` = common or weak signal; `medium` = notable indicator needing corroboration; `high` = strong indicator such as a ransomware command or full C2 token. |
| `tags` | array of strings | Lowercase kebab-case labels for filtering and pivoting. The prefix `cluster:` marks membership in a behavior cluster (see [Clusters](#clusters)). |
| `description` | string | What the rule means, how to interpret a hit, and known false positives. |

No other keys are defined. Rules carry exactly these nine fields; unknown fields should be rejected
by validators so typos fail loudly.

### Escaping in JSON

Patterns are regular expressions or literals in the pack's own right, and JSON adds a second layer of
escaping. Write every backslash that belongs to the pattern as `\\`:

| Decoded pattern | Text in the `.json` file | Matches |
| --- | --- | --- |
| `\x90` | `"\\x90"` | raw byte `0x90` |
| `\.` | `"\\."` | a literal dot |
| `\b` | `"\\b"` | word boundary (not a backspace) |
| `\s` | `"\\s"` | whitespace |
| `\\$Info` | `"\\\\$Info"` | literal `\$Info` (escaped dollar in the regex) |

`\xNN` is a two-digit hexadecimal byte. In a `"literal"` pattern it is **not** an escape: literal
patterns are matched as plain text, so a literal backslash needs no doubling beyond JSON's own rules.

## Matching semantics

### `literal`

The pattern text is encoded and searched for as an exact byte sequence, with no regex interpretation
and no case folding. For `ascii` the text is encoded as one-byte ASCII/latin-1; for `utf16le` it is
encoded as UTF-16LE (`"UPX!"` becomes `55 00 50 00 58 00 21 00`); `both` runs both searches.

### `regex`

Python `re` syntax, anchored nowhere, matched in multi-line / dot-all fashion over the one-byte view
of the file (byte `N` is character `U+00NN`). Consequences:

- `\xNN` denotes the raw byte `0xNN`; offsets are file offsets.
- `.` should be treated as matching any byte (equivalent to `re.DOTALL`).
- Case sensitivity is the default. Patterns that must ignore case say so themselves, usually with a
  leading `(?i)` or explicit character classes (`[Vv]ssadmin`). Do not apply global case-insensitive
  matching: `RANSOM-015` relies on Base58 being case-sensitive.
- `\b` is a word boundary between ASCII word characters and non-word characters (NUL, spaces,
  punctuation). Several rules end in `\b` so `.locked` does not match `.lockeddata`; real strings in
  binaries are NUL-terminated, so the boundary is satisfied.
- `[^\x00]{0,48}` is a bounded gap that never crosses a NUL terminator. All repetitions in the packs
  are bounded to keep matching linear-time and avoid runaway backtracking (ReDoS) on hostile input.
- Lookarounds are used sparingly (`(?!un|bl)`, `(?<![A-Za-z0-9])`) and are fixed-width or anchored,
  which Python `re` supports.

For `utf16le`, a pattern is matched against text decoded from UTF-16LE byte runs: each character is
two bytes, so a regex match starting at character index `i` inside a run that begins at file offset
`off` is reported at `off + 2 * i`. For `both`, run the one-byte pass and the wide pass and merge
results.

### Clusters

A pack rule holds one pattern, so co-occurrence is not expressed inside a single rule. Instead,
related indicators share `cluster:<name>` tags and consumers decide when a cluster is complete:

| Cluster tag | Member rules | Complete when |
| --- | --- | --- |
| `cluster:process-injection` | `API-001` VirtualAllocEx, `API-002` WriteProcessMemory, `API-003` CreateRemoteThread | All three match: remote shellcode injection. |
| `cluster:process-hollowing` | `API-001`, `API-002`, `API-004` Nt/ZwUnmapViewOfSection, `API-005` SetThreadContext, `API-006` ResumeThread | `API-004` plus `API-001` and `API-002`; `API-005`/`API-006` raise confidence. |
| `cluster:anti-debug` | `API-009` IsDebuggerPresent, `API-010` CheckRemoteDebuggerPresent, `API-011` Nt/ZwQueryInformationProcess | Two or more match. |
| `cluster:recovery-inhibition` | `API-013` vssadmin delete shadows, `API-014` wmic shadowcopy delete, `API-015` bcdedit tampering | Any single match is already high severity; two or more is a classic pre-encryption wipe. |
| `cluster:windows-hook` | `API-007` SetWindowsHookEx | Single-rule cluster. |
| `cluster:crypto-api` | `API-008` CryptEncrypt | Single-rule cluster. |
| `cluster:scheduled-task` | `API-012` schtasks | Single-rule cluster. |

Single-rule clusters exist so that every API rule can be grouped and filtered the same way.

## Adapting to `scan_yara_lite`

As shipped in v0.1.0, `scan_yara_lite(path, rules)` accepts `rules` in one of three forms: YARA-like
source text, a single structured rule object, or an array of structured rule objects. A pack object
(`{"pack": ..., "rules": [...]}`) is **not** accepted directly, because YARA-lite rules need an
identifier `name`, a `strings` list, and a `condition`. Translate each pack entry as follows:

| Pack field | YARA-lite structured rule | Notes |
| --- | --- | --- |
| `id` | `name` = id with `_` instead of `-` (`PACK-001` -> `PACK_001`); original kept in `meta.id` | Rule names must match `[A-Za-z_][A-Za-z0-9_]*`. |
| `tags` | `tags`, each sanitised to an identifier; originals kept in `meta.tags` | YARA-lite tags cannot contain `:` or `-`, so `cluster:process-injection` becomes `cluster_process_injection`. |
| `severity`, `description`, `pack`, `version`, `encoding` | `meta.severity`, `meta.description`, `meta.pack`, `meta.pack_version`, `meta.encoding` | YARA-lite returns `meta` alongside each rule result. |
| `pattern` + `type` | one pattern `{"id": "$p", "type": "string" or "regex", "value": pattern}` in `strings` | `literal` -> `string`, `regex` -> `regex` with `"dotall": true`. |
| `encoding` (literal only) | `"ascii": true` for `ascii`/`both`, `"wide": true` for `utf16le`/`both` | Native wide literal search, including UTF-16LE hit offsets. |
| - | `condition: "any of them"` | The rule matches when its single pattern hits. |

```python
import re


def tag_to_identifier(tag: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]", "_", tag)
    if not ident or ident[0].isdigit():
        ident = "t_" + ident
    return ident


def pack_to_yara_lite(pack: dict) -> list[dict]:
    """Translate a binlens rule pack into scan_yara_lite structured rule objects."""
    rules = []
    for rule in pack["rules"]:
        if rule["type"] == "literal":
            pattern = {
                "id": "$p",
                "type": "string",
                "value": rule["pattern"],
                "ascii": rule["encoding"] in ("ascii", "both"),
                "wide": rule["encoding"] in ("utf16le", "both"),
            }
        else:
            # YARA-lite regexes have no wide mode; they run on latin-1 decoded bytes.
            pattern = {"id": "$p", "type": "regex", "value": rule["pattern"], "dotall": True}
        rules.append(
            {
                "name": rule["id"].replace("-", "_"),
                "tags": [tag_to_identifier(t) for t in rule["tags"]],
                "meta": {
                    "id": rule["id"],
                    "pack": pack["pack"],
                    "pack_version": pack["version"],
                    "severity": rule["severity"],
                    "encoding": rule["encoding"],
                    "description": rule["description"],
                    "tags": " ".join(rule["tags"]),
                },
                "strings": [pattern],
                "condition": "any of them",
            }
        )
    return rules
```

Load a pack with `json.load`, pass the result of `pack_to_yara_lite(pack)` to `scan_yara_lite`, and
read each result's `matched`, `hits` (offset, length, encoding, matched preview), `tags`, and `meta`:

```python
import json

with open("rules/packers.json", encoding="utf-8") as fh:
    packers = json.load(fh)

result = scan_yara_lite("suspicious.exe", pack_to_yara_lite(packers))
for r in result["rules"]:
    if r["matched"]:
        print(r["meta"]["id"], r["meta"]["severity"], [h["offset_hex"] for h in r["hits"]])
```

### Behaviour notes and limitations

- **Regex and encoding.** YARA-lite rejects `wide`/`utf16le` on regex patterns: regexes only run over
  the one-byte (latin-1) view. Literal rules get native wide search through `"wide": true`. In this
  collection, literal rules with `encoding: "both"` (for example `PACK-010`, `API-001`-`API-003`) are
  covered in both views directly. Regex rules whose `encoding` is `utf16le` or `both` (most of
  `network-indicators.json` and `ransomware-notes.json`, plus several in the other packs) are only
  applied to the ASCII view by the translated rule. If you need UTF-16LE coverage for those rules,
  either:
  - run the `strings` tool with `encoding: "utf16le"` and apply the same `pattern` with Python `re`
    to each returned string (a character match at index `i` in a string reported at offset `off`
    corresponds to file offset `off + 2 * i`), or
  - where the regex is just an alternation of plain strings, add literal patterns with
    `"wide": true` instead.
  Regex rules with `encoding: "ascii"` (`PACK-001`, `PACK-003`, `PACK-004`, `PACK-005`, `PACK-007`,
  `PACK-009`, `PACK-011`, `PACK-013`, `PACK-015`, `CRYPTO-001`, `CRYPTO-002`, `CRYPTO-003`, and
  `CRYPTO-006`) are complete as translated. The remaining regex rules (`PACK-008`, `PACK-016`,
  `CRYPTO-005`, `API-004`, `API-011`-`API-015`, all `NET` rules, and all `RANSOM` rules) scan the
  ASCII view only until you add the wide pre-pass or convert them to wide literals.
- **Case sensitivity.** Do not set `nocase: true` on translated regexes. Rules that need
  case-insensitive matching already contain `(?i)`; forcing `nocase` would also weaken the Base58
  Bitcoin pattern in `RANSOM-015` and is unnecessary for the rest.
- **Regex delimiter in DSL.** The scanner's regex path and its `latin-1` text view make `\xNN`
  escapes, `\b`, and `[^\x00]` work exactly as described above. If you emit YARA-like source text
  instead of structured objects (for example for the CLI's `scan --rules <file>`, which reads
  YARA-lite source text), escape every `/` inside a regex body as `\/`, because `/` closes the regex
  literal. The URL regex in `NET-001` is the main rule affected. Structured rule objects avoid this
  quoting issue.
- **Result metadata.** The pack `severity` is not a YARA-lite concept: it travels in
  `rule["meta"]["severity"]`. Sort or filter on it in the calling agent or script.
- **Clusters.** To evaluate a cluster in one scan, collapse its member strings into a single
  YARA-lite rule with `condition: "all of them"` (or `"2 of them"` for the anti-debug cluster). For
  example, the process-injection cluster becomes:

```json
{
  "name": "cluster_process_injection",
  "tags": ["cluster_process_injection", "process_injection"],
  "meta": {"cluster": "process-injection", "severity": "high"},
  "strings": [
    {"id": "$alloc", "type": "string", "value": "VirtualAllocEx", "ascii": true, "wide": true},
    {"id": "$write", "type": "string", "value": "WriteProcessMemory", "ascii": true, "wide": true},
    {"id": "$thread", "type": "string", "value": "CreateRemoteThread", "ascii": true, "wide": true}
  ],
  "condition": "all of them"
}
```

  The rule matches only when all three strings are present, and `matched_string_ids` / `hits` show
  which member was seen where. Without a compound rule, aggregate translated results by the
  `cluster_` tag prefix.

- **YARA-lite source form.** The CLI `scan` command takes YARA-lite source text, not pack JSON. One
  structured rule translates to source like this:

```text
rule PACK_002 {
  meta:
    id = "PACK-002"
    pack = "packers"
    severity = "medium"
  strings:
    $p = "UPX!" ascii
  condition:
    any of them
}
```

  Regex rules use `/pattern/s` instead of a quoted string; `s` (dot-all) must be attached directly
  after the closing `/`, and regex patterns cannot carry the `wide` modifier.

## Adding or changing rules

1. Edit only the pack that owns the topic, or add a new `rules/<pack>.json` file with a new ID prefix.
2. Keep `pack` equal to the file stem and append to `rules`; never renumber or reuse existing IDs.
3. Validate JSON and every regex before opening a pull request:

   ```sh
   python -m json.tool rules/packers.json > /dev/null
   python -c "import json,re; p=json.load(open('rules/packers.json',encoding='utf-8')); [re.compile(r['pattern']) for r in p['rules'] if r['type']=='regex']; print(len(p['rules']), 'rules ok')"
   ```

4. Test each rule against at least one positive sample and benign look-alikes (for example `.unlocked`
   must not trigger `RANSOM-007`, and `bcdedit /enum` must not trigger `API-015`). Use synthetic or
   public benign files; never commit live malware.
5. Explain in `description` what a hit means and where it can false-positive. Prefer bounded
   quantifiers and keep patterns ASCII with `\xNN` byte escapes.
6. Update the counts in the table above and add a line under `Unreleased` in `CHANGELOG.md`.
7. Proposals and false-positive reports are welcome through the rule pack issue template.
