# 45-Second Demo Recording Script

**Runtime:** 45.0 seconds · **Canvas:** 1920×1080 (16:9), 30 fps · **Tone:** calm, concrete, no hype ·
**Format:** screen recording of an agent session + end card · **Sound:** optional light keystroke SFX,
burned-in captions so it works muted.

One prompt drives four real `binlens-mcp` workflows: triage, a packed-or-not decision, IOC
extraction with a YARA-lite scan, and a variant diff. No sample is executed; all samples are
synthetic lab fixtures created in the pre-roll below.

---

## Pre-roll checklist (do not record this part)

1. **Install** (in the same environment your MCP client launches):

   ```bash
   pip install binlens-mcp            # or: pip install -e .  from a checkout
   binlens --version                  # binlens 0.1.0
   ```

2. **Create the demo samples** in the repository root. Run the appendix script from
   [SHOWCASE.md](SHOWCASE.md#appendix--recreate-the-lab-samples) once. It produces:

   | File | Used for |
   | --- | --- |
   | `samples/invoice_0427.pdf.exe` | triage (PE32+, 2,048 bytes) |
   | `samples/updater.exe` | packed-or-not (PE + 64 KiB overlay, 67,584 bytes) |
   | `samples/beacon.bin` | IOC extraction (838 bytes) |
   | `samples/beacon.yar` | YARA-lite rule `Beacon_Config` (3 hits) |
   | `samples/campaign_a.exe`, `samples/campaign_b.exe` | structural diff |

3. **Connect the MCP server** to the client you will record (see [MCP_SETUP.md](MCP_SETUP.md)).
   Pre-approve the `binlens` tools for the session so no permission prompt interrupts the take, and
   run one warm-up call (`triage samples/invoice_0427.pdf.exe`) so model/tool startup is not on
   camera. Then start a fresh session in the repository root.
4. **Stage the terminal:** 1920×1080, dark theme (`#050B09` background, `#3DFF95` accent),
   110 columns × 34 rows, 18–20 px monospace font, large cursor. Hide autocomplete popups,
   notification banners, and personal paths. Confirm the agent's working directory is the
   repository root so the `samples/…` relative paths resolve.
5. **Safety check:** every indicator on screen is from a synthetic fixture (`.example` domains,
   documentation IP ranges). No real malware, no live indicators.
6. **Timing check:** read the voiceover aloud once with a stopwatch. It is 84 words; aim for about
   2.3 words per second. If your agent takes more than 3 seconds between tool calls, record the
   CLI fallback instead and cut it in (commands are in the next section).

### The prompt to paste at 0:04

```text
Use binlens for four things, briefly:
1. Triage samples/invoice_0427.pdf.exe
2. Is samples/updater.exe really packed? Check entropy.
3. Extract IOCs from samples/beacon.bin, then scan it with the rule in samples/beacon.yar (pass the rule text).
4. Diff samples/campaign_a.exe against samples/campaign_b.exe
Cite exact values from the tool output.
```

### CLI fallback / B-roll commands

If the agent session is slow or a tool call renders badly, record these in a clean terminal of the
same size and cut them in at the matching timecode:

```bash
binlens triage samples/invoice_0427.pdf.exe       # 0:06–0:15
binlens triage samples/updater.exe                # 0:15–0:20
binlens entropy samples/updater.exe               # 0:20–0:26
binlens ioc samples/beacon.bin                    # 0:26–0:31
binlens scan samples/beacon.bin --rules samples/beacon.yar   # 0:31–0:35
binlens diff samples/campaign_a.exe samples/campaign_b.exe   # 0:35–0:42
```

Keep the same voiceover timings when you substitute B-roll.

---

## Shot-by-shot timeline

| Time | Dur | Visual / action | On-screen caption | Voiceover |
| --- | --- | --- | --- | --- |
| **0:00–0:04** | 4s | Fade in on the recording terminal with a title overlay: lens mark + wordmark **binlens-mcp**, tagline "Reverse-engineer any binary from your agent." The agent prompt box sits empty behind it. | *Reverse-engineer any binary from your agent.* | "Your agent can read a binary — without ever running it." |
| **0:04–0:06** | 2s | Title clears. Paste the prompt block above into the agent and press Enter. No typing animation — paste is fine, it keeps the pace. | *One prompt · four workflows* | *(keystroke, no voice)* |
| **0:06–0:15** | 9s | The agent calls `triage` on `samples/invoice_0427.pdf.exe`. Its result scrolls; zoom 1.15× onto the agent's summary line. Highlight boxes on `"format": "PE"`, `"bits": 64`, `"sha256": "a7835723…6a40a"`, and `"likely_packed": false`. | **triage** → PE32+ · x86-64 · 2,048 bytes · SHA-256 `a7835723…6a40a` · not packed | "One prompt. Triage returns format, hashes, sections, entropy, and imports as structured JSON." |
| **0:15–0:26** | 11s | Next, the agent calls `triage` on `samples/updater.exe`; highlight `"likely_packed": true` **and** `"high_entropy_sections": []`. It then calls `entropy_map`; highlight `"high_entropy_blocks": 16` and a peak at `"offset_hex": "0x800"`. Agent's answer zooms in: *"Not packed — 64 KiB overlay starts at 0x800, after the last section."* | **triage:** likely_packed true · sections 0.51 / 2.32 / 0.70 bits/byte → **entropy_map:** 16 high blocks from `0x800` → **64 KiB overlay, not packed** | "Triage flags it as likely packed. Entropy map shows why that's wrong: sixteen high-entropy blocks start at 0x800 — a sixty-four-k overlay, not a packed body." |
| **0:26–0:35** | 9s | The agent calls `ioc_extract` on `samples/beacon.bin`; highlight the counts line (`urls 4 · ipv4 3 · domains 5 · registry_keys 3 · emails 2 · file_paths 5`, `total_unique: 22`). It reads `samples/beacon.yar`, calls `scan_yara_lite`, highlighting the three hits at `0x2d`, `0x10a`, `0x212` (the last one `utf16le`). | **ioc_extract** → 22 unique indicators (4 URLs · 3 IPv4 · 5 domains · 3 registry keys · 2 emails · 5 paths) · **scan_yara_lite** → 3 hits: `0x2d`, `0x10a`, `0x212` | "IOCs come out bucketed — URLs, IPs, domains, registry keys, emails, and paths — ASCII and UTF-16, with offsets." |
| **0:35–0:42** | 7s | The agent calls `diff` on `samples/campaign_a.exe` vs `samples/campaign_b.exe`. Highlight `"similarity": 0.825`, `"verdict": "similar"`, and `"only_b": ["kernel32.sleep"]`. Agent's one-liner: *"Same family; variant B adds Sleep."* | **diff** → similarity `0.825` · verdict `similar` · imports: `kernel32.exitprocess` → + `kernel32.sleep` | "Diff two variants: similar, zero point eight two — variant B just adds Sleep." |
| **0:42–0:45** | 3s | Hard cut to the end card on the dark grid background: lens mark + **binlens-mcp**, `pip install binlens-mcp`, "PE · ELF · Mach-O · pure Python stdlib · 9 read-only MCP tools", "Setup: docs/MCP_SETUP.md". | **binlens-mcp** — reverse-engineer any binary from your agent over MCP. `pip install binlens-mcp` | "Pure Python. Read-only. Nine tools. binlens-mcp." |

Total: 4 + 2 + 9 + 11 + 9 + 7 + 3 = **45 seconds**.

---

## Voiceover script (84 words)

> **[0:00]** Your agent can read a binary — without ever running it.
>
> **[0:06]** One prompt. Triage returns format, hashes, sections, entropy, and imports as structured
> JSON.
>
> **[0:15]** Triage flags it as likely packed. Entropy map shows why that's wrong: sixteen
> high-entropy blocks start at 0x800 — a sixty-four-k overlay, not a packed body.
>
> **[0:26]** IOCs come out bucketed — URLs, IPs, domains, registry keys, emails, and paths — ASCII
> and UTF-16, with offsets.
>
> **[0:35]** Diff two variants: similar, zero point eight two — variant B just adds Sleep.
>
> **[0:42]** Pure Python. Read-only. Nine tools. binlens-mcp.

Read "0x800" as "zero x eight hundred" or "offset eight hundred"; both fit. Keep the pause after
"sixteen high-entropy blocks start at 0x800" — it lands with the highlight box.

---

## Editing notes

- **Make the first frame sell it.** The title overlay is visible at 0:00 so muted autoplay and
  thumbnail pickers show the product name and tagline, not an empty prompt.
- **Zoom, don't scroll-hunt.** Tool JSON is long; use 1.15–1.3× punch-ins on the exact highlighted
  fields listed above, and keep each punch-in on screen for at least 1.5 seconds.
- **Keep captions burned in.** Each caption carries the numbers, so viewers who watch muted still
  get triage, the overlay insight, the IOC counts, and the diff verdict.
- **No dead air.** If a tool call lags, jump-cut between the prompt submit and the first result;
  keep the voiceover on the timeline, not on the cut.
- **Match the brand.** Export an end card from `assets/banner.svg` or `assets/social-preview.svg`
  (dark `#050B09`, electric green `#3DFF95`), or recreate it from `assets/logo.svg` + the text
  above.
- **Exports:** H.264 MP4, 1920×1080, 30 fps, AAC audio; plus a 12-second silent loop of 0:06–0:15
  as a 960 px-wide GIF for the README if you want a lightweight preview (keep it under 8 MB).
- **Fact check before publishing:** every number on screen comes from the appendix samples with
  `binlens-mcp` 0.1.0. If the fixtures or thresholds change, re-run this command set and update the
  captions and VO:

  ```bash
  binlens triage samples/invoice_0427.pdf.exe --json
  binlens triage samples/updater.exe --json
  binlens entropy samples/updater.exe --json
  binlens ioc samples/beacon.bin --json
  binlens scan samples/beacon.bin --rules samples/beacon.yar --json
  binlens diff samples/campaign_a.exe samples/campaign_b.exe --json
  ```

---

## Suggested post copy (for the upload)

> Your coding agent can now triage PE, ELF, and Mach-O binaries over MCP — no execution, no
> decompiler, no third-party runtime deps. Nine read-only tools: triage, strings, imports, entropy
> map, hexdump, IOC extraction, diff, YARA-lite scan, optional disasm.
>
> `pip install binlens-mcp` · 45-second demo below · setup guide in docs/MCP_SETUP.md

Hashtags if the platform uses them: `#MCP` `#reverseengineering` `#malwareanalysis` `#AIagents`
`#Python`.
