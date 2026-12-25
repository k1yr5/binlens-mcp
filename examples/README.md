# Examples

| File | Purpose |
| --- | --- |
| `mcp/claude_code.mcp.json` | Copy to `.mcp.json` in a project (or run `claude mcp add binlens -- binlens-mcp serve`). |
| `mcp/codex.config.toml` | Append to `~/.codex/config.toml`. |
| `mcp/opencode.json` | Merge into `opencode.json` (project) or `~/.config/opencode/opencode.json` (global). Uses OpenCode 2's `mcp.servers` shape with `protocol: "legacy"`. |
| `mcp/cursor.mcp.json` | Copy to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global). |
| `rules/beacon.yar` | YARA-lite rules you can run with `binlens scan` or the `scan_yara_lite` MCP tool. |
| `demo.py` | A stdlib-only script that drives the MCP server over stdio end to end. |

If a GUI client cannot find `binlens-mcp` on `PATH`, replace `"command": "binlens-mcp", "args": ["serve"]` with:

```json
{
  "command": "python",
  "args": ["-m", "binlens_mcp", "serve"]
}
```

(better yet, use the absolute path to the Python interpreter that has `binlens-mcp` installed).

Run the demo from the repository root:

```bash
python tests/fixtures/gen_fixtures.py --out samples
python examples/demo.py samples/fixture_pe64.exe
```

Scan with the example rules:

```bash
binlens scan samples/fixture_pe64.exe --rules examples/rules/beacon.yar
```
