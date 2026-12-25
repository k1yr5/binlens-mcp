#!/usr/bin/env python3
"""End-to-end demo: talk to binlens-mcp over stdio like a coding agent would.

Usage (after `pip install -e .` or with PYTHONPATH=src):

    python tests/fixtures/gen_fixtures.py --out samples
    python examples/demo.py samples/fixture_pe64.exe
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip())
        return 2
    target = Path(argv[1]).resolve()
    if not target.is_file():
        print(f"Sample not found: {target}\nRun: python tests/fixtures/gen_fixtures.py --out samples")
        return 2

    env = os.environ.copy()
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUTF8"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-m", "binlens_mcp", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(message: dict) -> dict | None:
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
        if "id" not in message:
            return None
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("server closed the connection")
        return json.loads(line)

    init = rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0.1"}},
        }
    )
    print(f"server: {init['result']['serverInfo']['name']} {init['result']['serverInfo']['version']} (protocol {init['result']['protocolVersion']})")
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})

    tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    print("tools: ", ", ".join(t["name"] for t in tools["result"]["tools"]))

    triage = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "triage", "arguments": {"path": str(target)}}})
    t = triage["result"]["structuredContent"]
    print(f"\n[triage] {t['format']} {t['arch']} {t['bits']}-bit {t['endianness']}-endian, entry {t['entry_point_hex']}")
    print(f"         sha256 {t['hashes']['sha256']}")
    print(f"         imphash-lite {t['imphash_lite']}  entropy {t['overall_entropy']}  packed hint: {t['likely_packed']}")
    for sec in t["sections"]:
        print(f"         section {sec['name']:8s} size={sec.get('raw_size', sec.get('size')):<6} entropy={sec['entropy']}")

    imports = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "imports", "arguments": {"path": str(target)}}})
    imp = imports["result"]["structuredContent"]
    if imp["format"] == "PE":
        for dll in imp["imports"]:
            print(f"[imports] {dll['dll']}: {', '.join(f['name'] or '#' + str(f['ordinal']) for f in dll['functions'])}")
    elif imp["format"] == "ELF":
        print(f"[imports] needed={imp['needed']} imports={[s['name'] for s in imp['imports']]}")
    else:
        print(f"[imports] dylibs={imp['dylibs']} imports={[s['name'] for s in imp['imports']]}")

    iocs = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "ioc_extract", "arguments": {"path": str(target)}}})
    io = iocs["result"]["structuredContent"]
    print(f"[ioc_extract] {io['total_unique']} unique indicators")
    for key in ("urls", "ipv4", "domains", "emails", "registry_keys", "file_paths"):
        for value in io[key]:
            print(f"         {key:13s} {value}")

    rules = r"""rule Demo_URL {
  strings:
    $url = /https?:\/\/[A-Za-z0-9._\/:-]+/
    $marker = "BINLENS" ascii
  condition:
    any of them
}"""
    scan = rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "scan_yara_lite", "arguments": {"path": str(target), "rules": rules}}})
    s = scan["result"]["structuredContent"]
    print(f"[scan_yara_lite] {s['rule_count']} rule(s), {s['matched_rule_count']} matched, {s['total_hits']} hit(s)")
    for hit in s["rules"][0]["hits"]:
        print(f"         {hit['offset_hex']:>8s} {hit['string_id']} {hit['encoding']:7s} {hit['matched']}")

    proc.stdin.close()
    proc.wait(timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
