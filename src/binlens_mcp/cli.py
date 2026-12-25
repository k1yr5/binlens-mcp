"""Command-line interface for binlens (human tables by default, --json anywhere)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Callable, Sequence

from . import __version__
from .analysis import (
    diff_binaries,
    disasm,
    entropy_map,
    extract_strings,
    get_imports,
    hexdump,
    ioc_extract,
    triage,
)
from .errors import BinLensError, InvalidArgument
from .server import serve_stdio
from .util import hex_addr, read_binary
from .yara_lite import scan_yara_lite


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------


def _clip(text: str, limit: int | None) -> str:
    if limit is None or len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def _table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    aligns: Sequence[str] | None = None,
    max_widths: Sequence[int | None] | None = None,
) -> str:
    """Render a plain-text table with a header underline."""

    ncols = len(headers)
    align_list = list(aligns) if aligns is not None else ["<"] * ncols
    width_limits = list(max_widths) if max_widths is not None else [None] * ncols
    str_rows: list[list[str]] = []
    for row in rows:
        cells = [_clip(str(cell), width_limits[i]) for i, cell in enumerate(row)]
        if len(cells) < ncols:
            cells.extend([""] * (ncols - len(cells)))
        str_rows.append(cells)
    widths = [len(str(h)) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(cells: Sequence[str]) -> str:
        parts = []
        for i, cell in enumerate(cells):
            parts.append(format(cell, align_list[i] + str(widths[i])))
        return " | ".join(parts)

    lines = [fmt([str(h) for h in headers]), "-+-".join("-" * w for w in widths)]
    lines.extend(fmt(row) for row in str_rows)
    return "\n".join(lines)


def _fmt_list(items: Sequence[str], limit: int = 12) -> str:
    if not items:
        return "none"
    shown = list(items[:limit])
    text = ", ".join(shown)
    if len(items) > limit:
        text += f", ... (+{len(items) - limit} more)"
    return text


# ---------------------------------------------------------------------------
# Human renderers
# ---------------------------------------------------------------------------


def render_triage(p: dict[str, Any]) -> str:
    lines = [
        f"File:          {p['path']}",
        f"Format:        {p['format']} ({p['arch']}, {p['bits']}-bit, {p['endianness']}-endian)",
        f"Entry point:   {p['entry_point_hex']} ({p['entry_point']})",
        f"File size:     {p['file_size']} bytes",
        f"MD5:           {p['hashes']['md5']}",
        f"SHA1:          {p['hashes']['sha1']}",
        f"SHA256:        {p['hashes']['sha256']}",
        f"imphash-lite:  {p['imphash_lite']}  ({p['import_token_count']} import tokens)",
        f"Entropy:       {p['overall_entropy']:.4f} bits/byte",
    ]
    if p["likely_packed"]:
        high = ", ".join(f"{s['name'] or '?'}={s['entropy']:.2f}" for s in p["high_entropy_sections"]) or "overall file"
        lines.append(f"Packed hint:   yes (high entropy: {high})")
    else:
        lines.append("Packed hint:   no")
    if p["format"] == "PE":
        summ = p["imports_summary"]
        lines.extend(
            [
                f"Subsystem:     {p['subsystem']}",
                f"Image base:    {p['image_base_hex']}",
                f"Linker:        {p['linker_version']}",
                f"COFF time:     {p['timestamp']} (0x{p['timestamp']:08x})",
                f"Imports:       {summ['dll_count']} DLL(s), {summ['import_count']} function(s), "
                f"{summ['export_count']} export(s), {summ['resource_count']} resource(s)",
            ]
        )
    elif p["format"] == "ELF":
        summ = p["imports_summary"]
        lines.extend(
            [
                f"ELF type:      {p['type']} (OS ABI: {p['os_abi']})",
                f"Interpreter:   {p['interpreter'] or 'none'}",
                f"Needed libs:   {_fmt_list(p['needed'])}",
                f"Dynsym:        {summ['dynsym_import_count']} import(s), {summ['dynsym_export_count']} export(s), "
                f"{summ['relocation_count']} relocation(s)",
            ]
        )
    elif p["format"] == "Mach-O":
        summ = p["imports_summary"]
        lines.extend(
            [
                f"Mach-O type:   {p['file_type']} (PIE: {'yes' if p['pie'] else 'no'})",
                f"Universal:     {'yes (' + str(len(p['slices'])) + ' slices; parsed slice 0)' if p['universal'] else 'no'}",
                f"Dylibs:        {_fmt_list(p['dylibs'])}",
                f"Symbols:       {summ['import_count']} import(s), {summ['export_count']} export(s), "
                f"{summ['symbol_count']} total; {len(p['load_commands'])} load command(s)",
            ]
        )
    lines.extend(["", "Sections"])
    if p["format"] == "PE":
        rows = [
            [
                s["name"],
                hex_addr(s["virtual_address"]),
                hex_addr(s["virtual_size"]),
                hex_addr(s["raw_size"]),
                hex_addr(s["raw_offset"]),
                f"{s['entropy']:.4f}",
                ",".join(s.get("flags", [])),
            ]
            for s in p["sections"]
        ]
        lines.append(
            _table(
                ["Name", "Address", "VirtSize", "RawSize", "RawOffset", "Entropy", "Flags"],
                rows,
                aligns=["<", ">", ">", ">", ">", ">", "<"],
            )
        )
    elif p["format"] == "ELF":
        rows = [
            [
                s["name"] or "(null)",
                s["type"],
                hex_addr(s["address"]),
                hex_addr(s["size"]),
                hex_addr(s["offset"]),
                f"{s['entropy']:.4f}",
                ",".join(s.get("flags", [])),
            ]
            for s in p["sections"]
        ]
        lines.append(
            _table(
                ["Name", "Type", "Address", "Size", "Offset", "Entropy", "Flags"],
                rows,
                aligns=["<", "<", ">", ">", ">", ">", "<"],
            )
        )
    else:
        rows = [
            [
                s["name"],
                s["segment"],
                hex_addr(s["address"]),
                hex_addr(s["size"]),
                hex_addr(s["offset"]),
                f"{s['entropy']:.4f}",
            ]
            for s in p["sections"]
        ]
        lines.append(
            _table(
                ["Name", "Segment", "Address", "Size", "Offset", "Entropy"],
                rows,
                aligns=["<", "<", ">", ">", ">", ">"],
            )
        )
    if p["format"] == "PE" and p.get("data_directories"):
        lines.extend(["", "Data directories"])
        rows = [
            [d["name"], hex_addr(d["rva"]), hex_addr(d["size"]), hex_addr(d["offset"]) if d.get("offset") is not None else "-"]
            for d in p["data_directories"]
        ]
        lines.append(_table(["Name", "RVA", "Size", "FileOffset"], rows, aligns=["<", ">", ">", ">"]))
    return "\n".join(lines)


def render_strings(p: dict[str, Any]) -> str:
    summary = (
        f"{p['count']} string(s) (min_len={p['min_len']}, encoding={p['encoding']}"
        + (f", filter={p['filter']!r}" if p["filter"] is not None else "")
        + ")"
        + (" [truncated]" if p["truncated"] else "")
    )
    if not p["strings"]:
        return summary + "\nNo strings matched."
    rows = [[s["offset_hex"], s["encoding"], s["length"], s["value"]] for s in p["strings"]]
    table = _table(["Offset", "Encoding", "Len", "String"], rows, aligns=["<", "<", ">", "<"], max_widths=[None, None, None, 140])
    return summary + "\n" + table


def render_imports(p: dict[str, Any]) -> str:
    lines = [
        f"File:          {p['path']}",
        f"Format:        {p['format']} ({p['arch']}, {p['bits']}-bit)",
        f"imphash-lite:  {p['imphash_lite']}",
    ]
    if p["format"] == "PE":
        lines.append(
            f"Summary:       {p['dll_count']} DLL(s), {p['import_count']} imported function(s), "
            f"{p['export_count']} export(s), {p['resources']['count']} resource(s)"
        )
        lines.extend(["", "Imports"])
        rows = []
        for dll in p["imports"]:
            for fn in dll["functions"]:
                if fn.get("name"):
                    rows.append([dll["dll"], fn["name"], fn["hint"] if fn["hint"] is not None else "-", "-"])
                else:
                    rows.append([dll["dll"], "(import by ordinal)", "-", fn.get("ordinal")])
        if rows:
            lines.append(
                _table(["DLL", "Function", "Hint", "Ordinal"], rows, aligns=["<", "<", ">", ">"])
            )
        else:
            lines.append("(no imports)")
        lines.extend(["", "Exports"])
        exp = p["exports"]
        if exp["present"] and exp["symbols"]:
            lines.append(f"Export DLL: {exp.get('dll_name') or '(unnamed)'}  (base ordinal {exp.get('base_ordinal')})")
            rows = [
                [
                    s["name"],
                    s["ordinal"],
                    hex_addr(s["rva"]),
                    hex_addr(s["address"]),
                    s["forwarder"] or "-",
                ]
                for s in exp["symbols"]
            ]
            lines.append(_table(["Name", "Ordinal", "RVA", "Address", "Forwarder"], rows, aligns=["<", ">", ">", ">", "<"]))
        else:
            lines.append("(no exports)")
        lines.extend(["", "Resources"])
        res = p["resources"]
        if res["count"]:
            rows = [[t, c] for t, c in sorted(res["types"].items())]
            lines.append(f"{res['count']} resource(s), {res['total_size']} bytes total")
            lines.append(_table(["Type", "Count"], rows, aligns=["<", ">"]))
        else:
            lines.append("(no resources)")
        return "\n".join(lines)

    if p["format"] == "ELF":
        ds = p["dynsym"]
        rel = p["relocations"]
        lines.extend(
            [
                f"SONAME:        {p['soname'] or '-'}",
                f"Needed:        {_fmt_list(p['needed'])}",
                f"RPATH:         {_fmt_list(p['rpath'])}",
                f"RUNPATH:       {_fmt_list(p['runpath'])}",
                f"Dynsym:        {ds['total']} total, {ds['import_count']} import(s), {ds['export_count']} export(s)"
                + (" [truncated]" if p["imports_truncated"] or p["exports_truncated"] else ""),
                "",
                "Imports",
            ]
        )
        if p["imports"]:
            rows = [[s["name"], s["type"], s["bind"], hex_addr(s["value"]), s["size"]] for s in p["imports"]]
            lines.append(_table(["Name", "Type", "Bind", "Value", "Size"], rows, aligns=["<", "<", "<", ">", ">"]))
        else:
            lines.append("(no imports)")
        lines.extend(["", "Exports"])
        if p["exports"]:
            rows = [[s["name"], s["type"], s["bind"], hex_addr(s["value"]), s["size"]] for s in p["exports"]]
            lines.append(_table(["Name", "Type", "Bind", "Value", "Size"], rows, aligns=["<", "<", "<", ">", ">"]))
        else:
            lines.append("(no exports)")
        lines.extend(["", f"Relocations ({rel['total']} total)"])
        if rel["total"]:
            if rel["by_section"]:
                rows = [[sec, count] for sec, count in sorted(rel["by_section"].items())]
                lines.append(_table(["Section", "Count"], rows, aligns=["<", ">"]))
            if rel["by_type"]:
                rows = [[rtype, count] for rtype, count in sorted(rel["by_type"].items())]
                lines.append("")
                lines.append(_table(["Type", "Count"], rows, aligns=["<", ">"]))
            if rel["entries"]:
                lines.append("")
                rows = [
                    [
                        hex_addr(e["offset"]),
                        e["type"],
                        e["symbol"] or "-",
                        e["addend"] if e["addend"] is not None else "-",
                    ]
                    for e in rel["entries"][:64]
                ]
                lines.append(_table(["Offset", "Type", "Symbol", "Addend"], rows, aligns=[">", "<", "<", ">"]))
                if len(rel["entries"]) > 64:
                    lines.append(f"... {len(rel['entries']) - 64} more relocation entries omitted (use --json for all).")
        else:
            lines.append("(no relocations)")
        return "\n".join(lines)

    # Mach-O
    sy = p["symbols"]
    lines.extend(
        [
            f"Install name:  {p['install_name'] or '-'}",
            f"Dylibs:        {_fmt_list(p['dylibs'])}",
            f"Symbols:       {sy['total']} total, {sy['import_count']} import(s), {sy['export_count']} export(s)"
            + (" [truncated]" if p["imports_truncated"] or p["exports_truncated"] else ""),
            "",
            "Imports",
        ]
    )
    if p["imports"]:
        rows = [[s["name"], s["type"], s["section"], hex_addr(s["value"])] for s in p["imports"]]
        lines.append(_table(["Name", "Type", "Section", "Value"], rows, aligns=["<", "<", ">", ">"]))
    else:
        lines.append("(no imports)")
    lines.extend(["", "Exports"])
    if p["exports"]:
        rows = [[s["name"], s["type"], s["section"], hex_addr(s["value"])] for s in p["exports"]]
        lines.append(_table(["Name", "Type", "Section", "Value"], rows, aligns=["<", "<", ">", ">"]))
    else:
        lines.append("(no exports)")
    return "\n".join(lines)


def render_entropy(p: dict[str, Any]) -> str:
    lines = [
        f"File:        {p['path']} ({p['file_size']} bytes)",
        f"Block size:  {p['block_size']} bytes; {p['total_blocks']} block(s)",
        f"Entropy:     overall={p['overall_entropy']:.4f} mean={p['mean_entropy']:.4f} "
        f"min={p['min_entropy']:.4f} max={p['max_entropy']:.4f}",
        f"High blocks: {p['high_entropy_blocks']} block(s) >= {p['high_entropy_threshold']}  "
        f"packing_suspected={'yes' if p['packing_suspected'] else 'no'}",
    ]
    if p["blocks_truncated"]:
        lines.append(f"Note:        only the first {p['returned_blocks']} blocks are listed; peaks/statistics cover all blocks.")
    lines.extend(["", "Top peaks"])
    if p["top_peaks"]:
        rows = [[f"#{x['index']}", x["offset_hex"], x["size"], f"{x['entropy']:.4f}"] for x in p["top_peaks"]]
        lines.append(_table(["Block", "Offset", "Size", "Entropy"], rows, aligns=[">", ">", ">", ">"]))
    else:
        lines.append("(no peaks)")
    lines.extend(["", "Blocks"])
    shown = p["blocks"][:64]
    rows = [[f"#{b['index']}", hex_addr(b["offset"]), b["size"], f"{b['entropy']:.4f}"] for b in shown]
    lines.append(_table(["Block", "Offset", "Size", "Entropy"], rows, aligns=[">", ">", ">", ">"]))
    if p["total_blocks"] > len(shown):
        lines.append(f"... {p['total_blocks'] - len(shown)} more block(s) omitted from this table.")
    return "\n".join(lines)


def render_ioc(p: dict[str, Any]) -> str:
    counts = p["counts"]
    summary = ", ".join(f"{k}={v}" for k, v in counts.items())
    lines = [
        f"File:   {p['path']} ({p['file_size']} bytes)",
        f"IOCs:   {p['total_unique']} unique ({summary})",
    ]
    categories = [
        ("URLs", "urls"),
        ("IPv4", "ipv4"),
        ("Domains", "domains"),
        ("Registry keys", "registry_keys"),
        ("Emails", "emails"),
        ("File paths", "file_paths"),
    ]
    if p["total_unique"] == 0:
        lines.append("No IOCs found.")
        return "\n".join(lines)
    for title, key in categories:
        if p[key]:
            lines.extend(["", f"{title} ({len(p[key])})"])
            lines.append(_table(["Value"], [[v] for v in p[key]], max_widths=[160]))
    return "\n".join(lines)


def render_diff(p: dict[str, Any]) -> str:
    a, b = p["a"], p["b"]
    lines = [
        f"A: {a['path']}  [{a['format']} {a['arch']} {a['bits']}-bit, {a['file_size']} bytes, sha256 {a['sha256'][:16]}...]",
        f"B: {b['path']}  [{b['format']} {b['arch']} {b['bits']}-bit, {b['file_size']} bytes, sha256 {b['sha256'][:16]}...]",
        f"Similarity: {p['similarity']:.4f}  verdict: {p['verdict']}  identical: {'yes' if p['identical'] else 'no'}",
        "Weights:    header 0.30, sections 0.35, imports 0.35",
        "",
        f"Header (score {p['header']['score']:.4f}, {p['header']['matches']}/{p['header']['total_fields']} fields match)",
    ]
    rows = [[f["field"], f["a"], f["b"], "yes" if f["match"] else "no"] for f in p["header"]["fields"]]
    lines.append(_table(["Field", "A", "B", "Match"], rows, aligns=["<", "<", "<", "<"]))
    sec = p["sections"]
    lines.extend(
        [
            "",
            f"Sections (score {sec['score']:.4f}; A={sec['a_count']}, B={sec['b_count']})",
            f"Common: {_fmt_list(sec['common'])}",
            f"Only A: {_fmt_list(sec['only_a'])}",
            f"Only B: {_fmt_list(sec['only_b'])}",
        ]
    )
    if sec["matched"]:
        rows = [
            [m["name"], m["a_size"], m["b_size"], f"{m['size_ratio']:.4f}", f"{m['a_entropy']:.4f}", f"{m['b_entropy']:.4f}"]
            for m in sec["matched"]
        ]
        lines.append("")
        lines.append(
            _table(
                ["Section", "A size", "B size", "Size ratio", "A entropy", "B entropy"],
                rows,
                aligns=["<", ">", ">", ">", ">", ">"],
            )
        )
    imp = p["imports"]
    lines.extend(
        [
            "",
            f"Imports (score {imp['score']:.4f}; A={imp['a_count']}, B={imp['b_count']}; "
            f"imphash-lite match: {'yes' if imp['imphash_lite_match'] else 'no'})",
            f"Common: {_fmt_list(imp['common'])}",
            f"Only A: {_fmt_list(imp['only_a'])}",
            f"Only B: {_fmt_list(imp['only_b'])}",
        ]
    )
    return "\n".join(lines)


def render_hexdump(p: dict[str, Any]) -> str:
    header = (
        f"File: {p['path']} ({p['file_size']} bytes)  offset={p['offset_hex']}  "
        f"length={p['length']}" + (" [clamped to EOF]" if p["truncated"] else "")
    )
    lines = [header]
    for line in p["lines"]:
        parts = line["hex"].split()
        left = " ".join(parts[:8])
        right = " ".join(parts[8:])
        lines.append(f"{line['offset']:08x}  {left:<23}  {right:<23}  |{line['ascii']}|")
    return "\n".join(lines)


def render_disasm(p: dict[str, Any]) -> str:
    t = p["target"]
    target_desc = f"{t['kind']}"
    if t.get("symbol"):
        target_desc += f" symbol={t['symbol']!r}"
    lines = [
        f"File:      {p['path']} [{p['format']} {p['arch']} {p['bits']}-bit {p['endianness']}-endian]",
        f"Target:    {target_desc} file_offset={t['file_offset_hex']} virtual_address={t['virtual_address_hex'] or '-'}",
        f"Capstone:  {p['capstone_version']}  ({p['count']} instruction(s) decoded, {p['bytes_available']} byte(s) available)",
    ]
    if not p["instructions"]:
        lines.append("No instructions decoded.")
        return "\n".join(lines)
    rows = [[i["address_hex"], i["bytes"], i["text"]] for i in p["instructions"]]
    lines.append("")
    lines.append(_table(["Address", "Bytes", "Instruction"], rows, aligns=["<", "<", "<"]))
    return "\n".join(lines)


def render_scan(p: dict[str, Any]) -> str:
    lines = [
        f"File:   {p['path']} ({p['file_size']} bytes)",
        f"Rules:  {p['rule_count']} evaluated, {p['matched_rule_count']} matched, {p['total_hits']} pattern hit(s)",
    ]
    for rule in p["rules"]:
        status = "MATCH" if rule["matched"] else "no match"
        extra = f"  tags: {', '.join(rule['tags'])}" if rule["tags"] else ""
        lines.extend(["", f"Rule {rule['name']} [{status}]  condition: {rule['condition']}{extra}"])
        if rule["hits"]:
            rows = [
                [
                    h["offset_hex"],
                    h["string_id"],
                    h["encoding"],
                    h["length"],
                    h["matched"].replace("\n", "\\n").replace("\r", "\\r"),
                ]
                for h in rule["hits"][:64]
            ]
            lines.append(
                _table(
                    ["Offset", "String", "Encoding", "Length", "Matched"],
                    rows,
                    aligns=[">", "<", "<", ">", "<"],
                    max_widths=[None, None, None, None, 80],
                )
            )
            if len(rule["hits"]) > 64:
                lines.append(f"... {len(rule['hits']) - 64} more hit(s) omitted (use --json for all).")
        else:
            lines.append("  no pattern hits")
    return "\n".join(lines)


RENDERERS: dict[str, Callable[[dict[str, Any]], str]] = {
    "triage": render_triage,
    "strings": render_strings,
    "imports": render_imports,
    "entropy": render_entropy,
    "ioc": render_ioc,
    "diff": render_diff,
    "hexdump": render_hexdump,
    "disasm": render_disasm,
    "scan": render_scan,
}


# ---------------------------------------------------------------------------
# Argument parsing / dispatch
# ---------------------------------------------------------------------------


def _auto_int(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {text!r}") from exc


def _add_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit the structured JSON result instead of a human-readable table.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binlens",
        description="Static binary triage for coding agents and humans: PE, ELF, and Mach-O in pure Python.",
        epilog="Run 'binlens serve' (or 'binlens-mcp') to start the MCP stdio server.",
    )
    parser.add_argument("--version", action="version", version=f"binlens {__version__}")
    parser.add_argument("--json", action="store_true", default=False, help="Emit structured JSON instead of human tables.")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = sub.add_parser("triage", help="Summarise format, headers, sections, hashes, and imphash-lite.")
    p.add_argument("path", help="Path to a PE, ELF, or Mach-O binary.")
    _add_json_flag(p)

    p = sub.add_parser("strings", help="Extract printable ASCII / UTF-16LE strings.")
    p.add_argument("path", help="Path to any file.")
    p.add_argument("--min-len", type=int, default=4, help="Minimum string length (default: 4).")
    p.add_argument("--encoding", choices=["ascii", "utf16le", "both"], default="both", help="Encoding(s) to scan (default: both).")
    p.add_argument("--filter", default=None, help="Only return strings matching this Python regex.")
    _add_json_flag(p)

    p = sub.add_parser("imports", help="Show imports, exports, libraries, and relocation summaries.")
    p.add_argument("path", help="Path to a PE, ELF, or Mach-O binary.")
    _add_json_flag(p)

    p = sub.add_parser("entropy", help="Per-block Shannon entropy map with top peaks.")
    p.add_argument("path", help="Path to any file.")
    p.add_argument("--block-size", type=int, default=4096, help="Block size in bytes, 64..1048576 (default: 4096).")
    _add_json_flag(p)

    p = sub.add_parser("ioc", help="Extract URLs, IPv4s, domains, registry keys, emails, and file paths.")
    p.add_argument("path", help="Path to any file.")
    _add_json_flag(p)

    p = sub.add_parser("diff", help="Compare two binaries by header, sections, and imports.")
    p.add_argument("a", help="First binary.")
    p.add_argument("b", help="Second binary.")
    _add_json_flag(p)

    p = sub.add_parser("hexdump", help="Hex + ASCII dump of a byte range.")
    p.add_argument("path", help="Path to any file.")
    p.add_argument("--offset", type=_auto_int, default=0, help="Start offset; decimal or 0x hex (default: 0).")
    p.add_argument("--length", type=_auto_int, default=256, help="Number of bytes, 1..65536 (default: 256).")
    _add_json_flag(p)

    p = sub.add_parser("disasm", help="Disassemble at a symbol/offset (requires optional capstone).")
    p.add_argument("path", help="Path to a PE, ELF, or Mach-O binary.")
    p.add_argument("symbol_or_offset", nargs="?", default="entry", help="Symbol, 'entry', offset, or vaddr:0x... (default: entry).")
    p.add_argument("--count", type=int, default=16, help="Maximum instructions, 1..256 (default: 16).")
    _add_json_flag(p)

    p = sub.add_parser("scan", help="Run YARA-lite rules from a file against any file.")
    p.add_argument("path", help="Path to any file.")
    p.add_argument("--rules", required=True, help="Path to a UTF-8 file containing YARA-lite rule source.")
    _add_json_flag(p)

    p = sub.add_parser("serve", help="Run the MCP stdio server (newline-delimited JSON-RPC 2.0).")
    return parser


def _run(args: argparse.Namespace) -> dict[str, Any]:
    cmd = args.command
    if cmd == "triage":
        return triage(args.path)
    if cmd == "strings":
        return extract_strings(args.path, min_len=args.min_len, encoding=args.encoding, filter=args.filter)
    if cmd == "imports":
        return get_imports(args.path)
    if cmd == "entropy":
        return entropy_map(args.path, block_size=args.block_size)
    if cmd == "ioc":
        return ioc_extract(args.path)
    if cmd == "diff":
        return diff_binaries(args.a, args.b)
    if cmd == "hexdump":
        return hexdump(args.path, offset=args.offset, length=args.length)
    if cmd == "disasm":
        return disasm(args.path, args.symbol_or_offset, count=args.count)
    if cmd == "scan":
        raw = read_binary(args.rules)
        try:
            rules_text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidArgument(f"Rules file is not valid UTF-8: {args.rules}", details={"rules_path": args.rules}) from exc
        return scan_yara_lite(args.path, rules_text)
    raise InvalidArgument(f"Unknown command: {cmd}")


def _configure_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


def main(argv: Sequence[str] | None = None) -> int:
    _configure_console()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "serve":
        return serve_stdio()
    json_mode = bool(getattr(args, "json", False))
    try:
        payload = _run(args)
    except BinLensError as exc:
        if json_mode:
            print(json.dumps({"error": exc.to_dict()}, ensure_ascii=False, indent=2))
        else:
            print(f"binlens: error [{exc.code}]: {exc.message}", file=sys.stderr)
            install = exc.details.get("install") if isinstance(exc.details, dict) else None
            if install:
                print(f"hint: {install}", file=sys.stderr)
        return 1
    if json_mode:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(RENDERERS[args.command](payload))
    return 0


def mcp_main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``binlens-mcp`` script: default to ``serve`` with no args."""

    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        args = ["serve"]
    return main(args)
