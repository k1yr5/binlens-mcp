"""High-level binary analyses shared by the CLI and the MCP server.

All functions accept untrusted tool arguments, validate them, and raise
``BinLensError`` subclasses for expected failures. Return values are plain
JSON-serialisable dictionaries.
"""

from __future__ import annotations

import hashlib
import heapq
import importlib
import itertools
import os
import re
from collections import Counter
from typing import Any, Iterator
from urllib.parse import urlsplit

from .errors import BinaryFormatError, BinLensError, CapstoneMissingError, InvalidArgument
from .formats import parse_binary
from .regex_safety import RegexSafetyError, compile_safe_regex
from .util import (
    check_path_argument,
    entropy,
    entropy_from_counts,
    hex_addr,
    hashes,
    open_binary,
    read_binary,
    require_int,
    require_str,
    round_entropy,
)

MAX_STRING_RESULTS = 5000
MAX_STRING_VALUE_CHARS = 4096
MAX_STRING_SCAN_CANDIDATES = 100_000
MAX_STRING_SCAN_CHARS = 4_000_000
ENTROPY_BLOCK_MIN = 64
ENTROPY_BLOCK_MAX = 1_048_576
MAX_ENTROPY_BLOCKS = 4096
TOP_PEAKS = 8
HIGH_ENTROPY_THRESHOLD = 7.2
HEXDUMP_MAX_LENGTH = 65536
DISASM_MAX_COUNT = 256
ENTRY_ALIASES = {"entry", "entrypoint", "entry_point", "_start"}

# ASCII / UTF-16LE printable runs, matched in C-speed by the re engine.
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]+")
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00)+")

IOC_STRING_PREFIX_CHARS = 4096
IOC_MAX_CANDIDATES = 50_000
IOC_MAX_CHARS = 4_000_000


# ---------------------------------------------------------------------------
# Format helpers
# ---------------------------------------------------------------------------


def imphash_lite_tokens(parsed: dict[str, Any]) -> list[str]:
    """Return normalised import tokens used by ``imphash-lite`` and ``diff``.

    PE:     ``<dll stem>.<function>`` per thunk, e.g. ``kernel32.exitprocess``;
            ordinal imports use ``<dll stem>.ordinal<N>``.
    ELF:    ``lib:<soname>`` for DT_NEEDED entries followed by
            ``sym:<undefined symbol>`` for undefined dynamic symbols.
    Mach-O: ``lib:<dylib>`` for LC_LOAD_DYLIB entries followed by
            ``sym:<undefined symbol>`` for undefined external symbols.
    All tokens are lower-cased.
    """

    fmt = parsed["format"]
    tokens: list[str] = []
    if fmt == "PE":
        for imp in parsed["imports"]:
            stem = os.path.splitext(imp["dll"].lower())[0]
            for fn in imp["functions"]:
                if fn.get("name"):
                    tokens.append(f"{stem}.{fn['name'].lower()}")
                else:
                    tokens.append(f"{stem}.ordinal{fn.get('ordinal')}")
    elif fmt == "ELF":
        tokens.extend(f"lib:{name.lower()}" for name in parsed["needed"])
        tokens.extend(f"sym:{sym['name'].lower()}" for sym in parsed["dynsym"]["imports"])
    elif fmt == "Mach-O":
        tokens.extend(f"lib:{name.lower()}" for name in parsed["dylibs"])
        tokens.extend(f"sym:{sym['name'].lower()}" for sym in parsed["symbols"]["imports"])
    return tokens


def imphash_lite(tokens: list[str]) -> str:
    """MD5 of comma-joined lowercase import tokens (empty imports still hash)."""

    return hashlib.md5(",".join(tokens).encode("utf-8")).hexdigest()


def _load_parsed(path: Any, name: str = "path") -> tuple[str, bytes, dict[str, Any]]:
    p = check_path_argument(path, name)
    data = read_binary(p)
    parsed = parse_binary(data)
    return p, data, parsed


# ---------------------------------------------------------------------------
# strings
# ---------------------------------------------------------------------------


def _iter_ascii_strings(data: bytes, min_len: int) -> Iterator[tuple[int, str, str]]:
    # re.finditer runs in C and returns non-overlapping runs in offset order;
    # this is dramatically faster than a per-byte Python loop on large files.
    for match in _ASCII_RUN_RE.finditer(data):
        start, end = match.span()
        if end - start >= min_len:
            yield start, "ascii", data[start:end].decode("ascii")


def _iter_utf16le_strings(data: bytes, min_len: int) -> Iterator[tuple[int, str, str]]:
    for match in _UTF16LE_RUN_RE.finditer(data):
        start, end = match.span()
        if (end - start) // 2 >= min_len:
            yield start, "utf16le", data[start:end].decode("utf-16-le")


def _iter_strings(data: bytes, min_len: int, encoding: str) -> Iterator[tuple[int, str, str]]:
    streams: list[Iterator[tuple[int, str, str]]] = []
    if encoding in ("ascii", "both"):
        streams.append(_iter_ascii_strings(data, min_len))
    if encoding in ("utf16le", "both"):
        streams.append(_iter_utf16le_strings(data, min_len))
    if len(streams) == 1:
        return streams[0]
    return heapq.merge(*streams, key=lambda item: (item[0], item[1]))


def extract_strings(path: Any, min_len: Any = 4, encoding: Any = "both", filter: Any = None) -> dict[str, Any]:
    """Extract printable ASCII and/or UTF-16LE strings with optional regex filter."""

    p = check_path_argument(path)
    min_len_i = require_int(min_len, "min_len", minimum=1, maximum=1024)
    enc = require_str(encoding, "encoding")
    if enc not in ("ascii", "utf16le", "both"):
        raise InvalidArgument(
            "'encoding' must be one of: ascii, utf16le, both",
            details={"argument": "encoding", "value": enc, "allowed": ["ascii", "utf16le", "both"]},
        )
    pattern = None
    if filter is not None:
        pattern = require_str(filter, "filter", allow_empty=True)
        try:
            compiled = compile_safe_regex(pattern)
        except RegexSafetyError as exc:
            raise InvalidArgument(
                f"Invalid or unsafe filter regex: {exc}",
                details={"argument": "filter", "reason": str(exc), "pattern": pattern[:200]},
            ) from exc
    else:
        compiled = None

    data = read_binary(p)
    results: list[dict[str, Any]] = []
    truncated = False
    candidates = 0
    scanned_chars = 0
    for off, enc_name, full_value in _iter_strings(data, min_len_i, enc):
        if candidates >= MAX_STRING_SCAN_CANDIDATES or scanned_chars >= MAX_STRING_SCAN_CHARS:
            truncated = True
            break
        candidates += 1
        full_len = len(full_value)
        value = full_value[:MAX_STRING_VALUE_CHARS]
        scanned_chars += len(value)
        # Filtering and output operate on the bounded prefix of each string.
        if compiled is not None and not compiled.search(value):
            continue
        if len(results) >= MAX_STRING_RESULTS:
            truncated = True
            break
        item: dict[str, Any] = {
            "offset": off,
            "offset_hex": hex_addr(off),
            "encoding": enc_name,
            "length": full_len,
            "value": value,
        }
        if full_len > len(value):
            item["value_truncated"] = True
        results.append(item)
    return {
        "path": p,
        "file_size": len(data),
        "min_len": min_len_i,
        "encoding": enc,
        "filter": pattern,
        "value_limit": MAX_STRING_VALUE_CHARS,
        "count": len(results),
        "truncated": truncated,
        "strings": results,
    }


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------


def triage(path: Any) -> dict[str, Any]:
    """Summarise a PE, ELF, or Mach-O binary."""

    p, data, parsed = _load_parsed(path)
    tokens = imphash_lite_tokens(parsed)
    overall_entropy = entropy(data)
    sections = parsed["sections"]
    high_entropy_sections = [
        {"name": sec["name"], "entropy": sec["entropy"]}
        for sec in sections
        if sec["entropy"] >= HIGH_ENTROPY_THRESHOLD
    ]
    out: dict[str, Any] = {
        "path": p,
        "format": parsed["format"],
        "arch": parsed["arch"],
        "bits": parsed["bits"],
        "endianness": parsed["endianness"],
        "entry_point": parsed["entry_point"],
        "entry_point_hex": hex_addr(parsed["entry_point"]),
        "file_size": len(data),
        "hashes": hashes(data),
        "imphash_lite": imphash_lite(tokens),
        "import_token_count": len(tokens),
        "overall_entropy": round_entropy(overall_entropy),
        "high_entropy_threshold": HIGH_ENTROPY_THRESHOLD,
        "high_entropy_sections": high_entropy_sections,
        "likely_packed": bool(overall_entropy >= HIGH_ENTROPY_THRESHOLD or high_entropy_sections),
        "sections": sections,
    }

    fmt = parsed["format"]
    if fmt == "PE":
        imports = parsed["imports"]
        exports = parsed["exports"]
        out.update(
            {
                "subsystem": parsed["subsystem"],
                "timestamp": parsed["timestamp"],
                "image_base": parsed["image_base"],
                "image_base_hex": hex_addr(parsed["image_base"]),
                "size_of_image": parsed["size_of_image"],
                "linker_version": parsed["linker_version"],
                "imports_summary": {
                    "dll_count": len(imports),
                    "import_count": sum(len(d["functions"]) for d in imports),
                    "export_count": exports["count"],
                    "resource_count": parsed["resources"]["count"],
                },
                "resources": parsed["resources"],
                "data_directories": parsed["data_directories"],
            }
        )
    elif fmt == "ELF":
        ds = parsed["dynsym"]
        out.update(
            {
                "type": parsed["type"],
                "os_abi": parsed["os_abi"],
                "interpreter": parsed["interpreter"],
                "needed": parsed["needed"],
                "soname": parsed["soname"],
                "segments": parsed["segments"],
                "imports_summary": {
                    "needed_count": len(parsed["needed"]),
                    "dynsym_import_count": ds["import_count"],
                    "dynsym_export_count": ds["export_count"],
                    "relocation_count": parsed["relocations"]["total"],
                },
            }
        )
    elif fmt == "Mach-O":
        sy = parsed["symbols"]
        out.update(
            {
                "file_type": parsed["file_type"],
                "pie": parsed["pie"],
                "universal": parsed["universal"],
                "slices": parsed["slices"],
                "dylibs": parsed["dylibs"],
                "install_name": parsed["install_name"],
                "segments": parsed["segments"],
                "load_commands": parsed["load_commands"],
                "load_commands_truncated": parsed.get("load_commands_truncated", False),
                "load_command_counts": parsed["load_command_counts"],
                "imports_summary": {
                    "dylib_count": len(parsed["dylibs"]),
                    "import_count": sy["import_count"],
                    "export_count": sy["export_count"],
                    "symbol_count": sy["total"],
                },
            }
        )
    return out


# ---------------------------------------------------------------------------
# imports
# ---------------------------------------------------------------------------


def get_imports(path: Any) -> dict[str, Any]:
    """Return format-appropriate import/export information."""

    p, _data, parsed = _load_parsed(path)
    tokens = imphash_lite_tokens(parsed)
    out: dict[str, Any] = {
        "path": p,
        "format": parsed["format"],
        "arch": parsed["arch"],
        "bits": parsed["bits"],
        "endianness": parsed["endianness"],
        "imphash_lite": imphash_lite(tokens),
        "import_fingerprint_tokens": tokens[:2000],
        "import_fingerprint_tokens_truncated": len(tokens) > 2000,
    }
    fmt = parsed["format"]
    if fmt == "PE":
        imports = parsed["imports"]
        out.update(
            {
                "dll_count": len(imports),
                "import_count": sum(len(d["functions"]) for d in imports),
                "imports": imports,
                "export_count": parsed["exports"]["count"],
                "exports": parsed["exports"],
                "resources": parsed["resources"],
                "data_directories": parsed["data_directories"],
            }
        )
    elif fmt == "ELF":
        ds = parsed["dynsym"]
        out.update(
            {
                "needed": parsed["needed"],
                "soname": parsed["soname"],
                "rpath": parsed["rpath"],
                "runpath": parsed["runpath"],
                "dynsym_total": ds["total"],
                "import_count": ds["import_count"],
                "export_count": ds["export_count"],
                "imports": ds["imports"],
                "imports_truncated": ds["imports_truncated"],
                "exports": ds["exports"],
                "exports_truncated": ds["exports_truncated"],
                "dynsym": {
                    "total": ds["total"],
                    "import_count": ds["import_count"],
                    "export_count": ds["export_count"],
                },
                "relocations": parsed["relocations"],
            }
        )
    elif fmt == "Mach-O":
        sy = parsed["symbols"]
        out.update(
            {
                "dylibs": parsed["dylibs"],
                "dylib_details": parsed["dylib_details"],
                "install_name": parsed["install_name"],
                "import_count": sy["import_count"],
                "export_count": sy["export_count"],
                "imports": sy["imports"],
                "imports_truncated": sy["imports_truncated"],
                "exports": sy["exports"],
                "exports_truncated": sy["exports_truncated"],
                "symbols": {
                    "present": sy["present"],
                    "total": sy["total"],
                    "import_count": sy["import_count"],
                    "export_count": sy["export_count"],
                },
            }
        )
    return out


# ---------------------------------------------------------------------------
# entropy_map
# ---------------------------------------------------------------------------


def entropy_map(path: Any, block_size: Any = 4096) -> dict[str, Any]:
    """Compute a per-block Shannon entropy profile plus the highest-entropy peaks."""

    p = check_path_argument(path)
    bs = require_int(block_size, "block_size", minimum=ENTROPY_BLOCK_MIN, maximum=ENTROPY_BLOCK_MAX)
    total_counts: Counter[int] = Counter()
    blocks: list[dict[str, Any]] = []
    peaks: list[tuple[float, int, int, int, int]] = []  # (entropy, -offset, index, offset, size)
    total_blocks = 0
    total_bytes = 0
    sum_entropy = 0.0
    max_entropy = 0.0
    min_entropy: float | None = None
    high_entropy_blocks = 0

    with open_binary(p) as fh:
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            raise BinaryFormatError("File is empty", code="empty_file", details={"path": p, "file_size": 0})
        fh.seek(0)
        index = 0
        offset = 0
        while True:
            chunk = fh.read(bs)
            if not chunk:
                break
            size = len(chunk)
            counts = Counter(chunk)
            ent = entropy_from_counts(counts, size)
            total_counts.update(counts)
            total_blocks += 1
            total_bytes += size
            sum_entropy += ent
            if ent > max_entropy:
                max_entropy = ent
            if min_entropy is None or ent < min_entropy:
                min_entropy = ent
            if ent >= HIGH_ENTROPY_THRESHOLD:
                high_entropy_blocks += 1
            if len(blocks) < MAX_ENTROPY_BLOCKS:
                blocks.append({"index": index, "offset": offset, "size": size, "entropy": round_entropy(ent)})
            item = (ent, -offset, index, offset, size)
            if len(peaks) < TOP_PEAKS:
                heapq.heappush(peaks, item)
            elif item > peaks[0]:
                heapq.heapreplace(peaks, item)
            offset += size
            index += 1

    if total_blocks == 0:
        raise BinaryFormatError("File is empty", code="empty_file", details={"path": p, "file_size": 0})

    mean_entropy = sum_entropy / total_blocks
    overall = entropy_from_counts(total_counts, total_bytes)
    top_peaks = [
        {
            "index": idx,
            "offset": off,
            "offset_hex": hex_addr(off),
            "size": size,
            "entropy": round_entropy(ent),
        }
        for ent, _neg_off, idx, off, size in sorted(peaks, key=lambda t: (-t[0], t[3]))
    ]
    return {
        "path": p,
        "file_size": total_bytes,
        "block_size": bs,
        "total_blocks": total_blocks,
        "returned_blocks": len(blocks),
        "blocks_truncated": total_blocks > len(blocks),
        "blocks": blocks,
        "top_peaks": top_peaks,
        "mean_entropy": round_entropy(mean_entropy),
        "min_entropy": round_entropy(min_entropy if min_entropy is not None else 0.0),
        "max_entropy": round_entropy(max_entropy),
        "overall_entropy": round_entropy(overall),
        "high_entropy_threshold": HIGH_ENTROPY_THRESHOLD,
        "high_entropy_blocks": high_entropy_blocks,
        "packing_suspected": bool(
            mean_entropy >= HIGH_ENTROPY_THRESHOLD
            or (total_blocks >= 4 and high_entropy_blocks / total_blocks >= 0.5)
        ),
    }


# ---------------------------------------------------------------------------
# hexdump
# ---------------------------------------------------------------------------


def hexdump(path: Any, offset: Any = 0, length: Any = 256) -> dict[str, Any]:
    """Return a 16-bytes-per-line hex + ASCII dump."""

    p = check_path_argument(path)
    off = require_int(offset, "offset", minimum=0)
    req_len = require_int(length, "length", minimum=1, maximum=HEXDUMP_MAX_LENGTH)
    with open_binary(p) as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            raise BinaryFormatError("File is empty", code="empty_file", details={"path": p, "file_size": 0})
        if off >= size:
            raise InvalidArgument(
                f"Offset {off} is outside the file (file size is {size} bytes)",
                code="offset_out_of_range",
                details={"offset": off, "file_size": size},
            )
        fh.seek(off)
        chunk = fh.read(min(req_len, size - off))
    lines: list[dict[str, Any]] = []
    for i in range(0, len(chunk), 16):
        part = chunk[i : i + 16]
        lines.append(
            {
                "offset": off + i,
                "offset_hex": hex_addr(off + i),
                "hex": " ".join(f"{b:02x}" for b in part),
                "ascii": "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in part),
            }
        )
    return {
        "path": p,
        "file_size": size,
        "offset": off,
        "offset_hex": hex_addr(off),
        "requested_length": req_len,
        "length": len(chunk),
        "truncated": off + req_len > size,
        "lines": lines,
    }


# ---------------------------------------------------------------------------
# ioc_extract
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\\^`{|}\x00-\x1f]{4,}")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b")
IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(rf"(?<![\d.])(?:{IPV4_OCTET}\.){{3}}{IPV4_OCTET}(?![\d.])")
DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Z0-9_.-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,24})(?![A-Z0-9-])"
)
DOMAIN_VALID_RE = re.compile(
    r"(?i)^(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,24}$"
)
REGISTRY_RE = re.compile(
    r"(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CURRENT_CONFIG|CLASSES_ROOT|USERS)|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"\\[^\s\"'<>|\x00-\x1f]{1,512}"
)
WINDOWS_PATH_RE = re.compile(
    r"(?i)(?<![A-Z0-9_])[A-Z]:\\(?:[^\\/:*?\"<>|\r\n\x00\s]+\\)*[^\\/:*?\"<>|\r\n\x00\s]+"
)
UNC_PATH_RE = re.compile(
    r"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._$-]+(?:\\[^\\/:*?\"<>|\r\n\x00\s]+)*"
)
UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./:-])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+")

# Common file-name suffixes that otherwise look like DNS TLDs in binary strings.
FILE_EXTENSION_TLDS = frozenset(
    {
        "dll", "exe", "sys", "so", "dylib", "bin", "dat", "tmp", "log", "txt", "ini", "cfg", "conf",
        "json", "xml", "yaml", "yml", "html", "htm", "css", "map", "png", "jpg", "jpeg", "gif", "bmp",
        "ico", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rar", "7z", "gz", "tar", "cab",
        "msi", "lnk", "bat", "cmd", "ps1", "vbs", "jar", "class", "pyc", "pdb", "lib", "obj", "res",
        "rsrc", "manifest", "mui", "nls", "inf", "cat", "mar", "dmp", "bak", "out", "err", "pid", "lock",
        "db", "sqlite", "php", "asp", "aspx", "jsp", "cgi", "do", "action",
    }
)


def _trim_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}")


def _trim_path(value: str) -> str:
    return value.rstrip(".,;:!?")


def _mask_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """Blank out spans with spaces while keeping every index unchanged."""

    if not spans:
        return text
    chars = list(text)
    for start, end in spans:
        for i in range(max(0, start), min(len(chars), end)):
            chars[i] = " "
    return "".join(chars)


def _valid_domain(candidate: str) -> str | None:
    domain = candidate.rstrip(".").lower()
    if len(domain) < 4 or len(domain) > 253:
        return None
    if not DOMAIN_VALID_RE.fullmatch(domain):
        return None
    if any(len(label) > 63 for label in domain.split(".")):
        return None
    if domain.rsplit(".", 1)[-1] in FILE_EXTENSION_TLDS:
        return None
    return domain


def ioc_extract(path: Any) -> dict[str, Any]:
    """Extract URLs, IPv4s, domains, registry keys, emails, and file paths."""

    p = check_path_argument(path)
    data = read_binary(p)
    buckets: dict[str, set[str]] = {
        "urls": set(),
        "ipv4": set(),
        "domains": set(),
        "registry_keys": set(),
        "emails": set(),
        "file_paths": set(),
    }

    truncated = False
    candidates = 0
    scanned_chars = 0
    for _off, _enc, full_value in _iter_strings(data, 4, "both"):
        if candidates >= IOC_MAX_CANDIDATES or scanned_chars >= IOC_MAX_CHARS:
            truncated = True
            break
        candidates += 1
        # Bound per-string regex work: only the prefix of very long runs is inspected.
        value = full_value[:IOC_STRING_PREFIX_CHARS]
        scanned_chars += len(value)
        # URLs first: hostnames become domains, and URL spans are masked before
        # path/domain regexes so URL path segments do not become bogus IOCs.
        url_spans: list[tuple[int, int]] = []
        for match in URL_RE.finditer(value):
            url = _trim_url(match.group(0))
            if len(url) < 10:
                continue
            buckets["urls"].add(url)
            url_spans.append(match.span())
            try:
                host = urlsplit(url).hostname
            except ValueError:
                host = None
            if host:
                domain = _valid_domain(host)
                if domain:
                    buckets["domains"].add(domain)

        email_spans: list[tuple[int, int]] = []
        for match in EMAIL_RE.finditer(value):
            email = match.group(0).rstrip(".").lower()
            if "@" not in email:
                continue
            buckets["emails"].add(email)
            email_spans.append(match.span())
            domain = _valid_domain(email.rsplit("@", 1)[1])
            if domain:
                buckets["domains"].add(domain)

        for match in IPV4_RE.finditer(value):
            buckets["ipv4"].add(match.group(0))

        path_text = _mask_spans(value, url_spans + email_spans)
        path_spans: list[tuple[int, int]] = []
        for match in REGISTRY_RE.finditer(path_text):
            key = match.group(0).rstrip(".,;:")
            if key:
                buckets["registry_keys"].add(key)
                path_spans.append(match.span())
        for match in WINDOWS_PATH_RE.finditer(path_text):
            file_path = _trim_path(match.group(0))
            if file_path:
                buckets["file_paths"].add(file_path)
                path_spans.append(match.span())
        for match in UNC_PATH_RE.finditer(path_text):
            file_path = _trim_path(match.group(0))
            if file_path:
                buckets["file_paths"].add(file_path)
                path_spans.append(match.span())
        for match in UNIX_PATH_RE.finditer(path_text):
            file_path = _trim_path(match.group(0))
            if file_path:
                buckets["file_paths"].add(file_path)
                path_spans.append(match.span())

        domain_text = _mask_spans(value, url_spans + email_spans + path_spans)
        for match in DOMAIN_RE.finditer(domain_text):
            domain = _valid_domain(match.group(0))
            if domain:
                buckets["domains"].add(domain)

    urls = sorted(buckets["urls"])
    ipv4 = sorted(buckets["ipv4"], key=lambda ip: tuple(int(part) for part in ip.split(".")))
    domains = sorted(buckets["domains"])
    registry_keys = sorted(buckets["registry_keys"], key=str.lower)
    emails = sorted(buckets["emails"])
    file_paths = sorted(buckets["file_paths"])
    counts = {
        "urls": len(urls),
        "ipv4": len(ipv4),
        "domains": len(domains),
        "registry_keys": len(registry_keys),
        "emails": len(emails),
        "file_paths": len(file_paths),
    }
    return {
        "path": p,
        "file_size": len(data),
        "counts": counts,
        "total_unique": sum(counts.values()),
        "truncated": truncated,
        "urls": urls,
        "ipv4": ipv4,
        "domains": domains,
        "registry_keys": registry_keys,
        "emails": emails,
        "file_paths": file_paths,
    }


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


def _jaccard(a: set[str], b: set[str]) -> float:
    union = a | b
    if not union:
        return 1.0
    return len(a & b) / len(union)


def _meta(p: str, data: bytes, parsed: dict[str, Any], digest: dict[str, str], tokens: list[str]) -> dict[str, Any]:
    return {
        "path": p,
        "format": parsed["format"],
        "arch": parsed["arch"],
        "bits": parsed["bits"],
        "endianness": parsed["endianness"],
        "entry_point": parsed["entry_point"],
        "entry_point_hex": hex_addr(parsed["entry_point"]),
        "file_size": len(data),
        "sha256": digest["sha256"],
        "imphash_lite": imphash_lite(tokens),
    }


def diff_binaries(a: Any, b: Any) -> dict[str, Any]:
    """Compare two binaries by header fields, section names, and imports."""

    pa, data_a, parsed_a = _load_parsed(a, "a")
    pb, data_b, parsed_b = _load_parsed(b, "b")
    digest_a, digest_b = hashes(data_a), hashes(data_b)
    tokens_a = imphash_lite_tokens(parsed_a)
    tokens_b = imphash_lite_tokens(parsed_b)
    identical = digest_a["sha256"] == digest_b["sha256"]

    header_fields = []
    for field in ("format", "arch", "bits", "endianness", "entry_point"):
        va, vb = parsed_a[field], parsed_b[field]
        header_fields.append({"field": field, "a": va, "b": vb, "match": va == vb})
    header_matches = sum(1 for f in header_fields if f["match"])
    header_score = header_matches / len(header_fields)

    secs_a = {sec["name"]: sec for sec in parsed_a["sections"]}
    secs_b = {sec["name"]: sec for sec in parsed_b["sections"]}
    names_a, names_b = set(secs_a), set(secs_b)
    common_sections = sorted(names_a & names_b)
    matched_sections = []
    for name in common_sections:
        sa, sb = secs_a[name], secs_b[name]
        size_a = sa.get("size", sa.get("raw_size", sa.get("virtual_size", 0)))
        size_b = sb.get("size", sb.get("raw_size", sb.get("virtual_size", 0)))
        largest = max(size_a, size_b)
        matched_sections.append(
            {
                "name": name,
                "a_size": size_a,
                "b_size": size_b,
                "size_ratio": round((min(size_a, size_b) / largest) if largest else 1.0, 4),
                "a_entropy": sa["entropy"],
                "b_entropy": sb["entropy"],
            }
        )
    sections_score = _jaccard(names_a, names_b)

    imports_a, imports_b = set(tokens_a), set(tokens_b)
    imports_score = _jaccard(imports_a, imports_b)
    hash_a, hash_b = imphash_lite(tokens_a), imphash_lite(tokens_b)

    overall = round(0.30 * header_score + 0.35 * sections_score + 0.35 * imports_score, 4)
    if identical:
        verdict = "identical"
    elif overall >= 0.85:
        verdict = "near-identical"
    elif overall >= 0.55:
        verdict = "similar"
    else:
        verdict = "different"

    return {
        "a": _meta(pa, data_a, parsed_a, digest_a, tokens_a),
        "b": _meta(pb, data_b, parsed_b, digest_b, tokens_b),
        "identical": identical,
        "similarity": overall,
        "overall_similarity": overall,
        "header_similarity": round(header_score, 4),
        "section_similarity": round(sections_score, 4),
        "import_similarity": round(imports_score, 4),
        "verdict": verdict,
        "weights": {"header": 0.30, "sections": 0.35, "imports": 0.35},
        "header": {
            "score": round(header_score, 4),
            "matches": header_matches,
            "total_fields": len(header_fields),
            "fields": header_fields,
        },
        "sections": {
            "score": round(sections_score, 4),
            "jaccard": round(sections_score, 4),
            "a_count": len(names_a),
            "b_count": len(names_b),
            "common": common_sections,
            "only_a": sorted(names_a - names_b),
            "only_b": sorted(names_b - names_a),
            "matched": matched_sections,
        },
        "imports": {
            "score": round(imports_score, 4),
            "jaccard": round(imports_score, 4),
            "a_count": len(imports_a),
            "b_count": len(imports_b),
            "common": sorted(imports_a & imports_b),
            "only_a": sorted(imports_a - imports_b),
            "only_b": sorted(imports_b - imports_a),
            "imphash_lite_a": hash_a,
            "imphash_lite_b": hash_b,
            "imphash_lite_match": hash_a == hash_b,
        },
    }


# ---------------------------------------------------------------------------
# disasm
# ---------------------------------------------------------------------------


def _va_to_offset(parsed: dict[str, Any], va: int) -> int | None:
    fmt = parsed["format"]
    if fmt == "PE":
        image_base = parsed["image_base"]
        if not (image_base <= va < image_base + max(parsed["size_of_image"], 1)):
            return None
        rva = va - image_base
        for sec in parsed["sections"]:
            size = max(sec["virtual_size"], sec["raw_size"])
            if sec["virtual_address"] <= rva < sec["virtual_address"] + size:
                delta = rva - sec["virtual_address"]
                if delta < sec["raw_size"]:
                    return sec["raw_offset"] + delta
                return None
        return None
    if fmt == "ELF":
        for sec in parsed["sections"]:
            if sec["type"] == "NOBITS" or sec["size"] == 0:
                continue
            if sec["address"] and sec["address"] <= va < sec["address"] + sec["size"]:
                return sec["offset"] + (va - sec["address"])
        for seg in parsed["segments"]:
            if seg["filesz"] and seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
                return seg["offset"] + (va - seg["vaddr"])
        return None
    if fmt == "Mach-O":
        for seg in parsed["segments"]:
            if seg["filesize"] and seg["vmaddr"] <= va < seg["vmaddr"] + seg["filesize"]:
                return seg["fileoff"] + (va - seg["vmaddr"])
        return None
    return None


def _offset_to_va(parsed: dict[str, Any], off: int) -> int | None:
    fmt = parsed["format"]
    if fmt == "PE":
        for sec in parsed["sections"]:
            if sec["raw_size"] and sec["raw_offset"] <= off < sec["raw_offset"] + sec["raw_size"]:
                return parsed["image_base"] + sec["virtual_address"] + (off - sec["raw_offset"])
        return None
    if fmt == "ELF":
        for sec in parsed["sections"]:
            if sec["type"] != "NOBITS" and sec["size"] and sec["address"]:
                if sec["offset"] <= off < sec["offset"] + sec["size"]:
                    return sec["address"] + (off - sec["offset"])
        for seg in parsed["segments"]:
            if seg["filesz"] and seg["offset"] <= off < seg["offset"] + seg["filesz"]:
                return seg["vaddr"] + (off - seg["offset"])
        return None
    if fmt == "Mach-O":
        for seg in parsed["segments"]:
            if seg["filesize"] and seg["fileoff"] <= off < seg["fileoff"] + seg["filesize"]:
                return seg["vmaddr"] + (off - seg["fileoff"])
        return None
    return None


def _entry_target(parsed: dict[str, Any]) -> tuple[int, int] | None:
    fmt = parsed["format"]
    if fmt == "PE":
        off = parsed.get("entry_point_file_offset")
        return (off, parsed["entry_point"]) if off is not None else None
    if fmt == "ELF":
        va = parsed["entry_point"]
        if va == 0:
            return None
        off = _va_to_offset(parsed, va)
        return (off, va) if off is not None else None
    if fmt == "Mach-O":
        off = parsed.get("entry_point_file_offset")
        return (off, parsed["entry_point"]) if off is not None else None
    return None


def _find_symbol_target(parsed: dict[str, Any], name: str) -> tuple[str, int | None, int | None, str | None]:
    """Return (status, file_offset, virtual_address, error_detail).

    status is one of ``found``, ``not_found``, ``unaddressable``.
    """

    fmt = parsed["format"]
    candidates: list[tuple[int | None, int | None, str | None]] = []  # (offset, va, note)
    if fmt == "PE":
        lowered = name.lower()
        matched = [s for s in parsed["exports"]["symbols"] if s["name"] == name]
        if not matched:
            matched = [s for s in parsed["exports"]["symbols"] if s["name"].lower() == lowered]
        for sym in matched:
            off = sym.get("file_offset")
            if off is None:
                off = _va_to_offset(parsed, sym["address"])
            note = f"forwarded export -> {sym['forwarder']}" if sym.get("forwarder") else None
            candidates.append((off, sym["address"], note))
    elif fmt == "ELF":
        matched = [s for s in parsed["dynsym"]["exports"] if s["name"] == name]
        for sym in matched:
            va = sym["value"]
            off = _va_to_offset(parsed, va) if va else None
            candidates.append((off, va, None))
    elif fmt == "Mach-O":
        exports = parsed["symbols"]["exports"]
        variants = [name]
        if name.startswith("_"):
            variants.append(name[1:])
        else:
            variants.append("_" + name)
        matched = []
        for variant in variants:
            matched = [s for s in exports if s["name"] == variant]
            if matched:
                break
        for sym in matched:
            va = sym["value"]
            off = _va_to_offset(parsed, va)
            candidates.append((off, va, None))
    if not candidates:
        return "not_found", None, None, None
    for off, va, note in candidates:
        if off is not None:
            return "found", off, va, None
    return "unaddressable", candidates[0][0], candidates[0][1], candidates[0][2]


def _resolve_disasm_target(parsed: dict[str, Any], file_size: int, target: Any) -> dict[str, Any]:
    if isinstance(target, bool) or not isinstance(target, (int, str)):
        raise InvalidArgument(
            "'symbol_or_offset' must be a symbol name, integer offset, or address string",
            details={"argument": "symbol_or_offset", "got": type(target).__name__},
        )

    def make(kind: str, off: int, va: int | None, symbol: str | None = None, display: Any = None) -> dict[str, Any]:
        if off < 0 or off >= file_size:
            raise InvalidArgument(
                f"Resolved file offset {off} is outside the file (size {file_size})",
                code="offset_out_of_range",
                details={"file_offset": off, "file_size": file_size},
            )
        return {
            "kind": kind,
            "input": target if display is None else display,
            "symbol": symbol,
            "file_offset": off,
            "file_offset_hex": hex_addr(off),
            "virtual_address": va,
            "virtual_address_hex": hex_addr(va) if va is not None else None,
        }

    forced: str | None = None
    text = ""
    if isinstance(target, str):
        text = target.strip()
        if not text:
            raise InvalidArgument("'symbol_or_offset' must not be empty", details={"argument": "symbol_or_offset"})
        lower = text.lower()
        if lower.startswith(("vaddr:", "va:")):
            forced = "va"
            text = text.split(":", 1)[1].strip()
        elif lower.startswith(("offset:", "off:", "file:")):
            forced = "offset"
            text = text.split(":", 1)[1].strip()

    numeric: int | None = None
    if isinstance(target, int):
        numeric = target
    elif forced is not None or re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", text):
        try:
            if forced is not None and not re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", text):
                raise ValueError("not an integer literal")
            numeric = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise InvalidArgument(
                f"Invalid numeric address {text!r}",
                details={"argument": "symbol_or_offset", "value": text},
            ) from exc
        if numeric < 0:
            raise InvalidArgument("Offset/address must be non-negative", details={"argument": "symbol_or_offset"})

    if numeric is not None:
        if forced == "offset":
            if numeric >= file_size:
                raise InvalidArgument(
                    f"File offset {numeric} is outside the file (size {file_size})",
                    code="offset_out_of_range",
                    details={"offset": numeric, "file_size": file_size},
                )
            return make("file_offset", numeric, _offset_to_va(parsed, numeric), display=text or target)
        if forced == "va":
            off = _va_to_offset(parsed, numeric)
            if off is None:
                raise InvalidArgument(
                    f"Virtual address 0x{numeric:x} does not map to file data",
                    code="unmapped_address",
                    details={"virtual_address": numeric, "file_size": file_size},
                )
            return make("virtual_address", off, numeric, display=text or target)
        if 0 <= numeric < file_size:
            return make("file_offset", numeric, _offset_to_va(parsed, numeric), display=target)
        off = _va_to_offset(parsed, numeric)
        if off is not None:
            return make("virtual_address", off, numeric, display=target)
        raise InvalidArgument(
            f"Numeric target {numeric} is outside the file (size {file_size}) and is not a mapped virtual address",
            code="offset_out_of_range",
            details={"value": numeric, "file_size": file_size},
        )

    # Symbol lookup, then entry-point aliases.
    name = text
    status, off, va, note = _find_symbol_target(parsed, name)
    if status == "found" and off is not None:
        return make("symbol", off, va, symbol=name)
    if status == "unaddressable":
        raise InvalidArgument(
            f"Symbol {name!r} exists but has no file-backed bytes" + (f" ({note})" if note else ""),
            code="symbol_not_addressable",
            details={"symbol": name, "format": parsed["format"], "note": note},
        )
    if name.lower() in ENTRY_ALIASES:
        entry = _entry_target(parsed)
        if entry is None:
            raise InvalidArgument(
                f"Entry point for this {parsed['format']} binary is not available",
                code="entry_point_not_available",
                details={"format": parsed["format"]},
            )
        off, va = entry
        return make("symbol", off, va, symbol=name)
    available = []
    if parsed["format"] == "PE":
        available = [s["name"] for s in parsed["exports"]["symbols"][:20]]
    elif parsed["format"] == "ELF":
        available = [s["name"] for s in parsed["dynsym"]["exports"][:20]]
    elif parsed["format"] == "Mach-O":
        available = [s["name"] for s in parsed["symbols"]["exports"][:20]]
    raise InvalidArgument(
        f"Symbol {name!r} was not found in the {parsed['format']} export tables",
        code="symbol_not_found",
        details={
            "symbol": name,
            "format": parsed["format"],
            "available_exports": available,
            "hint": "You can also pass a file offset (e.g. '0x200'), a virtual address ('vaddr:0x...'), or 'entry'.",
        },
    )


def _capstone_arch(capstone: Any, parsed: dict[str, Any]) -> tuple[int, int]:
    arch = parsed["arch"].lower()
    bits = parsed["bits"]
    big = parsed["endianness"] == "big"

    def const(name: str) -> int | None:
        return getattr(capstone, name, None)

    def pick(*names: str) -> int | None:
        for name in names:
            value = const(name)
            if value is not None:
                return value
        return None

    table: dict[str, tuple[str, str]] = {
        "x86": ("CS_ARCH_X86", "CS_MODE_64" if bits == 64 else "CS_MODE_32"),
        "x86-64": ("CS_ARCH_X86", "CS_MODE_64"),
        "x86_64": ("CS_ARCH_X86", "CS_MODE_64"),
        "arm": ("CS_ARCH_ARM", "CS_MODE_ARM"),
        "arm thumb": ("CS_ARCH_ARM", "CS_MODE_THUMB"),
        "armv7 thumb": ("CS_ARCH_ARM", "CS_MODE_THUMB"),
        "arm64": ("CS_ARCH_ARM64", "CS_MODE_ARM"),
        "aarch64": ("CS_ARCH_ARM64", "CS_MODE_ARM"),
        "mips": ("CS_ARCH_MIPS", "CS_MODE_MIPS64" if bits == 64 else "CS_MODE_MIPS32"),
        "powerpc": ("CS_ARCH_PPC", "CS_MODE_32"),
        "powerpc64": ("CS_ARCH_PPC", "CS_MODE_64"),
        "risc-v": ("CS_ARCH_RISCV", "CS_MODE_RISCV64" if bits == 64 else "CS_MODE_RISCV32"),
        "bpf": ("CS_ARCH_BPF", "CS_MODE_BPF64" if bits == 64 else "CS_MODE_BPF32"),
        "s390x": ("CS_ARCH_SYSZ", "CS_MODE_BIG_ENDIAN"),
        "s390": ("CS_ARCH_SYSZ", "CS_MODE_BIG_ENDIAN"),
        "sparc": ("CS_ARCH_SPARC", "CS_MODE_BIG_ENDIAN"),
        "m68k": ("CS_ARCH_M68K", "CS_MODE_BIG_ENDIAN"),
        "loongarch": ("CS_ARCH_LOONGARCH", "CS_MODE_LOONGARCH64" if bits == 64 else "CS_MODE_LOONGARCH32"),
    }
    if arch not in table:
        raise InvalidArgument(
            f"Disassembly is not supported for architecture {parsed['arch']!r}",
            code="unsupported_arch",
            details={"arch": parsed["arch"], "format": parsed["format"]},
        )
    arch_name, mode_name = table[arch]
    arch_const = const(arch_name)
    mode_const = const(mode_name)
    if arch_const is None or mode_const is None:
        raise InvalidArgument(
            f"The installed capstone build does not support {parsed['arch']} ({arch_name}/{mode_name})",
            code="unsupported_arch",
            details={"arch": parsed["arch"], "required_constant": arch_name if arch_const is None else mode_name},
        )
    mode = mode_const
    if big and arch not in ("x86", "x86-64", "x86_64", "s390", "s390x", "sparc", "m68k"):
        be = const("CS_MODE_BIG_ENDIAN")
        if be is not None:
            mode |= be
    return arch_const, mode


def disasm(path: Any, symbol_or_offset: Any = "entry", count: Any = 16) -> dict[str, Any]:
    """Disassemble at a symbol/offset using optional capstone."""

    p, data, parsed = _load_parsed(path)
    n = require_int(count, "count", minimum=1, maximum=DISASM_MAX_COUNT)
    target = _resolve_disasm_target(parsed, len(data), symbol_or_offset)
    install_hint = 'pip install capstone  (or: pip install "binlens-mcp[disasm]")'
    try:
        capstone = importlib.import_module("capstone")
    except ImportError as exc:
        raise CapstoneMissingError(
            "Disassembly requires the optional 'capstone' package, which is not installed. "
            f"Install it with: {install_hint}",
            details={
                "install": "pip install capstone",
                "install_extra": 'pip install "binlens-mcp[disasm]"',
                "resolved_target": target,
            },
        ) from exc

    arch_const, mode = _capstone_arch(capstone, parsed)
    file_offset = target["file_offset"]
    va = target["virtual_address"] if target["virtual_address"] is not None else file_offset
    code_len = min(len(data) - file_offset, max(16, n * 16))
    code = data[file_offset : file_offset + code_len]
    try:
        md = capstone.Cs(arch_const, mode)
        instructions = []
        for insn in itertools.islice(md.disasm(code, va), n):
            text = insn.mnemonic + (f" {insn.op_str}" if insn.op_str else "")
            instructions.append(
                {
                    "address": insn.address,
                    "address_hex": hex_addr(insn.address),
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "text": text,
                }
            )
    except Exception as exc:  # capstone raises CsError for undecodable configurations
        raise BinLensError(
            f"Capstone failed to disassemble the requested bytes: {exc}",
            code="disasm_failed",
            details={"arch": parsed["arch"], "file_offset": file_offset, "error": str(exc)},
        ) from exc

    version = getattr(capstone, "__version__", None)
    if not version:
        try:
            major, minor = capstone.cs_version()
            version = f"{major}.{minor}"
        except Exception:
            version = "unknown"
    return {
        "path": p,
        "format": parsed["format"],
        "arch": parsed["arch"],
        "bits": parsed["bits"],
        "endianness": parsed["endianness"],
        "capstone_version": version,
        "target": target,
        "count_requested": n,
        "count": len(instructions),
        "bytes_available": code_len,
        "instructions": instructions,
    }
