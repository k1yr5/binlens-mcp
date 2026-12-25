"""Format detection and parser dispatch."""

from __future__ import annotations

from typing import Any

from .errors import BinaryFormatError
from .parsers import parse_elf, parse_macho, parse_pe
from .parsers.macho import FAT_MAGICS, THIN_MAGICS

SUPPORTED_FORMATS = ("PE", "ELF", "Mach-O")


def detect_format(data: bytes) -> str:
    """Return ``PE``, ``ELF``, or ``Mach-O``, or raise a structured error."""

    if not data:
        raise BinaryFormatError("File is empty", code="empty_file", details={"file_size": 0})
    if len(data) >= 2 and data[:2] == b"MZ":
        return "PE"
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "ELF"
    if len(data) >= 4 and (data[:4] in THIN_MAGICS or data[:4] in FAT_MAGICS):
        return "Mach-O"
    raise BinaryFormatError(
        "Unrecognized binary format; binlens supports PE, ELF, and Mach-O",
        code="unsupported_format",
        details={"magic_hex": data[:16].hex(), "file_size": len(data)},
    )


def parse_binary(data: bytes) -> dict[str, Any]:
    """Detect the format of *data* and parse it."""

    fmt = detect_format(data)
    if fmt == "PE":
        return parse_pe(data)
    if fmt == "ELF":
        return parse_elf(data)
    return parse_macho(data)
