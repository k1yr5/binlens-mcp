"""Exception types shared by the parsers, analyzers, CLI, and MCP server.

Every failure that is expected during normal operation is a ``BinLensError`` so
that the CLI and the MCP layer can turn it into a stable, structured payload
instead of a traceback.
"""

from __future__ import annotations

from typing import Any


class BinLensError(Exception):
    """Base class for all structured binlens errors."""

    code = "binlens_error"

    def __init__(self, message: str, code: str | None = None, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


class InvalidArgument(BinLensError):
    """A tool argument was missing, had the wrong type, or was out of range."""

    code = "invalid_argument"


class FileAccessError(BinLensError):
    """A path could not be read as a regular file."""

    code = "file_error"


class BinaryFormatError(BinLensError):
    """A file could not be parsed or is not a supported binary format."""

    code = "invalid_binary"


class CapstoneMissingError(BinLensError):
    """Disassembly was requested but the optional capstone package is absent."""

    code = "capstone_missing"
