"""Small shared helpers: safe file loading, entropy, hashes, and binary reads."""

from __future__ import annotations

import hashlib
import math
import os
import stat
import struct
from collections import Counter
from typing import Any, Iterable

from .errors import BinaryFormatError, FileAccessError, InvalidArgument


def require_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Validate an integer argument (booleans are deliberately rejected)."""

    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidArgument(f"'{name}' must be an integer", details={"argument": name, "got": type(value).__name__})
    if minimum is not None and value < minimum:
        raise InvalidArgument(
            f"'{name}' must be >= {minimum}", details={"argument": name, "value": value, "minimum": minimum}
        )
    if maximum is not None and value > maximum:
        raise InvalidArgument(
            f"'{name}' must be <= {maximum}", details={"argument": name, "value": value, "maximum": maximum}
        )
    return value


def require_str(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise InvalidArgument(f"'{name}' must be a string", details={"argument": name, "got": type(value).__name__})
    if not allow_empty and not value.strip():
        raise InvalidArgument(f"'{name}' must not be empty", details={"argument": name})
    return value


def check_path_argument(value: Any, name: str = "path") -> str:
    """Return a filesystem path string for a tool argument."""

    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if isinstance(value, bytes):
        value = os.fsdecode(value)
    if not isinstance(value, str):
        raise InvalidArgument(f"'{name}' must be a string path", details={"argument": name, "got": type(value).__name__})
    if not value.strip():
        raise InvalidArgument(f"'{name}' must not be empty", details={"argument": name})
    if "\x00" in value:
        raise InvalidArgument(
            f"'{name}' contains a NUL character",
            code="invalid_argument",
            details={"argument": name, "reason": "nul_byte"},
        )
    return value


def _invalid_path_error(path: str, exc: BaseException) -> FileAccessError:
    return FileAccessError(
        "Invalid file path",
        code="invalid_path",
        details={"reason": str(exc)},
    )


def open_binary(path: str):
    """Open *path* for binary reading, translating OS errors to FileAccessError."""

    if not isinstance(path, str) or not path.strip():
        raise InvalidArgument("'path' must be a non-empty string")
    if "\x00" in path:
        raise FileAccessError("Invalid file path", code="invalid_path", details={"reason": "nul_byte"})
    try:
        st = os.stat(path)
    except FileNotFoundError as exc:
        raise FileAccessError(f"File not found: {path}", code="file_not_found", details={"path": path}) from exc
    except PermissionError as exc:
        raise FileAccessError(f"Permission denied: {path}", code="permission_denied", details={"path": path}) from exc
    except ValueError as exc:
        # Embedded NULs and lone surrogates can raise ValueError/UnicodeEncodeError.
        raise _invalid_path_error(path, exc) from exc
    except OSError as exc:
        raise FileAccessError(f"Cannot access file: {path}", code="file_access_error", details={"path": path, "reason": str(exc)}) from exc
    if not stat.S_ISREG(st.st_mode):
        raise FileAccessError(f"Not a regular file: {path}", code="not_a_file", details={"path": path})
    try:
        return open(path, "rb")
    except FileNotFoundError as exc:
        raise FileAccessError(f"File not found: {path}", code="file_not_found", details={"path": path}) from exc
    except PermissionError as exc:
        raise FileAccessError(f"Permission denied: {path}", code="permission_denied", details={"path": path}) from exc
    except ValueError as exc:
        raise _invalid_path_error(path, exc) from exc
    except OSError as exc:
        raise FileAccessError(f"Cannot read file: {path}", code="file_read_error", details={"path": path, "reason": str(exc)}) from exc


def read_binary(path: str) -> bytes:
    """Read a regular file completely or raise a structured error."""

    with open_binary(path) as fh:
        try:
            return fh.read()
        except OSError as exc:
            raise FileAccessError(
                f"Cannot read file: {path}", code="file_read_error", details={"path": path, "reason": str(exc)}
            ) from exc


def file_size(path: str) -> int:
    with open_binary(path) as fh:
        fh.seek(0, os.SEEK_END)
        return fh.tell()


def entropy(data: bytes) -> float:
    """Shannon entropy of *data* in bits per byte (0.0 for empty input)."""

    n = len(data)
    if n == 0:
        return 0.0
    return entropy_from_counts(Counter(data), n)


DEFAULT_ENTROPY_BUDGET_BYTES = 16 * 1024 * 1024


class EntropyBudget:
    """Bounds total section/segment bytes hashed across one parsed file.

    Results for an exact (offset, size) pair are cached, so repeated or
    overlapping sections that reference the same bytes cost nothing extra.
    Once the byte budget is exhausted, further slivers are skipped rather than
    hashed, keeping parser CPU linear in the budget instead of section count.
    """

    def __init__(self, max_bytes: int = DEFAULT_ENTROPY_BUDGET_BYTES):
        self.limit = max_bytes
        self.remaining = max_bytes
        self.cache: dict[tuple[int, int], float] = {}
        self.limited = False

    def entropy(self, data: bytes, offset: int, size: int) -> tuple[float, bool, bool]:
        """Return ``(entropy, sampled, skipped)`` for ``data[offset:offset+size]``.

        ``sampled`` means only a prefix within the remaining budget was hashed;
        ``skipped`` means no bytes remained and 0.0 is a placeholder.
        """

        if size <= 0:
            return 0.0, False, False
        key = (offset, size)
        if key in self.cache:
            return self.cache[key], False, False
        if self.remaining <= 0:
            self.limited = True
            return 0.0, False, True
        n = min(size, self.remaining)
        chunk = data[offset : offset + n]
        value = entropy(chunk)
        self.remaining -= n
        sampled = n < size
        if sampled:
            self.limited = True
        else:
            self.cache[key] = value
        return value, sampled, False


def entropy_from_counts(counts: Iterable[int] | dict[int, int], total: int) -> float:
    if total <= 0:
        return 0.0
    if isinstance(counts, dict):
        values = counts.values()
    else:
        values = counts
    result = 0.0
    for count in values:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return result


def hashes(data: bytes) -> dict[str, str]:
    """Return the three classic file hashes as lowercase hex digests."""

    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def hex_addr(value: int) -> str:
    """Format an integer address/offset compactly as 0x-prefixed hex."""

    if value < 0:
        return f"-0x{-value:x}"
    return f"0x{value:x}"


def read_cstring(data: bytes, offset: int, max_len: int = 4096) -> str | None:
    """Read a NUL-terminated byte string, or return None if *offset* is invalid.

    Decoding uses latin-1 so offsets stay meaningful even for non-UTF-8 names.
    """

    if offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("latin-1")


def unpack(endian: str, fmt: str, data: bytes, offset: int, what: str) -> tuple[Any, ...]:
    """Bounds-checked ``struct.unpack_from`` that raises BinaryFormatError."""

    size = struct.calcsize(endian + fmt)
    if offset < 0 or offset + size > len(data):
        raise BinaryFormatError(
            f"Truncated binary while reading {what} at offset {offset} "
            f"(need {size} bytes, file has {len(data)})",
            code="truncated_binary",
            details={"offset": offset, "needed": size, "file_size": len(data), "context": what},
        )
    return struct.unpack_from(endian + fmt, data, offset)


def require_range(offset: int, size: int, data_len: int, what: str) -> None:
    """Validate that [offset, offset + size) lies inside the buffer."""

    if offset < 0 or size < 0 or offset + size > data_len:
        raise BinaryFormatError(
            f"{what} extends beyond end of file (offset {offset}, size {size}, file size {data_len})",
            code="truncated_binary",
            details={"offset": offset, "size": size, "file_size": data_len, "context": what},
        )


def round_entropy(value: float) -> float:
    return round(value, 4)
