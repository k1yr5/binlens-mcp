"""Pure-Python Mach-O parser (thin 32/64-bit, either endianness, plus fat headers).

Parses the Mach-O header, load commands, LC_SEGMENT / LC_SEGMENT_64 segments and
sections, LC_MAIN entry point, LC_LOAD_DYLIB family, and LC_SYMTAB symbols
(undefined external symbols become imports, defined external symbols exports).
For universal (fat) binaries the slice table is reported and the first slice is
parsed in depth.
"""

from __future__ import annotations

import struct
from typing import Any

from ..errors import BinaryFormatError
from ..util import (
    DEFAULT_ENTROPY_BUDGET_BYTES,
    EntropyBudget,
    round_entropy,
    unpack,
)

THIN_MAGICS: dict[bytes, tuple[int, str, str]] = {
    b"\xce\xfa\xed\xfe": (32, "<", "little"),
    b"\xfe\xed\xfa\xce": (32, ">", "big"),
    b"\xcf\xfa\xed\xfe": (64, "<", "little"),
    b"\xfe\xed\xfa\xcf": (64, ">", "big"),
}

# magic bytes -> (struct endianness, is 64-bit fat arch table)
FAT_MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xca\xfe\xba\xbe": (">", False),
    b"\xbe\xba\xfe\xca": ("<", False),
    b"\xca\xfe\xba\xbf": (">", True),
    b"\xbf\xba\xfe\xca": ("<", True),
}

CPU_ARCH_ABI64 = 0x01000000
CPU_ARCH_ABI64_32 = 0x02000000

CPU_TYPES = {
    7: "x86",
    7 | CPU_ARCH_ABI64: "x86-64",
    12: "ARM",
    12 | CPU_ARCH_ABI64: "ARM64",
    12 | CPU_ARCH_ABI64_32: "ARM64_32",
    18: "PowerPC",
    18 | CPU_ARCH_ABI64: "PowerPC64",
}

FILE_TYPES = {
    1: "OBJECT",
    2: "EXECUTE",
    3: "FVMLIB",
    4: "CORE",
    5: "PRELOAD",
    6: "DYLIB",
    7: "DYLINKER",
    8: "BUNDLE",
    9: "DYLIB_STUB",
    10: "DSYM",
    11: "KEXT_BUNDLE",
}

LOAD_COMMANDS = {
    0x1: "LC_SEGMENT",
    0x2: "LC_SYMTAB",
    0x3: "LC_SYMSEG",
    0x4: "LC_THREAD",
    0x5: "LC_UNIXTHREAD",
    0x6: "LC_LOADFVMLIB",
    0x7: "LC_IDFVMLIB",
    0x8: "LC_IDENT",
    0x9: "LC_FVMFILE",
    0xA: "LC_PREPAGE",
    0xB: "LC_DYSYMTAB",
    0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB",
    0xE: "LC_LOAD_DYLINKER",
    0xF: "LC_ID_DYLINKER",
    0x10: "LC_PREBOUND_DYLIB",
    0x11: "LC_ROUTINES",
    0x12: "LC_SUB_FRAMEWORK",
    0x13: "LC_SUB_UMBRELLA",
    0x14: "LC_SUB_CLIENT",
    0x15: "LC_SUB_LIBRARY",
    0x16: "LC_TWOLEVEL_HINTS",
    0x17: "LC_PREBIND_CKSUM",
    0x18 | 0x80000000: "LC_LOAD_WEAK_DYLIB",
    0x19: "LC_SEGMENT_64",
    0x1A: "LC_ROUTINES_64",
    0x1B: "LC_UUID",
    0x1C | 0x80000000: "LC_RPATH",
    0x1D: "LC_CODE_SIGNATURE",
    0x1E: "LC_SEGMENT_SPLIT_INFO",
    0x1F | 0x80000000: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB",
    0x21: "LC_ENCRYPTION_INFO",
    0x22: "LC_DYLD_INFO",
    0x22 | 0x80000000: "LC_DYLD_INFO_ONLY",
    0x23 | 0x80000000: "LC_LOAD_UPWARD_DYLIB",
    0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS",
    0x27: "LC_DYLD_ENVIRONMENT",
    0x28 | 0x80000000: "LC_MAIN",
    0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION",
    0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x2C: "LC_ENCRYPTION_INFO_64",
    0x2D: "LC_LINKER_OPTION",
    0x2E: "LC_LINKER_OPTIMIZATION_HINT",
    0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS",
    0x31: "LC_NOTE",
    0x32: "LC_BUILD_VERSION",
    0x33 | 0x80000000: "LC_DYLD_EXPORTS_TRIE",
    0x34 | 0x80000000: "LC_DYLD_CHAINED_FIXUPS",
    0x35 | 0x80000000: "LC_FILESET_ENTRY",
}

LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_MAIN = 0x80000028
LC_ID_DYLIB = 0xD
DYLIB_COMMANDS = {
    0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB",
    0x80000018: "LC_LOAD_WEAK_DYLIB",
    0x8000001F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB",
    0x80000023: "LC_LOAD_UPWARD_DYLIB",
}

N_STAB = 0xE0
N_TYPE = 0x0E
N_EXT = 0x01
N_UNDF = 0x0
N_ABS = 0x2
N_SECT = 0xE
N_PBUD = 0xC
N_INDR = 0xA

ZEROFILL_TYPES = {0x1, 0xC, 0x12}

MAX_SYMBOLS = 5000
MAX_LOAD_COMMANDS_RECORDED = 128
MAX_LOAD_COMMAND_KINDS = 63
MAX_SEGMENTS_RECORDED = 256
MAX_SECTIONS_RECORDED = 4096
MAX_DYLIBS_RECORDED = 256
MAX_SYMBOL_ENTRIES = 200_000


def _invalid(message: str, **details: Any) -> BinaryFormatError:
    return BinaryFormatError(message, code="invalid_macho", details=details or None)


def _name(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")


def _cpu_arch(cputype: int) -> str:
    return CPU_TYPES.get(cputype, f"cpu_0x{cputype:x}")


def _version(value: int) -> str:
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _symbol_type_name(ntype: int) -> str:
    if ntype == N_UNDF:
        return "UNDEFINED"
    if ntype == N_ABS:
        return "ABSOLUTE"
    if ntype == N_SECT:
        return "SECTION"
    if ntype == N_PBUD:
        return "PREBOUND"
    if ntype == N_INDR:
        return "INDIRECT"
    return f"TYPE_0x{ntype:x}"


def _parse_thin(slice_data: bytes, base_offset: int) -> dict[str, Any]:
    if len(slice_data) < 4:
        raise _invalid("Truncated Mach-O magic")
    magic_bytes = slice_data[:4]
    if magic_bytes not in THIN_MAGICS:
        raise _invalid("Not a thin Mach-O image at the expected slice offset")
    bits, endian, endian_name = THIN_MAGICS[magic_bytes]
    header_size = 32 if bits == 64 else 28
    if len(slice_data) < header_size:
        raise _invalid("Truncated Mach-O header", bits=bits, file_size=len(slice_data))

    if bits == 64:
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = unpack(
            endian, "IIIIIIII", slice_data, 0, "Mach-O 64 header"
        )
    else:
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = unpack(
            endian, "IIIIIII", slice_data, 0, "Mach-O 32 header"
        )
        reserved = 0

    commands_end = header_size + sizeofcmds
    if commands_end > len(slice_data):
        raise _invalid(
            "Load command table extends beyond end of file",
            sizeofcmds=sizeofcmds,
            header_size=header_size,
            file_size=len(slice_data),
        )
    if ncmds > 100000:
        raise _invalid("Unreasonable Mach-O load command count", ncmds=ncmds)

    segments: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    load_commands: list[dict[str, Any]] = []
    load_command_counts: dict[str, int] = {}
    load_commands_truncated = False
    dylibs: list[str] = []
    dylib_details: list[dict[str, Any]] = []
    install_name: str | None = None
    entryoff: int | None = None
    stacksize: int | None = None
    imports_all: list[dict[str, Any]] = []
    exports_all: list[dict[str, Any]] = []
    import_count = 0
    export_count = 0
    symbols_total = 0
    declared_symbols_total = 0
    symbols_truncated = False
    saw_symtab = False
    entropy_budget = EntropyBudget(DEFAULT_ENTROPY_BUDGET_BYTES)

    cursor = header_size
    for index in range(ncmds):
        if cursor + 8 > commands_end:
            raise _invalid(
                "Load command header is truncated or ncmds is too large",
                command_index=index,
                offset=cursor,
            )
        cmd, cmdsize = struct.unpack_from(endian + "II", slice_data, cursor)
        if cmdsize < 8 or cursor + cmdsize > commands_end:
            raise _invalid(
                "Load command has an invalid cmdsize",
                command_index=index,
                cmd=f"0x{cmd:x}",
                cmdsize=cmdsize,
                offset=cursor,
            )
        base_lc_name = LOAD_COMMANDS.get(cmd)
        lc_name = base_lc_name or f"LC_UNKNOWN_0x{cmd:x}"
        if len(load_commands) < MAX_LOAD_COMMANDS_RECORDED:
            load_commands.append({"index": index, "cmd": f"0x{cmd:x}", "name": lc_name, "size": cmdsize})
        else:
            load_commands_truncated = True
        count_key = base_lc_name or "LC_UNKNOWN"
        if count_key in load_command_counts or len(load_command_counts) < MAX_LOAD_COMMAND_KINDS:
            load_command_counts[count_key] = load_command_counts.get(count_key, 0) + 1
        else:
            load_command_counts["LC_OTHER"] = load_command_counts.get("LC_OTHER", 0) + 1
        cmd_start = cursor

        if cmd == LC_SEGMENT:
            if cmdsize < 56:
                raise _invalid("LC_SEGMENT command is too small", cmdsize=cmdsize, command_index=index)
            (
                _cmd,
                _cmdsize,
                segname_raw,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                segflags,
            ) = unpack(endian, "II16sIIIIIIII", slice_data, cmd_start, "LC_SEGMENT")
            if 56 + nsects * 68 > cmdsize:
                raise _invalid("LC_SEGMENT nsects exceeds command size", command_index=index, nsects=nsects)
            if filesize > 0 and fileoff + filesize > len(slice_data):
                raise _invalid(
                    "Segment file range extends beyond end of file",
                    segment=_name(segname_raw),
                    fileoff=fileoff,
                    filesize=filesize,
                    file_size=len(slice_data),
                )
            if len(segments) >= MAX_SEGMENTS_RECORDED:
                raise BinaryFormatError(
                    f"Mach-O segment count exceeds limit ({MAX_SEGMENTS_RECORDED})",
                    code="segment_limit_exceeded",
                    details={"limit": MAX_SEGMENTS_RECORDED, "command_index": index},
                )
            if len(sections) + nsects > MAX_SECTIONS_RECORDED:
                raise BinaryFormatError(
                    f"Mach-O section count exceeds limit ({MAX_SECTIONS_RECORDED})",
                    code="section_limit_exceeded",
                    details={"limit": MAX_SECTIONS_RECORDED, "command_index": index, "nsects": nsects},
                )
            segments.append(
                {
                    "name": _name(segname_raw),
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff + base_offset,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "nsects": nsects,
                    "flags": segflags,
                }
            )
            for si in range(nsects):
                soff = cmd_start + 56 + si * 68
                (
                    sectname_raw,
                    ssegname_raw,
                    saddr,
                    ssize,
                    soff_file,
                    salign,
                    _reloff,
                    _nreloc,
                    sflags,
                    _res1,
                    _res2,
                ) = unpack(endian, "16s16sIIIIIIIII", slice_data, soff, "Mach-O section")
                stype = sflags & 0xFF
                zerofill = stype in ZEROFILL_TYPES
                if not zerofill and ssize > 0 and soff_file + ssize > len(slice_data):
                    raise _invalid(
                        "Section data extends beyond end of file",
                        section=_name(sectname_raw),
                        offset=soff_file,
                        size=ssize,
                        file_size=len(slice_data),
                    )
                ent_value, ent_sampled, ent_skipped = (
                    entropy_budget.entropy(slice_data, soff_file, ssize)
                    if not zerofill and ssize > 0
                    else (0.0, False, False)
                )
                sec: dict[str, Any] = {
                    "index": len(sections),
                    "name": _name(sectname_raw),
                    "segment": _name(ssegname_raw),
                    "address": saddr,
                    "size": ssize,
                    "offset": soff_file + base_offset,
                    "align": salign,
                    "flags": sflags,
                    "zerofill": zerofill,
                    "entropy": round_entropy(ent_value),
                }
                if ent_sampled:
                    sec["entropy_sampled"] = True
                if ent_skipped:
                    sec["entropy_skipped"] = True
                sections.append(sec)

        elif cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise _invalid("LC_SEGMENT_64 command is too small", cmdsize=cmdsize, command_index=index)
            (
                _cmd,
                _cmdsize,
                segname_raw,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                segflags,
            ) = unpack(endian, "II16sQQQQiiII", slice_data, cmd_start, "LC_SEGMENT_64")
            if 72 + nsects * 80 > cmdsize:
                raise _invalid("LC_SEGMENT_64 nsects exceeds command size", command_index=index, nsects=nsects)
            if filesize > 0 and fileoff + filesize > len(slice_data):
                raise _invalid(
                    "Segment file range extends beyond end of file",
                    segment=_name(segname_raw),
                    fileoff=fileoff,
                    filesize=filesize,
                    file_size=len(slice_data),
                )
            if len(segments) >= MAX_SEGMENTS_RECORDED:
                raise BinaryFormatError(
                    f"Mach-O segment count exceeds limit ({MAX_SEGMENTS_RECORDED})",
                    code="segment_limit_exceeded",
                    details={"limit": MAX_SEGMENTS_RECORDED, "command_index": index},
                )
            if len(sections) + nsects > MAX_SECTIONS_RECORDED:
                raise BinaryFormatError(
                    f"Mach-O section count exceeds limit ({MAX_SECTIONS_RECORDED})",
                    code="section_limit_exceeded",
                    details={"limit": MAX_SECTIONS_RECORDED, "command_index": index, "nsects": nsects},
                )
            segments.append(
                {
                    "name": _name(segname_raw),
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff + base_offset,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "nsects": nsects,
                    "flags": segflags,
                }
            )
            for si in range(nsects):
                soff = cmd_start + 72 + si * 80
                (
                    sectname_raw,
                    ssegname_raw,
                    saddr,
                    ssize,
                    soff_file,
                    salign,
                    _reloff,
                    _nreloc,
                    sflags,
                    _res1,
                    _res2,
                    _res3,
                ) = unpack(endian, "16s16sQQIIIIIIII", slice_data, soff, "Mach-O 64 section")
                stype = sflags & 0xFF
                zerofill = stype in ZEROFILL_TYPES
                if not zerofill and ssize > 0 and soff_file + ssize > len(slice_data):
                    raise _invalid(
                        "Section data extends beyond end of file",
                        section=_name(sectname_raw),
                        offset=soff_file,
                        size=ssize,
                        file_size=len(slice_data),
                    )
                ent_value, ent_sampled, ent_skipped = (
                    entropy_budget.entropy(slice_data, soff_file, ssize)
                    if not zerofill and ssize > 0
                    else (0.0, False, False)
                )
                sec = {
                    "index": len(sections),
                    "name": _name(sectname_raw),
                    "segment": _name(ssegname_raw),
                    "address": saddr,
                    "size": ssize,
                    "offset": soff_file + base_offset,
                    "align": salign,
                    "flags": sflags,
                    "zerofill": zerofill,
                    "entropy": round_entropy(ent_value),
                }
                if ent_sampled:
                    sec["entropy_sampled"] = True
                if ent_skipped:
                    sec["entropy_skipped"] = True
                sections.append(sec)

        elif cmd == LC_MAIN:
            if cmdsize < 24:
                raise _invalid("LC_MAIN command is too small", cmdsize=cmdsize, command_index=index)
            entryoff, stacksize = unpack(endian, "QQ", slice_data, cmd_start + 8, "LC_MAIN")

        elif cmd in DYLIB_COMMANDS:
            if cmdsize < 24:
                raise _invalid(f"{lc_name} command is too small", cmdsize=cmdsize, command_index=index)
            name_off, timestamp, current_version, compat_version = struct.unpack_from(
                endian + "IIII", slice_data, cmd_start + 8
            )
            if name_off < 24 or name_off >= cmdsize:
                raise _invalid(
                    f"{lc_name} name offset is outside the command",
                    command_index=index,
                    name_offset=name_off,
                    cmdsize=cmdsize,
                )
            label = _name(slice_data[cmd_start + name_off : cmd_start + cmdsize])
            if not label:
                raise _invalid(f"{lc_name} has an empty library name", command_index=index)
            if len(dylib_details) >= MAX_DYLIBS_RECORDED:
                raise BinaryFormatError(
                    f"Mach-O dylib command count exceeds limit ({MAX_DYLIBS_RECORDED})",
                    code="library_limit_exceeded",
                    details={"limit": MAX_DYLIBS_RECORDED, "command_index": index},
                )
            dylib_details.append(
                {
                    "command": lc_name,
                    "name": label,
                    "timestamp": timestamp,
                    "current_version": _version(current_version),
                    "compatibility_version": _version(compat_version),
                }
            )
            if cmd == LC_ID_DYLIB:
                install_name = label
            else:
                dylibs.append(label)

        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise _invalid("LC_SYMTAB command is too small", cmdsize=cmdsize, command_index=index)
            symoff, nsyms, stroff, strsize = unpack(
                endian, "IIII", slice_data, cmd_start + 8, "LC_SYMTAB"
            )
            entry_size = 16 if bits == 64 else 12
            if nsyms > 5_000_000:
                raise _invalid("Unreasonable Mach-O symbol count", nsyms=nsyms)
            if symoff + nsyms * entry_size > len(slice_data):
                raise _invalid(
                    "Symbol table extends beyond end of file",
                    symoff=symoff,
                    nsyms=nsyms,
                    file_size=len(slice_data),
                )
            if stroff + strsize > len(slice_data):
                raise _invalid(
                    "String table extends beyond end of file",
                    stroff=stroff,
                    strsize=strsize,
                    file_size=len(slice_data),
                )
            saw_symtab = True
            declared_symbols_total += nsyms
            remaining_capacity = MAX_SYMBOL_ENTRIES - symbols_total
            scan_count = nsyms
            if scan_count > remaining_capacity:
                scan_count = max(0, remaining_capacity)
                symbols_truncated = True
            strtab = slice_data[stroff : stroff + strsize]
            for si in range(scan_count):
                symbols_total += 1
                soff = symoff + si * entry_size
                if bits == 64:
                    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(endian + "IBBHQ", slice_data, soff)
                else:
                    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(endian + "IBBHI", slice_data, soff)
                if n_type & N_STAB:
                    continue
                if n_strx == 0:
                    continue
                if n_strx >= strsize:
                    raise _invalid(
                        "Symbol name offset is outside the string table",
                        symbol_index=si,
                        name_offset=n_strx,
                        string_table_size=strsize,
                    )
                end = strtab.find(b"\x00", n_strx)
                if end == -1:
                    end = strsize
                nm = strtab[n_strx:end].decode("latin-1", errors="replace")
                if not nm:
                    continue
                ntype = n_type & N_TYPE
                external = bool(n_type & N_EXT)
                item = {
                    "name": nm,
                    "type": _symbol_type_name(ntype),
                    "external": external,
                    "section": n_sect,
                    "value": n_value,
                    "desc": n_desc,
                }
                if ntype == N_UNDF and external:
                    import_count += 1
                    if len(imports_all) < MAX_SYMBOLS:
                        imports_all.append(item)
                elif ntype in (N_ABS, N_SECT) and external:
                    export_count += 1
                    if len(exports_all) < MAX_SYMBOLS:
                        exports_all.append(item)

        cursor += cmdsize

    entry_point = 0
    entry_source = "none"
    if entryoff is not None:
        abs_entry = entryoff + base_offset
        mapped = False
        for seg in segments:
            if seg["filesize"] > 0 and seg["fileoff"] <= abs_entry < seg["fileoff"] + seg["filesize"]:
                entry_point = seg["vmaddr"] + (abs_entry - seg["fileoff"])
                mapped = True
                break
        if not mapped:
            entry_point = abs_entry
        entry_source = "LC_MAIN"

    arch = _cpu_arch(cputype)
    return {
        "format": "Mach-O",
        "arch": arch,
        "bits": bits,
        "endianness": endian_name,
        "entry_point": entry_point,
        "entry_point_file_offset": (entryoff + base_offset) if entryoff is not None else None,
        "entry_point_source": entry_source,
        "file_type": FILE_TYPES.get(filetype, f"type_{filetype}"),
        "file_type_id": filetype,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "flags": flags,
        "reserved": reserved,
        "pie": bool(flags & 0x200000),
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "load_commands": load_commands,
        "load_commands_truncated": load_commands_truncated,
        "load_command_counts": load_command_counts,
        "entropy_limit_bytes": DEFAULT_ENTROPY_BUDGET_BYTES,
        "entropy_limited": entropy_budget.limited,
        "segments": segments,
        "sections": sections,
        "dylibs": dylibs,
        "dylib_details": dylib_details,
        "install_name": install_name,
        "stacksize": stacksize,
        "symbols": {
            "present": saw_symtab,
            "total": symbols_total,
            "declared_total": declared_symbols_total,
            "import_count": import_count,
            "export_count": export_count,
            "imports": imports_all,
            "exports": exports_all,
            "imports_truncated": import_count > len(imports_all),
            "exports_truncated": export_count > len(exports_all),
            "truncated": symbols_truncated,
        },
    }


def parse_macho(data: bytes) -> dict[str, Any]:
    """Parse a thin or universal Mach-O image from *data*."""

    if len(data) < 4:
        raise _invalid("File is too small to contain Mach-O magic", file_size=len(data))
    magic = data[:4]

    if magic in THIN_MAGICS:
        parsed = _parse_thin(data, 0)
        parsed["universal"] = False
        parsed["slices"] = []
        parsed["slice_index"] = 0
        parsed["slice_offset"] = 0
        parsed["slice_size"] = len(data)
        return parsed

    if magic in FAT_MAGICS:
        endian, fat64 = FAT_MAGICS[magic]
        if len(data) < 8:
            raise _invalid("Truncated fat Mach-O header", file_size=len(data))
        nfat = struct.unpack_from(endian + "I", data, 4)[0]
        if not 1 <= nfat <= 64:
            raise _invalid(
                "Invalid fat Mach-O architecture count (a Java class file also starts with CAFEBABE)",
                nfat_arch=nfat,
            )
        entry_size = 32 if fat64 else 20
        table_end = 8 + nfat * entry_size
        if table_end > len(data):
            raise _invalid("Fat Mach-O architecture table extends beyond end of file", nfat_arch=nfat)
        slices: list[dict[str, Any]] = []
        for i in range(nfat):
            off = 8 + i * entry_size
            if fat64:
                cputype, cpusubtype, slice_off, slice_size, align, _reserved = struct.unpack_from(
                    endian + "IIQQII", data, off
                )
            else:
                cputype, cpusubtype, slice_off, slice_size, align = struct.unpack_from(
                    endian + "IIIII", data, off
                )
            if slice_off < table_end or slice_off + slice_size > len(data) or slice_size < 28:
                raise _invalid(
                    "Fat Mach-O slice range is invalid",
                    slice_index=i,
                    offset=slice_off,
                    size=slice_size,
                    file_size=len(data),
                )
            if data[slice_off : slice_off + 4] not in THIN_MAGICS:
                raise _invalid(
                    "Fat Mach-O slice does not start with a thin Mach-O magic "
                    "(a Java class file also starts with CAFEBABE)",
                    slice_index=i,
                    offset=slice_off,
                )
            slices.append(
                {
                    "index": i,
                    "arch": _cpu_arch(cputype),
                    "cputype": cputype,
                    "cpusubtype": cpusubtype,
                    "offset": slice_off,
                    "size": slice_size,
                    "align": align,
                }
            )
        first = slices[0]
        parsed = _parse_thin(data[first["offset"] : first["offset"] + first["size"]], first["offset"])
        parsed["universal"] = True
        parsed["slices"] = slices
        parsed["slice_index"] = 0
        parsed["slice_offset"] = first["offset"]
        parsed["slice_size"] = first["size"]
        return parsed

    raise BinaryFormatError("Not a Mach-O image", code="unsupported_format")
