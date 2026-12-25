"""Pure-Python PE/COFF parser (PE32 and PE32+).

Covers the DOS/COFF/optional headers, data directories, section table, import
descriptors and thunks, export directory (including forwarders), and a resource
tree summary. Everything is bounds-checked and failures raise BinaryFormatError
with a stable ``code``.
"""

from __future__ import annotations

import struct
from typing import Any

from ..errors import BinaryFormatError
from ..util import (
    DEFAULT_ENTROPY_BUDGET_BYTES,
    EntropyBudget,
    read_cstring,
    round_entropy,
)

IMAGE_FILE_MACHINE = {
    0x0000: "unknown",
    0x014C: "x86",
    0x0162: "MIPS R3000",
    0x0166: "MIPS R4000",
    0x0168: "MIPS R10000",
    0x01A2: "SH3",
    0x01A6: "SH4",
    0x01C0: "ARM",
    0x01C2: "ARM Thumb",
    0x01C4: "ARMv7 Thumb",
    0x01F0: "PowerPC",
    0x01F1: "PowerPC FP",
    0x0200: "IA-64",
    0x0266: "MIPS16",
    0x0284: "Alpha",
    0x0366: "MIPS FPU",
    0x0466: "MIPS16 FPU",
    0x0EBC: "EFI Byte Code",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0x5128: "RISC-V 128",
    0x6232: "LoongArch 32",
    0x6264: "LoongArch 64",
    0x8664: "x86-64",
    0xAA64: "ARM64",
}

SUBSYSTEMS = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    8: "NATIVE_WINDOWS",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

DATA_DIRECTORY_NAMES = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Security",
    "BaseReloc",
    "Debug",
    "Architecture",
    "GlobalPtr",
    "TLS",
    "LoadConfig",
    "BoundImport",
    "IAT",
    "DelayImport",
    "CLR Runtime",
    "Reserved",
]

RESOURCE_TYPES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}

MAX_IMPORT_DESCRIPTORS = 512
MAX_THUNKS_PER_DLL = 4096
MAX_TOTAL_IMPORT_FUNCTIONS = 4096
MAX_EXPORT_SYMBOLS = 10000
MAX_RESOURCE_ENTRIES = 10000

SECTION_CHARACTERISTICS = [
    (0x00000020, "CNT_CODE"),
    (0x00000040, "CNT_INITIALIZED_DATA"),
    (0x00000080, "CNT_UNINITIALIZED_DATA"),
    (0x02000000, "MEM_DISCARDABLE"),
    (0x04000000, "MEM_NOT_CACHED"),
    (0x08000000, "MEM_NOT_PAGED"),
    (0x10000000, "MEM_SHARED"),
    (0x20000000, "MEM_EXECUTE"),
    (0x40000000, "MEM_READ"),
    (0x80000000, "MEM_WRITE"),
]


def _invalid(message: str, **details: Any) -> BinaryFormatError:
    return BinaryFormatError(message, code="invalid_pe", details=details or None)


def _section_flags(chars: int) -> list[str]:
    return [name for mask, name in SECTION_CHARACTERISTICS if chars & mask]


def _coff_section_name(raw: bytes, data: bytes, ptr_symtab: int, num_symbols: int) -> str:
    base = raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
    if base.startswith("/") and base[1:].isdigit() and ptr_symtab > 0:
        strtab_off = ptr_symtab + num_symbols * 18
        if 0 <= strtab_off and strtab_off + 4 <= len(data):
            str_off = int(base[1:])
            name = read_cstring(data, strtab_off + str_off, 256)
            if name:
                return name
    return base


def _read_resource_name(data: bytes, base_off: int, rel: int) -> str | None:
    off = base_off + rel
    if off < 0 or off + 2 > len(data):
        return None
    length = struct.unpack_from("<H", data, off)[0]
    byte_len = length * 2
    if length > 512 or off + 2 + byte_len > len(data):
        return None
    return data[off + 2 : off + 2 + byte_len].decode("utf-16-le", errors="replace")


def _resource_type_name(value: int | str) -> str:
    if isinstance(value, str):
        return value or "(unnamed)"
    return RESOURCE_TYPES.get(value, f"ID_{value}")


def _parse_resources(data: bytes, res_rva: int, rva_to_offset) -> dict[str, Any]:
    summary: dict[str, Any] = {"count": 0, "types": {}, "total_size": 0, "malformed_entries": 0}
    if res_rva == 0:
        return summary
    base_off = rva_to_offset(res_rva)
    if base_off is None:
        summary["malformed_entries"] += 1
        return summary

    seen_dirs: set[tuple[int, int]] = set()
    entries_seen = 0
    malformed = 0

    def walk(rel: int, level: int, type_name: str | None, depth: int) -> None:
        nonlocal entries_seen, malformed
        if depth > 4 or rel < 0 or base_off + rel + 16 > len(data):
            malformed += 1
            return
        key = (rel, level)
        if key in seen_dirs:
            malformed += 1
            return
        seen_dirs.add(key)
        _chars, _ts, _maj, _min, num_named, num_id = struct.unpack_from("<IIHHHH", data, base_off + rel)
        total = num_named + num_id
        if total > 4096:
            malformed += 1
            return
        for i in range(total):
            entries_seen += 1
            if entries_seen > MAX_RESOURCE_ENTRIES:
                malformed += 1
                return
            ent_off = base_off + rel + 16 + i * 8
            if ent_off + 8 > len(data):
                malformed += 1
                return
            name_or_id, data_or_dir = struct.unpack_from("<II", data, ent_off)
            if name_or_id & 0x80000000:
                entry_name: int | str | None = _read_resource_name(data, base_off, name_or_id & 0x7FFFFFFF)
                if entry_name is None:
                    malformed += 1
                    entry_name = ""
            else:
                entry_name = name_or_id
            current_type = type_name
            if level == 0:
                current_type = _resource_type_name(entry_name)
            if data_or_dir & 0x80000000:
                if level >= 2:
                    malformed += 1
                    continue
                walk(data_or_dir & 0x7FFFFFFF, level + 1, current_type, depth + 1)
            else:
                leaf_off = base_off + data_or_dir
                if leaf_off + 16 > len(data):
                    malformed += 1
                    continue
                _data_rva, size, _codepage, _reserved = struct.unpack_from("<IIII", data, leaf_off)
                tname = current_type or "(unknown)"
                summary["count"] += 1
                summary["total_size"] += size
                summary["types"][tname] = summary["types"].get(tname, 0) + 1

    try:
        walk(0, 0, None, 0)
    except (struct.error, IndexError):
        malformed += 1
    summary["malformed_entries"] = malformed
    return summary


def parse_pe(data: bytes) -> dict[str, Any]:
    """Parse a PE image from *data* and return a JSON-serialisable dictionary."""

    if len(data) < 0x40:
        raise _invalid("File is too small to contain a DOS header", file_size=len(data))
    if data[:2] != b"MZ":
        raise _invalid("Missing MZ DOS signature")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise _invalid(
            "DOS e_lfanew does not point to a complete PE header",
            e_lfanew=e_lfanew,
            file_size=len(data),
        )
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise _invalid("MZ header present but PE signature is missing", e_lfanew=e_lfanew)

    coff_off = e_lfanew + 4
    (
        machine,
        num_sections,
        timestamp,
        ptr_symtab,
        num_symbols,
        size_optional,
        coff_characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_off)
    if num_sections > 1024:
        raise _invalid("Unreasonable section count in COFF header", section_count=num_sections)
    opt_off = coff_off + 20
    if size_optional < 2 or opt_off + size_optional > len(data):
        raise _invalid("Optional header extends beyond end of file", optional_header_size=size_optional)

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x10B:
        bits = 32
        if size_optional < 96:
            raise _invalid("PE32 optional header is too small", optional_header_size=size_optional)
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt_off + 56)
        subsystem, dll_characteristics = struct.unpack_from("<HH", data, opt_off + 68)
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
        dirs_off = opt_off + 96
        dirs_available = (size_optional - 96) // 8
        thunk_size = 4
        ordinal_flag = 0x80000000
        optional_major_minor = struct.unpack_from("<BB", data, opt_off + 2)
    elif opt_magic == 0x20B:
        bits = 64
        if size_optional < 112:
            raise _invalid("PE32+ optional header is too small", optional_header_size=size_optional)
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt_off + 56)
        subsystem, dll_characteristics = struct.unpack_from("<HH", data, opt_off + 68)
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
        dirs_off = opt_off + 112
        dirs_available = (size_optional - 112) // 8
        thunk_size = 8
        ordinal_flag = 0x8000000000000000
        optional_major_minor = struct.unpack_from("<BB", data, opt_off + 2)
    else:
        raise _invalid(f"Unknown PE optional header magic 0x{opt_magic:x}", magic=opt_magic)

    section_table_off = opt_off + size_optional
    if section_table_off + num_sections * 40 > len(data):
        raise _invalid(
            "Section table extends beyond end of file",
            section_table_offset=section_table_off,
            section_count=num_sections,
        )

    # --- data directories -------------------------------------------------
    dir_count = min(num_rva, dirs_available, 16)
    data_dirs: list[dict[str, Any]] = []
    dir_rvas: list[tuple[int, int]] = []
    for i in range(dir_count):
        rva, size = struct.unpack_from("<II", data, dirs_off + i * 8)
        dir_rvas.append((rva, size))
        if rva or size:
            data_dirs.append(
                {
                    "index": i,
                    "name": DATA_DIRECTORY_NAMES[i] if i < len(DATA_DIRECTORY_NAMES) else f"Directory{i}",
                    "rva": rva,
                    "size": size,
                }
            )

    # --- sections ---------------------------------------------------------
    sections: list[dict[str, Any]] = []
    raw_sections: list[dict[str, Any]] = []
    entropy_budget = EntropyBudget(DEFAULT_ENTROPY_BUDGET_BYTES)
    for i in range(num_sections):
        off = section_table_off + i * 40
        name_raw, vsize, vaddr, raw_size, raw_ptr, _reloc_ptr, _lineno_ptr, _nreloc, _nlineno, chars = (
            struct.unpack_from("<8sIIIIIIHHI", data, off)
        )
        name = _coff_section_name(name_raw, data, ptr_symtab, num_symbols)
        if raw_size > 0 and raw_ptr + raw_size > len(data):
            raise _invalid(
                f"Section {name or i!r} raw data extends beyond end of file",
                section=name,
                raw_offset=raw_ptr,
                raw_size=raw_size,
                file_size=len(data),
            )
        ent_value, ent_sampled, ent_skipped = (
            entropy_budget.entropy(data, raw_ptr, raw_size) if raw_size else (0.0, False, False)
        )
        sec: dict[str, Any] = {
            "index": i,
            "name": name,
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": raw_ptr,
            "raw_size": raw_size,
            "characteristics": chars,
            "flags": _section_flags(chars),
            "entropy": round_entropy(ent_value),
        }
        if ent_sampled:
            sec["entropy_sampled"] = True
        if ent_skipped:
            sec["entropy_skipped"] = True
        sections.append(sec)
        raw_sections.append(sec)

    def rva_to_offset(rva: int) -> int | None:
        if rva <= 0:
            return None
        for sec in raw_sections:
            span = max(sec["virtual_size"], sec["raw_size"])
            if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
                delta = rva - sec["virtual_address"]
                if delta < sec["raw_size"]:
                    off = sec["raw_offset"] + delta
                    if 0 <= off < len(data):
                        return off
                return None
        if rva < size_of_headers and rva < len(data):
            return rva
        return None

    for dd in data_dirs:
        if dd["name"] == "Security":
            dd["offset"] = dd["rva"] if dd["rva"] < len(data) else None
        else:
            dd["offset"] = rva_to_offset(dd["rva"])

    def need_rva(rva: int, what: str) -> int:
        off = rva_to_offset(rva)
        if off is None:
            raise _invalid(f"{what} RVA 0x{rva:x} does not map to file data", rva=rva)
        return off

    def need_rva_region(rva: int, what: str) -> tuple[int, int]:
        """Return (file offset, readable end) bounded by the mapped section/headers."""

        if rva > 0:
            for sec in raw_sections:
                span = max(sec["virtual_size"], sec["raw_size"])
                if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
                    delta = rva - sec["virtual_address"]
                    if delta < sec["raw_size"]:
                        off = sec["raw_offset"] + delta
                        if 0 <= off < len(data):
                            return off, min(len(data), sec["raw_offset"] + sec["raw_size"])
                    break
            if rva < size_of_headers and rva < len(data):
                return rva, min(len(data), size_of_headers)
        raise _invalid(f"{what} RVA 0x{rva:x} does not map to file data", rva=rva)

    # --- imports ----------------------------------------------------------
    imports: list[dict[str, Any]] = []
    total_import_functions = 0
    imp_rva, imp_size = dir_rvas[1] if len(dir_rvas) > 1 else (0, 0)
    if imp_rva and imp_size:
        desc_off, desc_end = need_rva_region(imp_rva, "Import directory")
        terminated = False
        for desc_index in range(MAX_IMPORT_DESCRIPTORS + 1):
            off = desc_off + desc_index * 20
            if off + 20 > desc_end:
                raise _invalid("Truncated import descriptor", descriptor_index=desc_index, offset=off)
            oft, desc_ts, forwarder_chain, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if not (oft or desc_ts or forwarder_chain or name_rva or ft):
                terminated = True
                break
            if desc_index >= MAX_IMPORT_DESCRIPTORS:
                raise BinaryFormatError(
                    f"PE import descriptor table exceeds limit ({MAX_IMPORT_DESCRIPTORS})",
                    code="import_limit_exceeded",
                    details={
                        "limit": MAX_IMPORT_DESCRIPTORS,
                        "limit_kind": "descriptors",
                        "offset": off,
                    },
                )
            if name_rva == 0:
                raise _invalid("Import descriptor has a null DLL name RVA", descriptor_index=desc_index)
            name_off = need_rva(name_rva, "Import DLL name")
            dll_name = read_cstring(data, name_off, 512)
            if not dll_name:
                raise _invalid("Import descriptor has an empty DLL name", descriptor_index=desc_index)
            table_rva = oft if oft else ft
            functions: list[dict[str, Any]] = []
            if table_rva:
                thunk_off, thunk_end = need_rva_region(table_rva, f"Import thunk table for {dll_name}")
                thunk_terminated = False
                for j in range(MAX_THUNKS_PER_DLL + 1):
                    toff = thunk_off + j * thunk_size
                    if toff + thunk_size > thunk_end:
                        raise _invalid(
                            f"Truncated thunk table for import DLL {dll_name}", dll=dll_name, thunk_index=j
                        )
                    if thunk_size == 4:
                        value = struct.unpack_from("<I", data, toff)[0]
                    else:
                        value = struct.unpack_from("<Q", data, toff)[0]
                    if value == 0:
                        thunk_terminated = True
                        break
                    if j >= MAX_THUNKS_PER_DLL:
                        raise BinaryFormatError(
                            f"Import thunk table for {dll_name} exceeds per-DLL limit ({MAX_THUNKS_PER_DLL})",
                            code="import_limit_exceeded",
                            details={
                                "limit": MAX_THUNKS_PER_DLL,
                                "limit_kind": "thunks_per_dll",
                                "dll": dll_name,
                                "descriptor_index": desc_index,
                            },
                        )
                    if total_import_functions >= MAX_TOTAL_IMPORT_FUNCTIONS:
                        raise BinaryFormatError(
                            f"PE import table exceeds total function limit ({MAX_TOTAL_IMPORT_FUNCTIONS})",
                            code="import_limit_exceeded",
                            details={
                                "limit": MAX_TOTAL_IMPORT_FUNCTIONS,
                                "limit_kind": "total_functions",
                                "dll": dll_name,
                                "descriptor_index": desc_index,
                            },
                        )
                    if value & ordinal_flag:
                        ordinal = value & 0xFFFF
                        functions.append({"name": None, "hint": None, "ordinal": ordinal})
                    else:
                        hint_name_rva = value & 0x7FFFFFFF
                        hn_off = need_rva(hint_name_rva, f"Import hint/name for {dll_name}")
                        if hn_off + 2 > len(data):
                            raise _invalid("Truncated hint/name entry", dll=dll_name, thunk_index=j)
                        hint = struct.unpack_from("<H", data, hn_off)[0]
                        func_name = read_cstring(data, hn_off + 2, 1024)
                        if not func_name:
                            raise _invalid("Empty imported function name", dll=dll_name, thunk_index=j)
                        functions.append({"name": func_name, "hint": hint, "ordinal": None})
                    total_import_functions += 1
                if not thunk_terminated:
                    raise _invalid(f"Unterminated thunk table for import DLL {dll_name}", dll=dll_name)
            imports.append({"dll": dll_name, "functions": functions})
        if not terminated:
            raise _invalid("Unterminated import descriptor table", descriptors=MAX_IMPORT_DESCRIPTORS)

    # --- exports ----------------------------------------------------------
    exports: dict[str, Any] = {
        "present": False,
        "dll_name": None,
        "base_ordinal": None,
        "functions_count": 0,
        "names_count": 0,
        "count": 0,
        "truncated": False,
        "symbols": [],
    }
    exp_rva, exp_size = dir_rvas[0] if len(dir_rvas) > 0 else (0, 0)
    if exp_rva and exp_size:
        exp_off = need_rva(exp_rva, "Export directory")
        if exp_off + 40 > len(data):
            raise _invalid("Truncated export directory", offset=exp_off)
        (
            _echars,
            _ets,
            _emaj,
            _emin,
            exp_name_rva,
            exp_base,
            num_funcs,
            num_names,
            addr_funcs_rva,
            addr_names_rva,
            addr_ords_rva,
        ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)
        exports["present"] = True
        exports["base_ordinal"] = exp_base
        exports["functions_count"] = num_funcs
        exports["names_count"] = num_names
        if exp_name_rva:
            n_off = rva_to_offset(exp_name_rva)
            if n_off is not None:
                exports["dll_name"] = read_cstring(data, n_off, 512)
        if num_funcs > 1_000_000 or num_names > 1_000_000:
            raise _invalid("Unreasonable export table size", functions=num_funcs, names=num_names)
        if num_funcs and not addr_funcs_rva:
            raise _invalid("Export directory has functions but no address table RVA")
        if num_names and not (addr_names_rva and addr_ords_rva and addr_funcs_rva):
            raise _invalid("Export directory has names but is missing a required table RVA")
        funcs_off = need_rva(addr_funcs_rva, "Export address table") if num_funcs else None
        names_off = need_rva(addr_names_rva, "Export name pointer table") if num_names else None
        ords_off = need_rva(addr_ords_rva, "Export ordinal table") if num_names else None
        if num_funcs and funcs_off + num_funcs * 4 > len(data):
            raise _invalid("Export address table extends beyond end of file")
        if num_names and (names_off + num_names * 4 > len(data) or ords_off + num_names * 2 > len(data)):
            raise _invalid("Export name tables extend beyond end of file")
        symbols: list[dict[str, Any]] = []
        for i in range(num_names):
            if len(symbols) >= MAX_EXPORT_SYMBOLS:
                exports["truncated"] = True
                break
            fn_name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            ord_index = struct.unpack_from("<H", data, ords_off + i * 2)[0]
            if ord_index >= num_funcs:
                raise _invalid(
                    "Export ordinal index is outside the export address table",
                    ordinal_index=ord_index,
                    functions_count=num_funcs,
                )
            fn_rva = struct.unpack_from("<I", data, funcs_off + ord_index * 4)[0]
            if fn_rva == 0:
                continue
            fn_name_off = need_rva(fn_name_rva, "Export function name")
            fn_name = read_cstring(data, fn_name_off, 1024)
            if not fn_name:
                raise _invalid("Empty export function name", name_index=i)
            forwarder = None
            if exp_rva <= fn_rva < exp_rva + exp_size:
                fwd_off = rva_to_offset(fn_rva)
                if fwd_off is not None:
                    forwarder = read_cstring(data, fwd_off, 512)
            symbols.append(
                {
                    "name": fn_name,
                    "ordinal": exp_base + ord_index,
                    "rva": fn_rva,
                    "address": image_base + fn_rva,
                    "file_offset": rva_to_offset(fn_rva),
                    "forwarder": forwarder,
                }
            )
        exports["symbols"] = symbols
        exports["count"] = len(symbols)

    # --- resources --------------------------------------------------------
    res_rva, res_size = dir_rvas[2] if len(dir_rvas) > 2 else (0, 0)
    resources = _parse_resources(data, res_rva, rva_to_offset) if (res_rva and res_size) else {
        "count": 0,
        "types": {},
        "total_size": 0,
        "malformed_entries": 0,
    }

    entry_point = image_base + entry_rva
    arch = IMAGE_FILE_MACHINE.get(machine, f"machine_0x{machine:x}")
    return {
        "format": "PE",
        "arch": arch,
        "bits": bits,
        "endianness": "little",
        "entry_point": entry_point,
        "entry_point_rva": entry_rva,
        "entry_point_file_offset": rva_to_offset(entry_rva),
        "image_base": image_base,
        "machine": machine,
        "machine_name": arch,
        "subsystem": SUBSYSTEMS.get(subsystem, f"SUBSYSTEM_{subsystem}"),
        "subsystem_id": subsystem,
        "timestamp": timestamp,
        "coff_characteristics": coff_characteristics,
        "dll_characteristics": dll_characteristics,
        "linker_version": f"{optional_major_minor[0]}.{optional_major_minor[1]}",
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "entropy_limit_bytes": DEFAULT_ENTROPY_BUDGET_BYTES,
        "entropy_limited": entropy_budget.limited,
        "pe_offset": e_lfanew,
        "optional_magic": f"0x{opt_magic:x}",
        "sections": sections,
        "data_directories": data_dirs,
        "imports": imports,
        "exports": exports,
        "resources": resources,
    }
