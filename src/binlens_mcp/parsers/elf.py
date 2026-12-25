"""Pure-Python ELF parser (32/64-bit, little or big endian).

Parses the ELF header, program headers, section headers, section-name string
table, dynamic symbol table, dynamic tags (DT_NEEDED/DT_SONAME/RPATH/RUNPATH),
and relocation sections with symbol names. Malformed files raise
BinaryFormatError(code="invalid_elf" or "truncated_binary").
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

ELF_MACHINES = {
    0: "none",
    2: "SPARC",
    3: "x86",
    4: "m68k",
    5: "m88k",
    7: "Intel 80860",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "s390x",
    40: "ARM",
    42: "SuperH",
    43: "SPARCv9",
    50: "IA-64",
    62: "x86-64",
    92: "OpenRISC",
    183: "ARM64",
    243: "RISC-V",
    247: "BPF",
    258: "LoongArch",
}

ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}

OS_ABI = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    4: "GNU Hurd",
    6: "Solaris",
    7: "AIX",
    8: "IRIX",
    9: "FreeBSD",
    10: "Tru64",
    12: "OpenBSD",
    64: "ARM EABI",
    97: "ARM",
    255: "Standalone",
}

SECTION_TYPES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    10: "SHLIB",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "GNU_VERDEF",
    0x6FFFFFFE: "GNU_VERNEED",
    0x6FFFFFFF: "GNU_VERSYM",
}

SEGMENT_TYPES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    5: "SHLIB",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}

SECTION_FLAGS = [
    (0x1, "WRITE"),
    (0x2, "ALLOC"),
    (0x4, "EXECINSTR"),
    (0x10, "MERGE"),
    (0x20, "STRINGS"),
    (0x40, "INFO_LINK"),
    (0x80, "LINK_ORDER"),
    (0x100, "OS_NONCONFORMING"),
    (0x200, "GROUP"),
    (0x400, "TLS"),
    (0x800, "COMPRESSED"),
]

SYMBOL_TYPES = {
    0: "NOTYPE",
    1: "OBJECT",
    2: "FUNC",
    3: "SECTION",
    4: "FILE",
    5: "COMMON",
    6: "TLS",
    10: "IFUNC",
}

SYMBOL_BINDS = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
SYMBOL_VISIBILITY = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}

# Common relocation names for the architectures binlens is most likely to see.
RELOCATIONS: dict[int, dict[int, str]] = {
    3: {  # EM_386
        0: "R_386_NONE", 1: "R_386_32", 2: "R_386_PC32", 3: "R_386_GOT32", 4: "R_386_PLT32",
        5: "R_386_COPY", 6: "R_386_GLOB_DAT", 7: "R_386_JMP_SLOT", 8: "R_386_RELATIVE",
        9: "R_386_GOTOFF", 10: "R_386_GOTPC",
    },
    40: {  # EM_ARM
        0: "R_ARM_NONE", 2: "R_ARM_ABS32", 3: "R_ARM_REL32", 21: "R_ARM_GLOB_DAT",
        22: "R_ARM_JUMP_SLOT", 23: "R_ARM_RELATIVE",
    },
    62: {  # EM_X86_64
        0: "R_X86_64_NONE", 1: "R_X86_64_64", 2: "R_X86_64_PC32", 3: "R_X86_64_GOT32",
        4: "R_X86_64_PLT32", 5: "R_X86_64_COPY", 6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT",
        8: "R_X86_64_RELATIVE", 9: "R_X86_64_GOTPCREL", 10: "R_X86_64_32", 11: "R_X86_64_32S",
        12: "R_X86_64_16", 13: "R_X86_64_PC16", 14: "R_X86_64_8", 15: "R_X86_64_PC8",
        16: "R_X86_64_DTPMOD64", 17: "R_X86_64_DTPOFF64", 18: "R_X86_64_TPOFF64",
        19: "R_X86_64_TLSGD", 20: "R_X86_64_TLSLD", 21: "R_X86_64_DTPOFF32",
        22: "R_X86_64_GOTTPOFF", 23: "R_X86_64_TPOFF32", 24: "R_X86_64_PC64",
        25: "R_X86_64_GOTOFF64", 26: "R_X86_64_GOTPC32", 27: "R_X86_64_GOT64",
        28: "R_X86_64_GOTPCREL64", 29: "R_X86_64_GOTPC64", 30: "R_X86_64_GOTPLT64",
        31: "R_X86_64_PLTOFF64", 32: "R_X86_64_SIZE32", 33: "R_X86_64_SIZE64",
        34: "R_X86_64_GOTPC32_TLSDESC", 35: "R_X86_64_TLSDESC_CALL", 36: "R_X86_64_TLSDESC",
        37: "R_X86_64_IRELATIVE", 38: "R_X86_64_RELATIVE64", 41: "R_X86_64_GOTPCRELX",
        42: "R_X86_64_REX_GOTPCRELX",
    },
    183: {  # EM_AARCH64
        257: "R_AARCH64_ABS64", 258: "R_AARCH64_ABS32", 259: "R_AARCH64_ABS16",
        1024: "R_AARCH64_COPY", 1025: "R_AARCH64_GLOB_DAT", 1026: "R_AARCH64_JUMP_SLOT",
        1027: "R_AARCH64_RELATIVE", 1028: "R_AARCH64_TLS_DTPMOD64", 1029: "R_AARCH64_TLS_DTPREL64",
        1030: "R_AARCH64_TLS_TPREL64", 1031: "R_AARCH64_TLSDESC", 1032: "R_AARCH64_IRELATIVE",
    },
    243: {  # EM_RISCV
        0: "R_RISCV_NONE", 1: "R_RISCV_32", 2: "R_RISCV_64", 3: "R_RISCV_RELATIVE",
        4: "R_RISCV_COPY", 5: "R_RISCV_JUMP_SLOT", 6: "R_RISCV_TLS_DTPMOD32",
        7: "R_RISCV_TLS_DTPMOD64", 8: "R_RISCV_TLS_DTPREL32", 9: "R_RISCV_TLS_DTPREL64",
        10: "R_RISCV_TLS_TPREL32", 11: "R_RISCV_TLS_TPREL64",
    },
}

MAX_SYMBOLS = 5000
MAX_RELOCATIONS = 5000
MAX_SECTIONS = 4096
MAX_SEGMENTS = 4096


def _invalid(message: str, **details: Any) -> BinaryFormatError:
    return BinaryFormatError(message, code="invalid_elf", details=details or None)


def _cstr(buf: bytes, offset: int, max_len: int = 4096) -> str | None:
    if offset < 0 or offset >= len(buf):
        return None
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("latin-1")


def _section_type_name(value: int) -> str:
    return SECTION_TYPES.get(value, f"0x{value:x}")


def _segment_type_name(value: int) -> str:
    return SEGMENT_TYPES.get(value, f"0x{value:x}")


def _segment_flags(value: int) -> str:
    return ("R" if value & 4 else "-") + ("W" if value & 2 else "-") + ("X" if value & 1 else "-")


def _section_flags(value: int) -> list[str]:
    return [name for mask, name in SECTION_FLAGS if value & mask]


def _reloc_name(machine: int, rtype: int) -> str:
    table = RELOCATIONS.get(machine, {})
    return table.get(rtype, f"RELOC_{rtype}")


def _decode_shdr(data: bytes, endian: str, bits: int, offset: int) -> dict[str, int]:
    if bits == 32:
        name, stype, flags, addr, off, size, link, info, addralign, entsize = unpack(
            endian, "IIIIIIIIII", data, offset, "ELF32 section header"
        )
    else:
        name, stype, flags, addr, off, size, link, info, addralign, entsize = unpack(
            endian, "IIQQQQIIQQ", data, offset, "ELF64 section header"
        )
    return {
        "name_off": name,
        "type": stype,
        "flags": flags,
        "addr": addr,
        "offset": off,
        "size": size,
        "link": link,
        "info": info,
        "addralign": addralign,
        "entsize": entsize,
    }


def _decode_phdr(data: bytes, endian: str, bits: int, offset: int) -> dict[str, int]:
    if bits == 32:
        ptype, off, vaddr, paddr, filesz, memsz, flags, align = unpack(
            endian, "IIIIIIII", data, offset, "ELF32 program header"
        )
    else:
        ptype, flags, off, vaddr, paddr, filesz, memsz, align = unpack(
            endian, "IIQQQQQQ", data, offset, "ELF64 program header"
        )
    return {
        "type": ptype,
        "flags": flags,
        "offset": off,
        "vaddr": vaddr,
        "paddr": paddr,
        "filesz": filesz,
        "memsz": memsz,
        "align": align,
    }


def parse_elf(data: bytes) -> dict[str, Any]:
    """Parse an ELF image from *data* and return a JSON-serialisable dictionary."""

    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise _invalid("Missing ELF magic")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise _invalid(f"Unsupported ELF class {ei_class}", ei_class=ei_class)
    if ei_data not in (1, 2):
        raise _invalid(f"Unsupported ELF data encoding {ei_data}", ei_data=ei_data)
    bits = 32 if ei_class == 1 else 64
    endian = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    header_fmt = "HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"
    header_size = 52 if bits == 32 else 64
    if len(data) < header_size:
        raise _invalid("Truncated ELF header", file_size=len(data), bits=bits)
    (
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(endian + header_fmt, data, 16)

    expected_phentsize = 32 if bits == 32 else 56
    expected_shentsize = 40 if bits == 32 else 64

    # --- validate/extended header counts ---------------------------------
    if e_shoff and e_shnum == 0:
        if e_shentsize < expected_shentsize or e_shoff + expected_shentsize > len(data):
            raise _invalid("Section header table is missing or truncated")
        sh0 = _decode_shdr(data, endian, bits, e_shoff)
        e_shnum = sh0["size"]
    if e_shoff and e_shstrndx == 0xFFFF:
        if e_shnum == 0:
            raise _invalid("Extended section string-table index requires section headers")
        sh0 = _decode_shdr(data, endian, bits, e_shoff)
        e_shstrndx = sh0["link"]
    if e_phnum == 0xFFFF:
        if e_shoff == 0:
            raise _invalid("Extended program-header count requires section headers")
        sh0 = _decode_shdr(data, endian, bits, e_shoff)
        e_phnum = sh0["info"]

    if e_shnum > MAX_SECTIONS or e_phnum > MAX_SEGMENTS:
        raise _invalid(
            f"Unreasonable ELF header table counts (limits: {MAX_SECTIONS} sections, {MAX_SEGMENTS} segments)",
            sections=e_shnum,
            segments=e_phnum,
            section_limit=MAX_SECTIONS,
            segment_limit=MAX_SEGMENTS,
        )
    if e_shnum > 0:
        if e_shoff == 0:
            raise _invalid("e_shnum is non-zero but e_shoff is zero")
        if e_shentsize < expected_shentsize:
            raise _invalid("Section header entry size is smaller than the ELF class requires")
        if e_shoff + e_shnum * e_shentsize > len(data):
            raise _invalid(
                "Section header table extends beyond end of file",
                section_table_offset=e_shoff,
                section_count=e_shnum,
                entry_size=e_shentsize,
                file_size=len(data),
            )
    if e_phnum > 0:
        if e_phoff == 0:
            raise _invalid("e_phnum is non-zero but e_phoff is zero")
        if e_phentsize < expected_phentsize:
            raise _invalid("Program header entry size is smaller than the ELF class requires")
        if e_phoff + e_phnum * e_phentsize > len(data):
            raise _invalid(
                "Program header table extends beyond end of file",
                program_table_offset=e_phoff,
                segment_count=e_phnum,
                entry_size=e_phentsize,
                file_size=len(data),
            )

    # --- raw section headers ---------------------------------------------
    raw_sections = [
        _decode_shdr(data, endian, bits, e_shoff + i * e_shentsize) for i in range(e_shnum)
    ]

    shstr_data = b""
    if e_shnum > 0 and e_shstrndx != 0:
        if e_shstrndx >= e_shnum:
            raise _invalid(
                "Section name string table index is out of range",
                shstrndx=e_shstrndx,
                section_count=e_shnum,
            )
        shstr = raw_sections[e_shstrndx]
        if shstr["type"] == 8 or shstr["offset"] + shstr["size"] > len(data):
            raise _invalid("Section name string table is invalid or truncated")
        shstr_data = data[shstr["offset"] : shstr["offset"] + shstr["size"]]

    entropy_budget = EntropyBudget(DEFAULT_ENTROPY_BUDGET_BYTES)
    sections: list[dict[str, Any]] = []
    for i, sh in enumerate(raw_sections):
        name = _cstr(shstr_data, sh["name_off"], 256) if shstr_data else ""
        if name is None:
            name = ""
        stype = sh["type"]
        if stype != 8 and sh["size"] > 0:
            if sh["offset"] + sh["size"] > len(data):
                raise _invalid(
                    f"Section {name or i!r} data extends beyond end of file",
                    section=name or f"section_{i}",
                    offset=sh["offset"],
                    size=sh["size"],
                    file_size=len(data),
                )
        ent_value, ent_sampled, ent_skipped = (
            entropy_budget.entropy(data, sh["offset"], sh["size"]) if stype != 8 and sh["size"] else (0.0, False, False)
        )
        sec: dict[str, Any] = {
            "index": i,
            "name": name,
            "type": _section_type_name(stype),
            "type_id": stype,
            "flags": _section_flags(sh["flags"]),
            "address": sh["addr"],
            "offset": sh["offset"],
            "size": sh["size"],
            "link": sh["link"],
            "info": sh["info"],
            "addralign": sh["addralign"],
            "entsize": sh["entsize"],
            "entropy": round_entropy(ent_value),
        }
        if ent_sampled:
            sec["entropy_sampled"] = True
        if ent_skipped:
            sec["entropy_skipped"] = True
        sections.append(sec)

    # --- program headers --------------------------------------------------
    raw_segments = [
        _decode_phdr(data, endian, bits, e_phoff + i * e_phentsize) for i in range(e_phnum)
    ]
    segments: list[dict[str, Any]] = []
    for i, ph in enumerate(raw_segments):
        if ph["filesz"] > 0 and ph["offset"] + ph["filesz"] > len(data):
            raise _invalid(
                f"Segment {i} data extends beyond end of file",
                segment_index=i,
                offset=ph["offset"],
                filesz=ph["filesz"],
                file_size=len(data),
            )
        ent_value, ent_sampled, ent_skipped = (
            entropy_budget.entropy(data, ph["offset"], ph["filesz"]) if ph["filesz"] else (0.0, False, False)
        )
        seg: dict[str, Any] = {
            "index": i,
            "type": _segment_type_name(ph["type"]),
            "type_id": ph["type"],
            "flags": _segment_flags(ph["flags"]),
            "offset": ph["offset"],
            "vaddr": ph["vaddr"],
            "paddr": ph["paddr"],
            "filesz": ph["filesz"],
            "memsz": ph["memsz"],
            "align": ph["align"],
            "entropy": round_entropy(ent_value),
        }
        if ent_sampled:
            seg["entropy_sampled"] = True
        if ent_skipped:
            seg["entropy_skipped"] = True
        segments.append(seg)

    interpreter: str | None = None
    for ph in raw_segments:
        if ph["type"] == 3 and ph["filesz"] > 0:
            raw = data[ph["offset"] : ph["offset"] + ph["filesz"]].split(b"\x00", 1)[0]
            interpreter = raw.decode("latin-1", errors="replace")
            break
    if interpreter is None:
        for sh in raw_sections:
            if sh["type"] == 8:
                continue
            raw = data[sh["offset"] : sh["offset"] + sh["size"]]
            if raw.startswith(b"/") and b"\x00" in raw and len(raw) < 512:
                # Fall back to an .interp section when program headers are absent.
                name = _cstr(shstr_data, sh["name_off"], 256) if shstr_data else ""
                if name == ".interp":
                    interpreter = raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                    break

    # --- symbol tables ----------------------------------------------------
    symtab_cache: dict[int, tuple[bytes, list[dict[str, Any]]]] = {}

    def parse_symtab(sec_index: int) -> tuple[bytes, list[dict[str, Any]]]:
        if sec_index in symtab_cache:
            return symtab_cache[sec_index]
        if sec_index <= 0 or sec_index >= len(raw_sections):
            raise _invalid("Symbol table index is out of range", section_index=sec_index)
        sh = raw_sections[sec_index]
        expected = 16 if bits == 32 else 24
        entsize = sh["entsize"] or expected
        if entsize < expected:
            raise _invalid(
                "Symbol table entry size is too small",
                section_index=sec_index,
                entsize=entsize,
                expected=expected,
            )
        strtab = b""
        if sh["link"]:
            if sh["link"] >= len(raw_sections):
                raise _invalid("Symbol string table index is out of range", link=sh["link"])
            str_sh = raw_sections[sh["link"]]
            if str_sh["type"] == 8 or str_sh["offset"] + str_sh["size"] > len(data):
                raise _invalid("Symbol string table is invalid or truncated")
            strtab = data[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        count = sh["size"] // entsize
        if count > 2_000_000:
            raise _invalid("Unreasonable symbol count", count=count)
        entries: list[dict[str, Any]] = []
        for i in range(count):
            off = sh["offset"] + i * entsize
            if bits == 32:
                st_name, st_value, st_size, st_info, st_other, st_shndx = unpack(
                    endian, "IIIBBH", data, off, "ELF32 symbol"
                )
            else:
                st_name, st_info, st_other, st_shndx, st_value, st_size = unpack(
                    endian, "IBBHQQ", data, off, "ELF64 symbol"
                )
            nm = _cstr(strtab, st_name, 4096) if st_name else ""
            if nm is None:
                raise _invalid(
                    "Symbol name offset is outside the string table",
                    symbol_index=i,
                    name_offset=st_name,
                    string_table_size=len(strtab),
                )
            bind_id = st_info >> 4
            type_id = st_info & 0xF
            entries.append(
                {
                    "index": i,
                    "name": nm,
                    "type": SYMBOL_TYPES.get(type_id, f"TYPE_{type_id}"),
                    "type_id": type_id,
                    "bind": SYMBOL_BINDS.get(bind_id, f"BIND_{bind_id}"),
                    "bind_id": bind_id,
                    "visibility": SYMBOL_VISIBILITY.get(st_other & 0x3, "DEFAULT"),
                    "value": st_value,
                    "size": st_size,
                    "section_index": st_shndx,
                }
            )
        symtab_cache[sec_index] = (strtab, entries)
        return strtab, entries

    def public_symbol(entry: dict[str, Any]) -> dict[str, Any]:
        out = {
            "name": entry["name"],
            "type": entry["type"],
            "bind": entry["bind"],
            "visibility": entry["visibility"],
            "value": entry["value"],
            "size": entry["size"],
            "section_index": entry["section_index"],
        }
        return out

    dynsym_index: int | None = None
    for sec in sections:
        if sec["type_id"] == 11:
            dynsym_index = sec["index"]
            break

    dynstr_bytes: bytes | None = None
    dynsym_out: dict[str, Any] = {
        "total": 0,
        "import_count": 0,
        "export_count": 0,
        "imports": [],
        "exports": [],
        "imports_truncated": False,
        "exports_truncated": False,
    }
    if dynsym_index is not None:
        dynstr_bytes, sym_entries = parse_symtab(dynsym_index)
        imports_all: list[dict[str, Any]] = []
        exports_all: list[dict[str, Any]] = []
        for entry in sym_entries:
            if not entry["name"] or entry["type"] in ("SECTION", "FILE"):
                continue
            if entry["section_index"] == 0:
                if entry["bind_id"] != 0:
                    imports_all.append(entry)
            elif entry["bind_id"] in (1, 2, 10):
                exports_all.append(entry)
        dynsym_out["total"] = len(sym_entries)
        dynsym_out["import_count"] = len(imports_all)
        dynsym_out["export_count"] = len(exports_all)
        dynsym_out["imports"] = [public_symbol(e) for e in imports_all[:MAX_SYMBOLS]]
        dynsym_out["exports"] = [public_symbol(e) for e in exports_all[:MAX_SYMBOLS]]
        dynsym_out["imports_truncated"] = len(imports_all) > MAX_SYMBOLS
        dynsym_out["exports_truncated"] = len(exports_all) > MAX_SYMBOLS

    # Locate a string table for dynamic tags if it was not linked from .dynsym.
    dynamic_sec = next((s for s in sections if s["type_id"] == 6), None)
    if dynstr_bytes is None and dynamic_sec is not None and dynamic_sec["link"]:
        link_idx = dynamic_sec["link"]
        if link_idx < len(raw_sections):
            sh = raw_sections[link_idx]
            if sh["type"] != 8 and sh["offset"] + sh["size"] <= len(data):
                dynstr_bytes = data[sh["offset"] : sh["offset"] + sh["size"]]

    # --- dynamic tags -----------------------------------------------------
    needed: list[str] = []
    rpath: list[str] = []
    runpath: list[str] = []
    soname: str | None = None
    if dynamic_sec is not None and dynamic_sec["size"] > 0:
        expected = 8 if bits == 32 else 16
        entsize = dynamic_sec["entsize"] or expected
        if entsize < expected:
            raise _invalid("Dynamic section entry size is too small", entsize=entsize, expected=expected)
        base_off = dynamic_sec["offset"]
        count = dynamic_sec["size"] // entsize
        for i in range(count):
            if bits == 32:
                tag, val = struct.unpack_from(endian + "iI", data, base_off + i * entsize)
            else:
                tag, val = struct.unpack_from(endian + "qQ", data, base_off + i * entsize)
            if tag == 0:  # DT_NULL
                break
            if tag not in (1, 14, 15, 29):
                continue
            if dynstr_bytes is None:
                continue
            text = _cstr(dynstr_bytes, val, 4096)
            if text is None:
                raise _invalid(
                    "Dynamic string tag points outside the string table",
                    tag=tag,
                    string_offset=val,
                    string_table_size=len(dynstr_bytes),
                )
            if tag == 1:
                needed.append(text)
            elif tag == 14:
                soname = text
            elif tag == 15:
                rpath.append(text)
            elif tag == 29:
                runpath.append(text)

    # --- relocations ------------------------------------------------------
    reloc_entries: list[dict[str, Any]] = []
    reloc_total = 0
    reloc_by_section: dict[str, int] = {}
    reloc_by_type: dict[str, int] = {}
    reloc_truncated = False
    for sec in sections:
        stype = sec["type_id"]
        if stype not in (4, 9):
            continue
        is_rela = stype == 4
        expected = 12 if (bits == 32 and is_rela) else 8 if bits == 32 else 24 if is_rela else 16
        entsize = sec["entsize"] or expected
        if entsize < expected:
            raise _invalid(
                f"Relocation section {sec['name']!r} has an invalid entry size",
                section=sec["name"],
                entsize=entsize,
                expected=expected,
            )
        count = sec["size"] // entsize
        if count == 0:
            continue
        sym_entries: list[dict[str, Any]] = []
        if sec["link"]:
            if sec["link"] >= len(raw_sections):
                raise _invalid("Relocation section symbol table link is out of range", section=sec["name"])
            linked_type = raw_sections[sec["link"]]["type"]
            if linked_type in (2, 11) and sec["link"] != 0:
                try:
                    _, sym_entries = parse_symtab(sec["link"])
                except BinaryFormatError:
                    raise
        section_name = sec["name"] or f"section_{sec['index']}"
        for i in range(count):
            off = sec["offset"] + i * entsize
            addend: int | None = None
            if bits == 32:
                if is_rela:
                    r_offset, r_info, addend = struct.unpack_from(endian + "IIi", data, off)
                else:
                    r_offset, r_info = struct.unpack_from(endian + "II", data, off)
                sym_index = r_info >> 8
                rtype = r_info & 0xFF
            else:
                if is_rela:
                    r_offset, r_info, addend = struct.unpack_from(endian + "QQq", data, off)
                else:
                    r_offset, r_info = struct.unpack_from(endian + "QQ", data, off)
                sym_index = r_info >> 32
                rtype = r_info & 0xFFFFFFFF
            reloc_total += 1
            reloc_by_section[section_name] = reloc_by_section.get(section_name, 0) + 1
            rname = _reloc_name(e_machine, rtype)
            reloc_by_type[rname] = reloc_by_type.get(rname, 0) + 1
            sym_name: str | None = None
            if sym_index:
                if sym_entries:
                    if sym_index >= len(sym_entries):
                        raise _invalid(
                            "Relocation references a symbol outside its symbol table",
                            section=section_name,
                            symbol_index=sym_index,
                            symbol_count=len(sym_entries),
                        )
                    sym_name = sym_entries[sym_index]["name"] or None
                elif sec["link"]:
                    raise _invalid(
                        "Relocation section links to an unsupported symbol table",
                        section=section_name,
                        link=sec["link"],
                    )
            if len(reloc_entries) < MAX_RELOCATIONS:
                reloc_entries.append(
                    {
                        "offset": r_offset,
                        "type_id": rtype,
                        "type": rname,
                        "symbol_index": sym_index,
                        "symbol": sym_name,
                        "addend": addend,
                        "section": section_name,
                    }
                )
            else:
                reloc_truncated = True

    arch = ELF_MACHINES.get(e_machine, f"machine_{e_machine}")
    if e_machine == 22:
        arch = "s390x" if bits == 64 else "s390"
    return {
        "format": "ELF",
        "arch": arch,
        "bits": bits,
        "endianness": endian_name,
        "entry_point": e_entry,
        "type": ELF_TYPES.get(e_type, f"type_{e_type}"),
        "type_id": e_type,
        "machine": e_machine,
        "machine_name": arch,
        "os_abi": OS_ABI.get(data[7], f"ABI_{data[7]}"),
        "abi_version": data[8],
        "flags": e_flags,
        "elf_version": e_version,
        "header_size": e_ehsize,
        "interpreter": interpreter,
        "entropy_limit_bytes": DEFAULT_ENTROPY_BUDGET_BYTES,
        "entropy_limited": entropy_budget.limited,
        "sections": sections,
        "segments": segments,
        "needed": needed,
        "soname": soname,
        "rpath": rpath,
        "runpath": runpath,
        "dynsym": dynsym_out,
        "relocations": {
            "total": reloc_total,
            "by_section": reloc_by_section,
            "by_type": reloc_by_type,
            "entries": reloc_entries,
            "truncated": reloc_truncated,
        },
    }
