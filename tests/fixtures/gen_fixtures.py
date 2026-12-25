#!/usr/bin/env python3
"""Synthesize self-contained binary fixtures for binlens-mcp tests and demos.

No external samples or compilers are needed: every fixture is assembled byte by
byte with the stdlib, so the test-suite runs identically on Windows, macOS, and
Linux.

Run directly to write fixtures (default: tests/fixtures/generated/)::

    python tests/fixtures/gen_fixtures.py --out tests/fixtures/generated
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path
from typing import Any


def _align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _string_table(strings: list[str]) -> tuple[bytes, dict[str, int]]:
    buf = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for text in strings:
        offsets[text] = len(buf)
        buf.extend(text.encode("utf-8") + b"\x00")
    return bytes(buf), offsets


def _put(buf: bytearray, data: bytes, align: int = 1) -> int:
    pad = (-len(buf)) % align
    if pad:
        buf.extend(b"\x00" * pad)
    off = len(buf)
    buf.extend(data)
    return off


# ---------------------------------------------------------------------------
# PE fixtures
# ---------------------------------------------------------------------------


def build_pe(bits: int = 64, variant: bool = False) -> bytes:
    """Build a valid PE32+ (64-bit) or PE32 (32-bit) executable.

    Contains three sections (.text, .rdata, .rsrc), one imported DLL with one
    import (two in the variant), one export, and one RCDATA resource.
    """

    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    pe64 = bits == 64
    image_base = 0x140000000 if pe64 else 0x400000
    file_align = 0x200
    section_align = 0x1000
    text_rva, rdata_rva, rsrc_rva = 0x1000, 0x2000, 0x3000
    thunk_size = 8 if pe64 else 4

    # ---- .text ----
    if pe64:
        code = bytes.fromhex("4831c0c3") + b"BINLENS_TEXT_FIXTURE_64\x00"
    else:
        code = bytes.fromhex("31c0c3") + b"BINLENS_TEXT_FIXTURE_32\x00"

    # ---- .rdata: imports, exports, IOCs ----
    rdata = bytearray()
    imports = [("ExitProcess", 0)]
    if variant:
        imports.append(("Sleep", 0))
    imp_off = _put(rdata, b"\x00" * (2 * 20), 4)  # one descriptor + null terminator
    ilt_off = _put(rdata, b"\x00" * (thunk_size * (len(imports) + 1)), thunk_size)
    iat_off = _put(rdata, b"\x00" * (thunk_size * (len(imports) + 1)), thunk_size)
    hint_offsets = []
    for func_name, hint in imports:
        hint_offsets.append(_put(rdata, struct.pack("<H", hint) + func_name.encode("ascii") + b"\x00", 2))
    dll_name_off = _put(rdata, b"KERNEL32.dll\x00")
    for i, hint_off in enumerate(hint_offsets):
        value = rdata_rva + hint_off
        if pe64:
            struct.pack_into("<Q", rdata, ilt_off + i * 8, value)
            struct.pack_into("<Q", rdata, iat_off + i * 8, value)
        else:
            struct.pack_into("<I", rdata, ilt_off + i * 4, value)
            struct.pack_into("<I", rdata, iat_off + i * 4, value)
    rdata[imp_off : imp_off + 20] = struct.pack(
        "<IIIII", rdata_rva + ilt_off, 0, 0, rdata_rva + dll_name_off, rdata_rva + iat_off
    )

    # Export directory: one named export, ordinal 1, RVA text_rva.
    exp_off = _put(rdata, b"\x00" * 40, 4)
    eat_off = _put(rdata, struct.pack("<I", text_rva), 4)
    names_off = _put(rdata, b"\x00" * 4, 4)
    ords_off = _put(rdata, struct.pack("<H", 0), 2)
    exp_dll_off = _put(rdata, b"fixture.dll\x00")
    exp_fn_off = _put(rdata, b"FixtureEntry\x00")
    struct.pack_into("<I", rdata, names_off, rdata_rva + exp_fn_off)
    export_size = len(rdata) - exp_off
    rdata[exp_off : exp_off + 40] = struct.pack(
        "<IIHHIIIIIII",
        0,
        0,
        0,
        0,
        rdata_rva + exp_dll_off,
        1,
        1,
        1,
        rdata_rva + eat_off,
        rdata_rva + names_off,
        rdata_rva + ords_off,
    )
    _put(
        rdata,
        b"\x00https://fixture.example.com/binlens-pe\x00contact@fixture.example.com\x00203.0.113.9\x00",
        1,
    )
    rdata_bytes = bytes(rdata)
    rdata_raw_size = _align(len(rdata_bytes), file_align)

    # ---- .rsrc: one RT_RCDATA resource ----
    payload = b"BINLENS_RCDATA_FIXTURE\x00"
    root_dir = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 10, 0x80000000 | 24)
    level2_dir = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000000 | 48)
    level3_dir = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 0x409, 72)
    rsrc = bytearray(root_dir + level2_dir + level3_dir)
    rsrc.extend(struct.pack("<IIII", rsrc_rva + 88, len(payload), 0, 0))
    rsrc.extend(payload)
    rsrc_bytes = bytes(rsrc)
    rsrc_raw_size = _align(len(rsrc_bytes), file_align)

    # ---- headers ----
    text_raw_size = _align(len(code), file_align)
    text_raw_off = 0x200
    rdata_raw_off = text_raw_off + text_raw_size
    rsrc_raw_off = rdata_raw_off + rdata_raw_size
    size_of_image = _align(rsrc_rva + max(len(rsrc_bytes), 1), section_align)
    if size_of_image <= rsrc_rva:
        size_of_image = rsrc_rva + section_align

    opt_size = 240 if pe64 else 224
    num_sections = 3
    headers_size = 0x80 + 4 + 20 + opt_size + num_sections * 40
    if headers_size > 0x200:
        raise AssertionError("PE headers unexpectedly exceed 0x200 bytes")

    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 0 * 8, rdata_rva + exp_off, export_size)
    struct.pack_into("<II", dirs, 1 * 8, rdata_rva + imp_off, 40)
    struct.pack_into("<II", dirs, 2 * 8, rsrc_rva, len(rsrc_bytes))

    if pe64:
        opt = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B, 14, 0,
            text_raw_size, rdata_raw_size + rsrc_raw_size, 0,
            text_rva, text_rva, image_base, section_align, file_align,
            6, 0, 0, 0, 6, 0,
            0, size_of_image, 0x200, 0,
            3, 0x8160,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
    else:
        opt = struct.pack(
            "<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "H" * 2 + "I" * 4 + "I" * 2,
            0x10B, 14, 0,
            text_raw_size, rdata_raw_size + rsrc_raw_size, 0,
            text_rva, text_rva, rdata_rva, image_base, section_align, file_align,
            6, 0, 0, 0, 6, 0,
            0, size_of_image, 0x200, 0,
            3, 0x8140,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
    opt += bytes(dirs)
    if len(opt) != opt_size:
        raise AssertionError(f"optional header size mismatch: {len(opt)} != {opt_size}")

    coff = struct.pack(
        "<HHIIIHH",
        0x8664 if pe64 else 0x14C,
        num_sections,
        0x65000000,
        0,
        0,
        opt_size,
        0x0022 if pe64 else 0x0102,
    )

    def section_header(name: bytes, vsize: int, vaddr: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
        return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00"), vsize, vaddr, raw_size, raw_ptr, 0, 0, 0, 0, chars)

    section_headers = b"".join(
        [
            section_header(b".text", len(code), text_rva, text_raw_size, text_raw_off, 0x60000020),
            section_header(b".rdata", len(rdata_bytes), rdata_rva, rdata_raw_size, rdata_raw_off, 0x40000040),
            section_header(b".rsrc", len(rsrc_bytes), rsrc_rva, rsrc_raw_size, rsrc_raw_off, 0x40000040),
        ]
    )

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    stub = (
        b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
        b"This program cannot be run in DOS mode.\r\r\n$"
    ).ljust(0x40, b"\x00")
    header = bytes(dos) + stub + b"PE\x00\x00" + coff + opt + section_headers
    header = header.ljust(0x200, b"\x00")

    image = bytearray(header)
    image.extend(code.ljust(text_raw_size, b"\x00"))
    image.extend(rdata_bytes.ljust(rdata_raw_size, b"\x00"))
    image.extend(rsrc_bytes.ljust(rsrc_raw_size, b"\x00"))
    return bytes(image)


# ---------------------------------------------------------------------------
# ELF fixtures
# ---------------------------------------------------------------------------


def build_elf64() -> bytes:
    """ELF64 little-endian x86-64 ET_EXEC with .interp, .text, .rodata,
    .dynstr, .dynsym (2 imports, 1 export), .rela.plt, .dynamic, .shstrtab."""

    base = 0x400000
    page = 0x1000
    interp = b"/lib64/ld-linux-x86-64.so.2\x00"
    code = bytes.fromhex("f30f1efa554889e5e8000000005dc3") + b"\x90" * 2  # 16 bytes
    rodata = (
        b"fixture.example.com\x00"
        b"https://fixture.example.com/api/v1?q=binlens\x00"
        b"http://198.51.100.23:8080/beacon\x00"
        b"admin@fixture.example.com\x00"
        b"HKCU\\Software\\BinLensFixture\\Run\x00"
        b"C:\\Users\\Public\\binlens_fixture.log\x00"
        b"/usr/bin/curl -s http://fixture.example.com/x\x00"
        b"version=1.2.3\x00"
    )
    dynstr, dyn_off = _string_table(["puts", "__libc_start_main", "fixture_export", "libc.so.6", "fixture_soname.so"])
    sec_names = [".interp", ".text", ".rodata", ".dynstr", ".dynsym", ".rela.plt", ".dynamic", ".shstrtab"]
    shstr, shstr_name_off = _string_table(sec_names)

    sizes = {
        ".interp": len(interp),
        ".text": len(code),
        ".rodata": len(rodata),
        ".dynstr": len(dynstr),
        ".dynsym": 4 * 24,
        ".rela.plt": 2 * 24,
        ".dynamic": 6 * 16,
        ".shstrtab": len(shstr),
    }
    aligns = {".text": 16, ".rodata": 8, ".dynsym": 8, ".rela.plt": 8, ".dynamic": 8}
    offsets: dict[str, int] = {}
    cur = 0x200
    for name in sec_names:
        cur = _align(cur, aligns.get(name, 1))
        offsets[name] = cur
        cur += sizes[name]
    shoff = _align(cur, 8)
    final_size = shoff + 9 * 64

    # Section contents whose bytes depend on offsets.
    def sym(name_off: int, info: int, shndx: int, value: int, size: int) -> bytes:
        return struct.pack("<IBBHQQ", name_off, info, 0, shndx, value, size)

    text_index = 2  # null, .interp, .text, ...
    dynsym = (
        b"\x00" * 24
        + sym(dyn_off["puts"], 0x12, 0, 0, 0)
        + sym(dyn_off["__libc_start_main"], 0x12, 0, 0, 0)
        + sym(dyn_off["fixture_export"], 0x12, text_index, base + offsets[".text"], len(code))
    )
    rela = (
        struct.pack("<QQq", base + 0x3F00, (1 << 32) | 7, 0)  # R_X86_64_JUMP_SLOT -> puts
        + struct.pack("<QQq", base + 0x3F08, (2 << 32) | 7, 0)  # R_X86_64_JUMP_SLOT -> __libc_start_main
    )
    dynamic = b"".join(
        [
            struct.pack("<qQ", 1, dyn_off["libc.so.6"]),  # DT_NEEDED
            struct.pack("<qQ", 14, dyn_off["fixture_soname.so"]),  # DT_SONAME
            struct.pack("<qQ", 5, base + offsets[".dynstr"]),  # DT_STRTAB
            struct.pack("<qQ", 6, base + offsets[".dynsym"]),  # DT_SYMTAB
            struct.pack("<qQ", 10, len(dynstr)),  # DT_STRSZ
            struct.pack("<qQ", 0, 0),  # DT_NULL
        ]
    )
    contents = {
        ".interp": interp,
        ".text": code,
        ".rodata": rodata,
        ".dynstr": dynstr,
        ".dynsym": dynsym,
        ".rela.plt": rela,
        ".dynamic": dynamic,
        ".shstrtab": shstr,
    }

    image = bytearray(final_size)
    for name, content in contents.items():
        if len(content) != sizes[name]:
            raise AssertionError(f"size mismatch for {name}")
        image[offsets[name] : offsets[name] + len(content)] = content

    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, base + offsets[".text"], 64, shoff, 0, 64, 56, 4, 64, 9, 8,
    )
    phdrs = b"".join(
        [
            struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, final_size, final_size, page),
            struct.pack(
                "<IIQQQQQQ", 3, 4, offsets[".interp"], base + offsets[".interp"], base + offsets[".interp"],
                len(interp), len(interp), 1,
            ),
            struct.pack(
                "<IIQQQQQQ", 2, 6, offsets[".dynamic"], base + offsets[".dynamic"], base + offsets[".dynamic"],
                len(dynamic), len(dynamic), 8,
            ),
            struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16),  # PT_GNU_STACK
        ]
    )
    if len(phdrs) != 4 * 56:
        raise AssertionError("ELF64 program header table has the wrong size")
    image[0:64] = ehdr
    image[64 : 64 + len(phdrs)] = phdrs

    def shdr(name: str, stype: int, flags: int, addr: int, off: int, size: int, link: int = 0, info: int = 0, align: int = 1, entsize: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", shstr_name_off[name], stype, flags, addr, off, size, link, info, align, entsize)

    section_headers = [
        b"\x00" * 64,
        shdr(".interp", 1, 0x2, base + offsets[".interp"], offsets[".interp"], len(interp), align=1),
        shdr(".text", 1, 0x6, base + offsets[".text"], offsets[".text"], len(code), align=16),
        shdr(".rodata", 1, 0x2, base + offsets[".rodata"], offsets[".rodata"], len(rodata), align=8),
        shdr(".dynstr", 3, 0x2, base + offsets[".dynstr"], offsets[".dynstr"], len(dynstr), align=1),
        shdr(".dynsym", 11, 0x2, base + offsets[".dynsym"], offsets[".dynsym"], len(dynsym), link=4, info=1, align=8, entsize=24),
        shdr(".rela.plt", 4, 0x2, base + offsets[".rela.plt"], offsets[".rela.plt"], len(rela), link=5, info=0, align=8, entsize=24),
        shdr(".dynamic", 6, 0x3, base + offsets[".dynamic"], offsets[".dynamic"], len(dynamic), link=4, align=8, entsize=16),
        shdr(".shstrtab", 3, 0x0, 0, offsets[".shstrtab"], len(shstr), align=1),
    ]
    for i, sh in enumerate(section_headers):
        image[shoff + i * 64 : shoff + (i + 1) * 64] = sh
    return bytes(image)


def build_elf32() -> bytes:
    """ELF32 little-endian i386 ET_EXEC with dynamic symbols and .rel.plt."""

    base = 0x08048000
    page = 0x1000
    code = bytes.fromhex("5589e5e8000000005dc3") + b"\x90" * 2  # 12 bytes
    rodata = b"fixture32.example.com\x00http://198.51.100.7/elf32\x00"
    dynstr, dyn_off = _string_table(["puts", "fixture_export32", "libc.so.6", "fixture32.so"])
    sec_names = [".text", ".rodata", ".dynstr", ".dynsym", ".rel.plt", ".dynamic", ".shstrtab"]
    shstr, name_off = _string_table(sec_names)

    sizes = {".text": len(code), ".rodata": len(rodata), ".dynstr": len(dynstr), ".dynsym": 3 * 16, ".rel.plt": 8, ".dynamic": 3 * 8, ".shstrtab": len(shstr)}
    aligns = {".text": 16, ".rodata": 4, ".dynsym": 4, ".rel.plt": 4, ".dynamic": 4}
    offsets: dict[str, int] = {}
    cur = 0x100
    for name in sec_names:
        cur = _align(cur, aligns.get(name, 1))
        offsets[name] = cur
        cur += sizes[name]
    shoff = _align(cur, 4)
    final_size = shoff + 8 * 40

    dynsym = (
        b"\x00" * 16
        + struct.pack("<IIIBBH", dyn_off["puts"], 0, 0, 0x12, 0, 0)
        + struct.pack("<IIIBBH", dyn_off["fixture_export32"], base + offsets[".text"], len(code), 0x12, 0, 1)
    )
    rel = struct.pack("<II", base + 0x4B00, (1 << 8) | 7)  # R_386_JMP_SLOT -> puts
    dynamic = (
        struct.pack("<iI", 1, dyn_off["libc.so.6"])
        + struct.pack("<iI", 14, dyn_off["fixture32.so"])
        + struct.pack("<iI", 0, 0)
    )
    contents = {".text": code, ".rodata": rodata, ".dynstr": dynstr, ".dynsym": dynsym, ".rel.plt": rel, ".dynamic": dynamic, ".shstrtab": shstr}
    image = bytearray(final_size)
    for name, content in contents.items():
        image[offsets[name] : offsets[name] + len(content)] = content

    e_ident = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
    image[0:52] = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident, 2, 3, 1, base + offsets[".text"], 52, shoff, 0, 52, 32, 3, 40, 8, 7,
    )
    phdrs = b"".join(
        [
            struct.pack("<IIIIIIII", 1, 0, base, base, final_size, final_size, 5, page),
            struct.pack("<IIIIIIII", 2, offsets[".dynamic"], base + offsets[".dynamic"], base + offsets[".dynamic"], len(dynamic), len(dynamic), 6, 4),
            struct.pack("<IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 6, 16),
        ]
    )
    image[52 : 52 + len(phdrs)] = phdrs

    def shdr(name: str, stype: int, flags: int, addr: int, off: int, size: int, link: int = 0, info: int = 0, align: int = 1, entsize: int = 0) -> bytes:
        return struct.pack("<IIIIIIIIII", name_off[name], stype, flags, addr, off, size, link, info, align, entsize)

    headers = [
        b"\x00" * 40,
        shdr(".text", 1, 0x6, base + offsets[".text"], offsets[".text"], len(code), align=16),
        shdr(".rodata", 1, 0x2, base + offsets[".rodata"], offsets[".rodata"], len(rodata), align=4),
        shdr(".dynstr", 3, 0x2, base + offsets[".dynstr"], offsets[".dynstr"], len(dynstr), align=1),
        shdr(".dynsym", 11, 0x2, base + offsets[".dynsym"], offsets[".dynsym"], len(dynsym), link=3, info=1, align=4, entsize=16),
        shdr(".rel.plt", 9, 0x2, base + offsets[".rel.plt"], offsets[".rel.plt"], len(rel), link=4, info=0, align=4, entsize=8),
        shdr(".dynamic", 6, 0x3, base + offsets[".dynamic"], offsets[".dynamic"], len(dynamic), link=3, align=4, entsize=8),
        shdr(".shstrtab", 3, 0x0, 0, offsets[".shstrtab"], len(shstr), align=1),
    ]
    for i, sh in enumerate(headers):
        image[shoff + i * 40 : shoff + (i + 1) * 40] = sh
    return bytes(image)


def build_elf64_be() -> bytes:
    """ELF64 big-endian s390x ET_EXEC with .text, .rodata and .shstrtab."""

    endian = ">"
    base = 0x10000
    code = bytes.fromhex("07fe0700") + b"BINLENS_BE_TEXT\x00"
    rodata = b"big-endian-elf-fixture\x00"
    sec_names = [".text", ".rodata", ".shstrtab"]
    shstr, name_off = _string_table(sec_names)
    cur = 0x100
    offsets: dict[str, int] = {}
    for name, content in ((".text", code), (".rodata", rodata), (".shstrtab", shstr)):
        cur = _align(cur, 8)
        offsets[name] = cur
        cur += len(content)
    shoff = _align(cur, 8)
    final_size = shoff + 4 * 64
    image = bytearray(final_size)
    image[offsets[".text"] : offsets[".text"] + len(code)] = code
    image[offsets[".rodata"] : offsets[".rodata"] + len(rodata)] = rodata
    image[offsets[".shstrtab"] : offsets[".shstrtab"] + len(shstr)] = shstr

    e_ident = b"\x7fELF\x02\x02\x01\x00" + b"\x00" * 8
    image[0:64] = struct.pack(
        endian + "16sHHIQQQIHHHHHH",
        e_ident, 2, 22, 1, base + offsets[".text"], 64, shoff, 0, 64, 56, 1, 64, 4, 3,
    )
    image[64:120] = struct.pack(endian + "IIQQQQQQ", 1, 5, 0, base, base, final_size, final_size, 0x1000)

    def shdr(name: str, stype: int, flags: int, addr: int, off: int, size: int, align: int) -> bytes:
        return struct.pack(endian + "IIQQQQIIQQ", name_off[name], stype, flags, addr, off, size, 0, 0, align, 0)

    headers = [
        b"\x00" * 64,
        shdr(".text", 1, 0x6, base + offsets[".text"], offsets[".text"], len(code), 8),
        shdr(".rodata", 1, 0x2, base + offsets[".rodata"], offsets[".rodata"], len(rodata), 8),
        shdr(".shstrtab", 3, 0x0, 0, offsets[".shstrtab"], len(shstr), 1),
    ]
    for i, sh in enumerate(headers):
        image[shoff + i * 64 : shoff + (i + 1) * 64] = sh
    return bytes(image)


# ---------------------------------------------------------------------------
# Mach-O fixtures
# ---------------------------------------------------------------------------


def build_macho64() -> bytes:
    """Mach-O 64-bit little-endian x86-64 executable with __PAGEZERO, __TEXT,
    __LINKEDIT, LC_MAIN, LC_LOAD_DYLIB, and LC_SYMTAB (1 import, 1 export)."""

    endian = "<"
    page = 0x1000
    vm_base = 0x100000000
    code = bytes.fromhex("554889e5488d3d00000000e8000000005dc3")  # 17 bytes
    cstring = (
        b"https://fixture.example.com/macho\x00"
        b"http://198.51.100.55/macho\x00"
        b"admin@fixture.example.com\x00"
    )
    dylib_name = "/usr/lib/libSystem.B.dylib"
    dylib_cmd_size = _align(24 + len(dylib_name) + 1, 8)

    sizeofcmds = 72 + (72 + 2 * 80) + 72 + 24 + dylib_cmd_size + 24
    ncmds = 6
    text_off = _align(32 + sizeofcmds, 16)
    cstring_off = _align(text_off + len(code), 8)
    text_end = cstring_off + len(cstring)
    linkedit_off = _align(text_end, 8)
    strtab = bytearray(b"\x00")
    str_printf = len(strtab)
    strtab.extend(b"_printf\x00")
    str_fixture = len(strtab)
    strtab.extend(b"_fixture_entry\x00")
    nsyms = 2
    symtab_size = nsyms * 16
    linkedit_size = symtab_size + len(strtab)
    file_size = linkedit_off + linkedit_size
    text_vmsize = _align(text_end, page)
    linkedit_vmaddr = vm_base + text_vmsize
    linkedit_vmsize = _align(linkedit_size, page)

    def lc_segment64(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int, maxprot: int, initprot: int, nsects: int, flags: int = 0) -> bytes:
        return struct.pack(
            "<II16sQQQQiiII", 0x19, 72 + nsects * 80, name.ljust(16, b"\x00"), vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags
        )

    def section64(sect: bytes, seg: bytes, addr: int, size: int, offset: int, align: int, flags: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII", sect.ljust(16, b"\x00"), seg.ljust(16, b"\x00"), addr, size, offset, align, 0, 0, flags, 0, 0, 0
        )

    commands = bytearray()
    commands.extend(lc_segment64(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0, 0))
    commands.extend(lc_segment64(b"__TEXT", vm_base, text_vmsize, 0, text_end, 5, 5, 2))
    commands.extend(section64(b"__text", b"__TEXT", vm_base + text_off, len(code), text_off, 4, 0x80000400))
    commands.extend(section64(b"__cstring", b"__TEXT", vm_base + cstring_off, len(cstring), cstring_off, 0, 0x2))
    commands.extend(lc_segment64(b"__LINKEDIT", linkedit_vmaddr, linkedit_vmsize, linkedit_off, linkedit_size, 1, 1, 0))
    commands.extend(struct.pack("<IIQQ", 0x80000028, 24, text_off, 0))  # LC_MAIN
    dylib_cmd = struct.pack("<IIIIII", 0xC, dylib_cmd_size, 24, 2, 0x00010000, 0x00010000)
    dylib_cmd += dylib_name.encode("ascii") + b"\x00"
    commands.extend(dylib_cmd.ljust(dylib_cmd_size, b"\x00"))
    commands.extend(struct.pack("<IIIIII", 0x2, 24, linkedit_off, nsyms, linkedit_off + symtab_size, len(strtab)))  # LC_SYMTAB
    if len(commands) != sizeofcmds:
        raise AssertionError(f"Mach-O sizeofcmds mismatch: {len(commands)} != {sizeofcmds}")
    if 32 + sizeofcmds > text_off:
        raise AssertionError("Mach-O load commands overlap __text")

    symtab = (
        struct.pack("<IBBHQ", str_printf, 0x01, 0, 0, 0)  # N_UNDF | N_EXT -> import
        + struct.pack("<IBBHQ", str_fixture, 0x0F, 1, 0, vm_base + text_off)  # N_SECT | N_EXT -> export
    )
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, ncmds, sizeofcmds, 0x00200085, 0
    )
    image = bytearray(file_size)
    image[0:32] = header
    image[32 : 32 + len(commands)] = commands
    image[text_off : text_off + len(code)] = code
    image[cstring_off : cstring_off + len(cstring)] = cstring
    image[linkedit_off : linkedit_off + symtab_size] = symtab
    image[linkedit_off + symtab_size : linkedit_off + linkedit_size] = strtab
    return bytes(image)


def build_macho32_be() -> bytes:
    """Mach-O 32-bit big-endian PowerPC object with one __TEXT/__text section."""

    endian = ">"
    code = bytes.fromhex("386000004e800020")  # li r3,0; blr
    cmd_size = 56 + 68
    sizeofcmds = cmd_size
    text_off = _align(28 + sizeofcmds, 16)
    file_size = text_off + len(code)
    cmd = struct.pack(
        endian + "II16sIIIIIIII",
        0x1, cmd_size, b"__TEXT".ljust(16, b"\x00"),
        0x1000, 0x1000, 0, file_size, 7, 5, 1, 0,
    )
    section = struct.pack(
        endian + "16s16sIIIIIIIII",
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        0x1000 + text_off, len(code), text_off, 2, 0, 0, 0x80000400, 0, 0,
    )
    header = struct.pack(endian + "IIIIIII", 0xFEEDFACE, 18, 0, 2, 1, sizeofcmds, 0)
    image = bytearray(file_size)
    image[0:28] = header
    image[28 : 28 + cmd_size] = cmd + section
    image[text_off : text_off + len(code)] = code
    return bytes(image)


def build_macho_fat() -> bytes:
    """Universal (fat) Mach-O containing an x86-64 slice and a PowerPC slice."""

    slices = [
        (0x01000007, 3, build_macho64()),
        (18, 0, build_macho32_be()),
    ]
    table_end = 8 + 20 * len(slices)
    cursor = _align(table_end, 0x1000)
    entries = []
    placed: list[tuple[int, bytes]] = []
    for cputype, cpusubtype, blob in slices:
        cursor = _align(cursor, 0x1000)
        entries.append(struct.pack(">IIIII", cputype, cpusubtype, cursor, len(blob), 12))
        placed.append((cursor, blob))
        cursor += len(blob)
    header = struct.pack(">II", 0xCAFEBABE, len(slices)) + b"".join(entries)
    image = bytearray(cursor)
    image[0 : len(header)] = header
    for offset, blob in placed:
        image[offset : offset + len(blob)] = blob
    return bytes(image)


# ---------------------------------------------------------------------------
# Misc fixtures
# ---------------------------------------------------------------------------


def build_iocs() -> bytes:
    ascii_strings = [
        "BINLENS_IOC_FIXTURE",
        "GET https://malware.example.org/gate.php?id=42 HTTP/1.1",
        "callback=http://198.51.100.23:8080/beacon",
        "ftp://203.0.113.7/drop.bin",
        "198.51.100.23",
        "203.0.113.7",
        "999.1.2.3 is not an IPv4 address",
        "c2.example.net",
        "admin@fixture.example.com",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc",
        "C:\\Users\\Public\\dropper.exe",
        "\\\\fileserver\\share\\payload.dll",
        "/usr/local/bin/beacon",
        "/etc/cron.d/persistence",
        "KERNEL32.dll",
        "config.json",
        "readme.txt",
        "document.pdf",
    ]
    wide_strings = [
        "https://wide.example.net/beacon",
        "203.0.113.99",
        "wide-user@example.net",
        "HKLM\\Software\\WideFixture",
        "D:\\Temp\\wide_payload.exe",
        "wide.example.net",
        "NOT_A_DOMAIN.dll",
    ]
    blob = bytearray(b"\x90\x90\x90\x90BINLENS-IOC-BLOB\x00")
    for text in ascii_strings:
        blob.extend(text.encode("ascii") + b"\x00")
    blob.extend(b"\x00\x90\x90\x00")
    for text in wide_strings:
        blob.extend(text.encode("utf-16-le") + b"\x00\x00")
    blob.extend(b"\x00\xff\xfe\x90")
    return bytes(blob)


def build_garbage() -> bytes:
    return bytes((i * 73 + 41) % 256 for i in range(777))


def build_truncated_mz() -> bytes:
    return b"MZ" + b"\x00" * 62


def build_bad_pe() -> bytes:
    # MZ header pointing at 0x40, but no PE signature there.
    data = bytearray(256)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x80] = b"NOT_A_PE_SIGNATURE" * 3 + b"\x00" * 13
    return bytes(data)


def build_all() -> dict[str, bytes]:
    return {
        "fixture_pe64.exe": build_pe(64, variant=False),
        "fixture_pe64_variant.exe": build_pe(64, variant=True),
        "fixture_pe32.exe": build_pe(32, variant=False),
        "fixture_elf64": build_elf64(),
        "fixture_elf32": build_elf32(),
        "fixture_elf64_be": build_elf64_be(),
        "fixture_macho64": build_macho64(),
        "fixture_macho32_be": build_macho32_be(),
        "fixture_macho_fat": build_macho_fat(),
        "iocs.bin": build_iocs(),
        "garbage.bin": build_garbage(),
        "truncated_mz.bin": build_truncated_mz(),
        "bad_pe.bin": build_bad_pe(),
    }


def generate_all(out_dir: str | Path) -> dict[str, Path]:
    """Write every fixture into *out_dir* and return a name -> path mapping."""

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for name, data in build_all().items():
        path = out / name
        path.write_bytes(data)
        paths[name] = path
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthesize PE/ELF/Mach-O fixtures for binlens-mcp.")
    parser.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent / "generated"),
        help="Output directory (default: tests/fixtures/generated).",
    )
    args = parser.parse_args(argv)
    paths = generate_all(args.out)
    for name, path in paths.items():
        print(f"{name:28s} {path.stat().st_size:6d} bytes  {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
