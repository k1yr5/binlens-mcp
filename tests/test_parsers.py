"""Parser tests for the pure-Python PE, ELF, and Mach-O implementations."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import ROOT, FixtureTestCase, fixture, fixture_dir  # noqa: E402

from binlens_mcp.errors import BinaryFormatError  # noqa: E402
from binlens_mcp.formats import SUPPORTED_FORMATS, detect_format, parse_binary  # noqa: E402
from binlens_mcp.parsers import parse_elf, parse_macho, parse_pe  # noqa: E402


class PEparserTests(FixtureTestCase):
    def test_pe64_full_parse(self) -> None:
        data = (self.fx / "fixture_pe64.exe").read_bytes()
        self.assertEqual(detect_format(data), "PE")
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "PE")
        self.assertEqual(parsed["arch"], "x86-64")
        self.assertEqual(parsed["bits"], 64)
        self.assertEqual(parsed["endianness"], "little")
        self.assertEqual(parsed["image_base"], 0x140000000)
        self.assertEqual(parsed["entry_point"], 0x140001000)
        self.assertEqual(parsed["entry_point_file_offset"], 0x200)
        self.assertEqual(parsed["subsystem"], "WINDOWS_CUI")
        self.assertEqual(parsed["linker_version"], "14.0")
        self.assertEqual(parsed["timestamp"], 0x65000000)

        self.assertEqual([s["name"] for s in parsed["sections"]], [".text", ".rdata", ".rsrc"])
        text = parsed["sections"][0]
        self.assertEqual(text["raw_offset"], 0x200)
        self.assertEqual(text["raw_size"], 0x200)
        self.assertGreater(text["entropy"], 0)
        self.assertIn("MEM_EXECUTE", text["flags"])
        self.assertEqual(parsed["sections"][1]["raw_offset"], 0x400)
        self.assertEqual(parsed["sections"][2]["raw_offset"], 0x600)
        for sec in parsed["sections"]:
            self.assertGreaterEqual(sec["entropy"], 0.0)
            self.assertLessEqual(sec["entropy"], 8.0)

        dir_names = {d["name"]: d for d in parsed["data_directories"]}
        self.assertEqual(set(dir_names), {"Export", "Import", "Resource"})
        self.assertEqual(dir_names["Import"]["rva"], 0x2000)
        self.assertEqual(dir_names["Export"]["rva"], 0x2064)
        self.assertEqual(dir_names["Resource"]["rva"], 0x3000)

        self.assertEqual(len(parsed["imports"]), 1)
        dll = parsed["imports"][0]
        self.assertEqual(dll["dll"], "KERNEL32.dll")
        self.assertEqual(dll["functions"], [{"name": "ExitProcess", "hint": 0, "ordinal": None}])

        exports = parsed["exports"]
        self.assertTrue(exports["present"])
        self.assertEqual(exports["dll_name"], "fixture.dll")
        self.assertEqual(exports["base_ordinal"], 1)
        self.assertEqual(exports["count"], 1)
        sym = exports["symbols"][0]
        self.assertEqual(sym["name"], "FixtureEntry")
        self.assertEqual(sym["ordinal"], 1)
        self.assertEqual(sym["rva"], 0x1000)
        self.assertEqual(sym["address"], 0x140001000)
        self.assertEqual(sym["file_offset"], 0x200)
        self.assertIsNone(sym["forwarder"])

        resources = parsed["resources"]
        self.assertEqual(resources["count"], 1)
        self.assertEqual(resources["types"], {"RCDATA": 1})
        self.assertEqual(resources["total_size"], len(b"BINLENS_RCDATA_FIXTURE\x00"))
        self.assertEqual(resources["malformed_entries"], 0)

    def test_pe64_variant_has_extra_import(self) -> None:
        parsed = parse_binary((self.fx / "fixture_pe64_variant.exe").read_bytes())
        functions = [f["name"] for f in parsed["imports"][0]["functions"]]
        self.assertEqual(functions, ["ExitProcess", "Sleep"])

    def test_pe32_parse(self) -> None:
        parsed = parse_binary((self.fx / "fixture_pe32.exe").read_bytes())
        self.assertEqual(parsed["format"], "PE")
        self.assertEqual(parsed["arch"], "x86")
        self.assertEqual(parsed["bits"], 32)
        self.assertEqual(parsed["image_base"], 0x400000)
        self.assertEqual(parsed["entry_point"], 0x401000)
        self.assertEqual(parsed["optional_magic"], "0x10b")
        self.assertEqual(parsed["imports"][0]["dll"], "KERNEL32.dll")
        self.assertEqual(parsed["imports"][0]["functions"][0]["name"], "ExitProcess")
        self.assertEqual(parsed["exports"]["symbols"][0]["name"], "FixtureEntry")
        self.assertEqual(parsed["exports"]["symbols"][0]["address"], 0x401000)
        self.assertEqual(parsed["exports"]["symbols"][0]["file_offset"], 0x200)
        self.assertEqual(parsed["resources"]["count"], 1)


class ELFparserTests(FixtureTestCase):
    def test_elf64_full_parse(self) -> None:
        data = (self.fx / "fixture_elf64").read_bytes()
        self.assertEqual(detect_format(data), "ELF")
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "ELF")
        self.assertEqual(parsed["arch"], "x86-64")
        self.assertEqual(parsed["bits"], 64)
        self.assertEqual(parsed["endianness"], "little")
        self.assertEqual(parsed["type"], "EXEC")
        self.assertEqual(parsed["machine"], 62)
        self.assertEqual(parsed["os_abi"], "System V")

        names = [s["name"] for s in parsed["sections"]]
        self.assertEqual(names, ["", ".interp", ".text", ".rodata", ".dynstr", ".dynsym", ".rela.plt", ".dynamic", ".shstrtab"])
        secs = {s["name"]: s for s in parsed["sections"]}
        self.assertEqual(secs[".text"]["type"], "PROGBITS")
        self.assertEqual(secs[".text"]["flags"], ["ALLOC", "EXECINSTR"])
        self.assertEqual(secs[".dynsym"]["type"], "DYNSYM")
        self.assertEqual(secs[".rela.plt"]["type"], "RELA")
        self.assertEqual(secs[".dynamic"]["type"], "DYNAMIC")
        self.assertEqual(secs[".dynsym"]["link"], secs[".dynstr"]["index"])
        self.assertEqual(parsed["entry_point"], secs[".text"]["address"])
        self.assertGreater(secs[".rodata"]["entropy"], 2.0)

        self.assertEqual([s["type"] for s in parsed["segments"]], ["LOAD", "INTERP", "DYNAMIC", "GNU_STACK"])
        load = parsed["segments"][0]
        self.assertEqual(load["filesz"], len(data))
        self.assertEqual(load["vaddr"], 0x400000)
        self.assertEqual(load["flags"], "R-X")
        self.assertEqual(parsed["interpreter"], "/lib64/ld-linux-x86-64.so.2")

        self.assertEqual(parsed["needed"], ["libc.so.6"])
        self.assertEqual(parsed["soname"], "fixture_soname.so")
        self.assertEqual(parsed["rpath"], [])
        self.assertEqual(parsed["runpath"], [])

        ds = parsed["dynsym"]
        self.assertEqual(ds["total"], 4)
        self.assertEqual([s["name"] for s in ds["imports"]], ["puts", "__libc_start_main"])
        self.assertEqual({s["type"] for s in ds["imports"]}, {"FUNC"})
        self.assertEqual({s["bind"] for s in ds["imports"]}, {"GLOBAL"})
        self.assertEqual([s["name"] for s in ds["exports"]], ["fixture_export"])
        exp = ds["exports"][0]
        self.assertEqual(exp["value"], secs[".text"]["address"])
        self.assertEqual(exp["size"], secs[".text"]["size"])
        self.assertEqual(exp["section_index"], secs[".text"]["index"])
        self.assertFalse(ds["imports_truncated"])
        self.assertFalse(ds["exports_truncated"])

        rel = parsed["relocations"]
        self.assertEqual(rel["total"], 2)
        self.assertEqual(rel["by_section"], {".rela.plt": 2})
        self.assertEqual(rel["by_type"], {"R_X86_64_JUMP_SLOT": 2})
        self.assertFalse(rel["truncated"])
        self.assertEqual([e["symbol"] for e in rel["entries"]], ["puts", "__libc_start_main"])
        self.assertEqual([e["offset"] for e in rel["entries"]], [0x403F00, 0x403F08])
        self.assertEqual({e["type"] for e in rel["entries"]}, {"R_X86_64_JUMP_SLOT"})
        self.assertEqual({e["addend"] for e in rel["entries"]}, {0})

    def test_elf32_parse(self) -> None:
        data = (self.fx / "fixture_elf32").read_bytes()
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "ELF")
        self.assertEqual(parsed["arch"], "x86")
        self.assertEqual(parsed["bits"], 32)
        self.assertEqual(parsed["endianness"], "little")
        self.assertEqual(parsed["machine"], 3)
        self.assertEqual(parsed["entry_point"], 0x08048100)
        secs = {s["name"]: s for s in parsed["sections"]}
        self.assertEqual(parsed["entry_point"], secs[".text"]["address"])
        self.assertNotIn(".interp", secs)
        self.assertEqual([s["type"] for s in parsed["segments"]], ["LOAD", "DYNAMIC", "GNU_STACK"])
        self.assertEqual(parsed["needed"], ["libc.so.6"])
        self.assertEqual(parsed["soname"], "fixture32.so")
        self.assertEqual(parsed["interpreter"], None)
        ds = parsed["dynsym"]
        self.assertEqual(ds["total"], 3)
        self.assertEqual([s["name"] for s in ds["imports"]], ["puts"])
        self.assertEqual([s["name"] for s in ds["exports"]], ["fixture_export32"])
        self.assertEqual(ds["exports"][0]["value"], parsed["entry_point"])
        rel = parsed["relocations"]
        self.assertEqual(rel["total"], 1)
        self.assertEqual(rel["by_section"], {".rel.plt": 1})
        self.assertEqual(rel["by_type"], {"R_386_JMP_SLOT": 1})
        self.assertEqual(rel["entries"][0]["symbol"], "puts")
        self.assertEqual(rel["entries"][0]["symbol_index"], 1)

    def test_elf64_big_endian_parse(self) -> None:
        data = (self.fx / "fixture_elf64_be").read_bytes()
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "ELF")
        self.assertEqual(parsed["arch"], "s390x")
        self.assertEqual(parsed["bits"], 64)
        self.assertEqual(parsed["endianness"], "big")
        self.assertEqual(parsed["machine"], 22)
        names = [s["name"] for s in parsed["sections"]]
        self.assertEqual(names, ["", ".text", ".rodata", ".shstrtab"])
        secs = {s["name"]: s for s in parsed["sections"]}
        self.assertEqual(parsed["entry_point"], secs[".text"]["address"])
        self.assertEqual(parsed["segments"][0]["type"], "LOAD")
        self.assertEqual(parsed["segments"][0]["filesz"], len(data))
        self.assertEqual(parsed["needed"], [])
        self.assertEqual(parsed["dynsym"]["total"], 0)
        self.assertEqual(parsed["relocations"]["total"], 0)
        self.assertIn(b"BINLENS_BE_TEXT", data)


class MachOParserTests(FixtureTestCase):
    def test_macho64_full_parse(self) -> None:
        data = (self.fx / "fixture_macho64").read_bytes()
        self.assertEqual(detect_format(data), "Mach-O")
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "Mach-O")
        self.assertEqual(parsed["arch"], "x86-64")
        self.assertEqual(parsed["bits"], 64)
        self.assertEqual(parsed["endianness"], "little")
        self.assertEqual(parsed["file_type"], "EXECUTE")
        self.assertTrue(parsed["pie"])
        self.assertFalse(parsed["universal"])
        self.assertEqual(parsed["slices"], [])
        self.assertEqual(parsed["entry_point"], 0x100000200)
        self.assertEqual(parsed["entry_point_source"], "LC_MAIN")
        self.assertEqual(parsed["entry_point_file_offset"], 0x200)
        self.assertEqual(parsed["ncmds"], 6)
        self.assertEqual(len(parsed["load_commands"]), 6)
        self.assertEqual(
            parsed["load_command_counts"],
            {"LC_SEGMENT_64": 3, "LC_MAIN": 1, "LC_LOAD_DYLIB": 1, "LC_SYMTAB": 1},
        )
        self.assertEqual([s["name"] for s in parsed["segments"]], ["__PAGEZERO", "__TEXT", "__LINKEDIT"])
        text_seg = parsed["segments"][1]
        self.assertEqual(text_seg["vmaddr"], 0x100000000)
        self.assertEqual(text_seg["fileoff"], 0)
        self.assertEqual(parsed["segments"][2]["fileoff"] + parsed["segments"][2]["filesize"], len(data))

        self.assertEqual([s["name"] for s in parsed["sections"]], ["__text", "__cstring"])
        secs = {s["name"]: s for s in parsed["sections"]}
        self.assertEqual(secs["__text"]["segment"], "__TEXT")
        self.assertEqual(secs["__text"]["address"], 0x100000200)
        self.assertEqual(secs["__text"]["offset"], 0x200)
        self.assertEqual(secs["__text"]["size"], 18)
        self.assertEqual(secs["__cstring"]["offset"], 0x218)
        self.assertFalse(secs["__text"]["zerofill"])
        self.assertGreater(secs["__text"]["entropy"], 0)
        self.assertGreater(secs["__cstring"]["entropy"], 2)

        self.assertEqual(parsed["dylibs"], ["/usr/lib/libSystem.B.dylib"])
        self.assertEqual(parsed["dylib_details"][0]["command"], "LC_LOAD_DYLIB")
        self.assertEqual(parsed["dylib_details"][0]["current_version"], "1.0.0")
        self.assertIsNone(parsed["install_name"])

        sy = parsed["symbols"]
        self.assertTrue(sy["present"])
        self.assertEqual(sy["total"], 2)
        self.assertEqual([s["name"] for s in sy["imports"]], ["_printf"])
        self.assertEqual(sy["imports"][0]["type"], "UNDEFINED")
        self.assertTrue(sy["imports"][0]["external"])
        self.assertEqual([s["name"] for s in sy["exports"]], ["_fixture_entry"])
        self.assertEqual(sy["exports"][0]["type"], "SECTION")
        self.assertEqual(sy["exports"][0]["value"], 0x100000200)
        self.assertEqual(sy["exports"][0]["section"], 1)

    def test_macho32_big_endian_parse(self) -> None:
        data = (self.fx / "fixture_macho32_be").read_bytes()
        parsed = parse_binary(data)
        self.assertEqual(parsed["format"], "Mach-O")
        self.assertEqual(parsed["arch"], "PowerPC")
        self.assertEqual(parsed["bits"], 32)
        self.assertEqual(parsed["endianness"], "big")
        self.assertEqual(parsed["file_type"], "EXECUTE")
        self.assertEqual(parsed["entry_point"], 0)
        self.assertEqual(parsed["entry_point_source"], "none")
        self.assertEqual(parsed["load_command_counts"], {"LC_SEGMENT": 1})
        self.assertEqual([s["name"] for s in parsed["segments"]], ["__TEXT"])
        self.assertEqual([s["name"] for s in parsed["sections"]], ["__text"])
        sec = parsed["sections"][0]
        self.assertEqual(sec["offset"], 0xA0)
        self.assertEqual(sec["address"], 0x10A0)
        self.assertEqual(sec["size"], 8)
        self.assertAlmostEqual(sec["entropy"], 2.4056, places=3)  # 8 bytes: 0x00 x3, five distinct other bytes
        self.assertFalse(parsed["symbols"]["present"])
        self.assertEqual(parsed["dylibs"], [])

    def test_macho_fat_universal(self) -> None:
        data = (self.fx / "fixture_macho_fat").read_bytes()
        self.assertEqual(detect_format(data), "Mach-O")
        parsed = parse_binary(data)
        self.assertTrue(parsed["universal"])
        self.assertEqual(parsed["slice_index"], 0)
        self.assertEqual(len(parsed["slices"]), 2)
        self.assertEqual([s["arch"] for s in parsed["slices"]], ["x86-64", "PowerPC"])
        self.assertEqual(parsed["slices"][0]["offset"], 0x1000)
        self.assertEqual(parsed["slices"][0]["size"], 680)
        self.assertEqual(parsed["slices"][1]["offset"], 0x2000)
        self.assertEqual(parsed["slices"][1]["size"], 168)
        # The first slice (x86-64) is parsed in depth; offsets are file-absolute.
        self.assertEqual(parsed["arch"], "x86-64")
        self.assertEqual(parsed["entry_point"], 0x100000200)
        secs = {s["name"]: s for s in parsed["sections"]}
        self.assertEqual(secs["__text"]["offset"], 0x1200)
        self.assertEqual(data[secs["__text"]["offset"] : secs["__text"]["offset"] + 4], bytes.fromhex("554889e5"))
        self.assertEqual(parsed["segments"][1]["fileoff"], 0x1000)
        self.assertEqual(parsed["segments"][2]["fileoff"] + parsed["segments"][2]["filesize"], 0x1000 + 680)


class ParserErrorTests(FixtureTestCase):
    def assertBinaryError(self, data: bytes, code: str) -> BinaryFormatError:
        with self.assertRaises(BinaryFormatError) as ctx:
            parse_binary(data)
        self.assertEqual(ctx.exception.code, code)
        payload = ctx.exception.to_dict()
        self.assertEqual(payload["code"], code)
        self.assertTrue(payload["message"])
        return ctx.exception

    def test_empty_and_garbage(self) -> None:
        self.assertBinaryError(b"", "empty_file")
        self.assertBinaryError((self.fx / "garbage.bin").read_bytes(), "unsupported_format")
        self.assertBinaryError(b"hello world, this is plain text\n" * 10, "unsupported_format")
        exc = self.assertBinaryError((self.fx / "garbage.bin").read_bytes(), "unsupported_format")
        self.assertEqual(exc.details["file_size"], 777)
        self.assertEqual(exc.details["magic_hex"], (self.fx / "garbage.bin").read_bytes()[:16].hex())

    def test_malformed_pe(self) -> None:
        self.assertBinaryError((self.fx / "truncated_mz.bin").read_bytes(), "invalid_pe")
        self.assertBinaryError((self.fx / "bad_pe.bin").read_bytes(), "invalid_pe")
        with self.assertRaises(BinaryFormatError) as ctx:
            parse_pe(b"NOT A PE")
        self.assertEqual(ctx.exception.code, "invalid_pe")

    def test_malformed_elf_and_macho(self) -> None:
        self.assertBinaryError(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 12, "invalid_elf")
        self.assertBinaryError(b"\x7fELF\x09\x01\x01\x00" + b"\x00" * 12, "invalid_elf")
        self.assertBinaryError(b"\xcf\xfa\xed\xfe" + b"\x00" * 10, "invalid_macho")
        self.assertBinaryError(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40, "invalid_macho")  # Java-class-like
        with self.assertRaises(BinaryFormatError) as ctx:
            parse_elf(b"not elf")
        self.assertEqual(ctx.exception.code, "invalid_elf")
        with self.assertRaises(BinaryFormatError) as ctx:
            parse_macho(b"not macho")
        self.assertEqual(ctx.exception.code, "unsupported_format")

    def test_truncations_never_leak_raw_exceptions(self) -> None:
        fixtures = [
            "fixture_pe64.exe", "fixture_pe32.exe", "fixture_elf64", "fixture_elf32",
            "fixture_elf64_be", "fixture_macho64", "fixture_macho32_be", "fixture_macho_fat",
        ]
        for name in fixtures:
            data = (self.fx / name).read_bytes()
            cuts = {0, 1, 2, 4, 8, 16, 28, 40, 52, 64, 100, 200, len(data) // 2, len(data) - 1}
            for cut in sorted(c for c in cuts if 0 <= c <= len(data)):
                try:
                    parsed = parse_binary(data[:cut])
                except BinaryFormatError as exc:
                    self.assertTrue(exc.code)
                else:
                    self.assertIn(parsed["format"], SUPPORTED_FORMATS)

    def test_single_byte_mutations_never_leak_raw_exceptions(self) -> None:
        import random

        fixtures = ["fixture_pe64.exe", "fixture_elf64", "fixture_macho64", "fixture_macho_fat"]
        rng = random.Random(20261225)
        for name in fixtures:
            data = (self.fx / name).read_bytes()
            for _ in range(40):
                mutated = bytearray(data)
                pos = rng.randrange(0, min(len(mutated), 500))
                mutated[pos] ^= rng.randrange(1, 256)
                try:
                    parsed = parse_binary(bytes(mutated))
                except BinaryFormatError as exc:
                    self.assertTrue(exc.code)
                else:
                    self.assertIn(parsed["format"], SUPPORTED_FORMATS)


if __name__ == "__main__":
    unittest.main()
