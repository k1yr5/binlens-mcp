"""Analysis tool tests: triage, strings, imports, entropy, hexdump, IOC, diff, disasm, YARA-lite."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import FixtureTestCase  # noqa: E402

from binlens_mcp import analysis  # noqa: E402
from binlens_mcp.analysis import (  # noqa: E402
    diff_binaries,
    disasm,
    entropy_map,
    extract_strings,
    get_imports,
    hexdump,
    ioc_extract,
    triage,
)
from binlens_mcp.errors import BinaryFormatError, CapstoneMissingError, FileAccessError, InvalidArgument  # noqa: E402
from binlens_mcp.util import entropy  # noqa: E402
from binlens_mcp.yara_lite import scan_yara_lite  # noqa: E402


class TriageTests(FixtureTestCase):
    def test_triage_pe64(self) -> None:
        path = self.path("fixture_pe64.exe")
        data = Path(path).read_bytes()
        result = triage(path)
        self.assertEqual(result["path"], path)
        self.assertEqual(result["format"], "PE")
        self.assertEqual(result["arch"], "x86-64")
        self.assertEqual(result["bits"], 64)
        self.assertEqual(result["endianness"], "little")
        self.assertEqual(result["entry_point"], 0x140001000)
        self.assertEqual(result["entry_point_hex"], "0x140001000")
        self.assertEqual(result["file_size"], 2048)
        self.assertEqual(result["hashes"]["md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(result["hashes"]["sha1"], hashlib.sha1(data).hexdigest())
        self.assertEqual(result["hashes"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["imphash_lite"], hashlib.md5(b"kernel32.exitprocess").hexdigest())
        self.assertEqual(result["import_token_count"], 1)
        self.assertEqual(result["subsystem"], "WINDOWS_CUI")
        self.assertEqual(result["image_base"], 0x140000000)
        self.assertEqual(result["imports_summary"], {"dll_count": 1, "import_count": 1, "export_count": 1, "resource_count": 1})
        self.assertEqual(len(result["sections"]), 3)
        for sec in result["sections"]:
            self.assertIn("entropy", sec)
            self.assertGreaterEqual(sec["entropy"], 0.0)
        self.assertAlmostEqual(result["overall_entropy"], round(entropy(data), 4), places=4)
        self.assertFalse(result["likely_packed"])
        self.assertEqual(result["high_entropy_sections"], [])
        # JSON-serialisable end to end.
        json.dumps(result)

        variant = triage(self.path("fixture_pe64_variant.exe"))
        self.assertEqual(
            variant["imphash_lite"], hashlib.md5(b"kernel32.exitprocess,kernel32.sleep").hexdigest()
        )
        self.assertNotEqual(variant["hashes"]["sha256"], result["hashes"]["sha256"])

    def test_triage_elf_and_macho(self) -> None:
        elf = triage(self.path("fixture_elf64"))
        self.assertEqual(elf["format"], "ELF")
        self.assertEqual(elf["arch"], "x86-64")
        self.assertEqual(elf["bits"], 64)
        self.assertEqual(elf["type"], "EXEC")
        self.assertEqual(elf["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(elf["needed"], ["libc.so.6"])
        self.assertEqual(elf["soname"], "fixture_soname.so")
        self.assertEqual(len(elf["sections"]), 9)
        self.assertEqual(len(elf["segments"]), 4)
        self.assertEqual(
            elf["imports_summary"],
            {"needed_count": 1, "dynsym_import_count": 2, "dynsym_export_count": 1, "relocation_count": 2},
        )
        self.assertEqual(
            elf["imphash_lite"],
            hashlib.md5(b"lib:libc.so.6,sym:puts,sym:__libc_start_main").hexdigest(),
        )

        elf32 = triage(self.path("fixture_elf32"))
        self.assertEqual((elf32["format"], elf32["arch"], elf32["bits"]), ("ELF", "x86", 32))
        self.assertEqual(elf32["needed"], ["libc.so.6"])

        elf_be = triage(self.path("fixture_elf64_be"))
        self.assertEqual((elf_be["format"], elf_be["arch"], elf_be["endianness"]), ("ELF", "s390x", "big"))

        macho = triage(self.path("fixture_macho64"))
        self.assertEqual(macho["format"], "Mach-O")
        self.assertEqual(macho["arch"], "x86-64")
        self.assertEqual(macho["file_type"], "EXECUTE")
        self.assertTrue(macho["pie"])
        self.assertFalse(macho["universal"])
        self.assertEqual(macho["dylibs"], ["/usr/lib/libSystem.B.dylib"])
        self.assertEqual(len(macho["load_commands"]), 6)
        self.assertEqual(
            macho["imports_summary"],
            {"dylib_count": 1, "import_count": 1, "export_count": 1, "symbol_count": 2},
        )
        self.assertEqual(
            macho["imphash_lite"],
            hashlib.md5(b"lib:/usr/lib/libsystem.b.dylib,sym:_printf").hexdigest(),
        )
        self.assertEqual([s["name"] for s in macho["sections"]], ["__text", "__cstring"])

        fat = triage(self.path("fixture_macho_fat"))
        self.assertTrue(fat["universal"])
        self.assertEqual([s["arch"] for s in fat["slices"]], ["x86-64", "PowerPC"])
        self.assertEqual(fat["arch"], "x86-64")

    def test_triage_errors(self) -> None:
        with self.assertRaises(BinaryFormatError) as ctx:
            triage(self.path("garbage.bin"))
        self.assertEqual(ctx.exception.code, "unsupported_format")
        with self.assertRaises(BinaryFormatError) as ctx:
            triage(self.path("truncated_mz.bin"))
        self.assertEqual(ctx.exception.code, "invalid_pe")
        with self.assertRaises(FileAccessError) as ctx:
            triage(self.path("does-not-exist.bin"))
        self.assertEqual(ctx.exception.code, "file_not_found")
        with self.assertRaises(FileAccessError) as ctx:
            triage(str(self.fx))
        self.assertEqual(ctx.exception.code, "not_a_file")
        with self.assertRaises(InvalidArgument):
            triage(123)
        with self.assertRaises(InvalidArgument):
            triage("")
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            with self.assertRaises(BinaryFormatError) as ctx:
                triage(str(empty))
            self.assertEqual(ctx.exception.code, "empty_file")
        # A pathlib.Path is accepted wherever a path string is accepted.
        self.assertEqual(triage(self.fx / "fixture_pe64.exe")["format"], "PE")


class StringsTests(FixtureTestCase):
    def test_strings_encodings_and_offsets(self) -> None:
        iocs = self.path("iocs.bin")
        data = Path(iocs).read_bytes()

        result = extract_strings(iocs, min_len=4, encoding="both")
        self.assertFalse(result["truncated"])
        self.assertEqual(result["count"], len(result["strings"]))
        offsets = [s["offset"] for s in result["strings"]]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual({s["encoding"] for s in result["strings"]}, {"ascii", "utf16le"})
        values = {s["value"] for s in result["strings"]}
        self.assertIn("BINLENS_IOC_FIXTURE", values)
        self.assertIn("wide.example.net", values)
        self.assertIn("https://wide.example.net/beacon", values)
        for item in result["strings"]:
            raw = item["value"].encode("utf-16-le" if item["encoding"] == "utf16le" else "ascii")
            self.assertEqual(data[item["offset"] : item["offset"] + len(raw)], raw)
            self.assertEqual(item["offset_hex"], hex(item["offset"]))

        # UTF-16LE-only scan finds the wide strings and real byte offsets.
        wide = extract_strings(iocs, min_len=6, encoding="utf16le")
        self.assertEqual({s["encoding"] for s in wide["strings"]}, {"utf16le"})
        wide_values = {s["value"] for s in wide["strings"]}
        self.assertIn("wide-user@example.net", wide_values)
        self.assertIn("D:\\Temp\\wide_payload.exe", wide_values)
        self.assertNotIn("BINLENS_IOC_FIXTURE", wide_values)
        for item in wide["strings"]:
            raw = item["value"].encode("utf-16-le")
            self.assertEqual(data[item["offset"] : item["offset"] + len(raw)], raw)

        # ASCII-only scan does not emit UTF-16LE runs.
        ascii_only = extract_strings(iocs, min_len=4, encoding="ascii")
        self.assertEqual({s["encoding"] for s in ascii_only["strings"]}, {"ascii"})
        ascii_values = {s["value"] for s in ascii_only["strings"]}
        self.assertIn("BINLENS_IOC_FIXTURE", ascii_values)
        self.assertNotIn("wide.example.net", ascii_values)

    def test_strings_min_len_and_filter(self) -> None:
        pe = self.path("fixture_pe64.exe")
        all_ascii = extract_strings(pe, min_len=4, encoding="ascii")
        values = {s["value"] for s in all_ascii["strings"]}
        self.assertIn("BINLENS_TEXT_FIXTURE_64", values)
        self.assertIn("KERNEL32.dll", values)
        self.assertIn("FixtureEntry", values)
        for item in all_ascii["strings"]:
            self.assertGreaterEqual(len(item["value"]), 4)
            self.assertEqual(item["length"], len(item["value"]))

        long_only = extract_strings(pe, min_len=12, encoding="ascii")
        long_values = {s["value"] for s in long_only["strings"]}
        self.assertTrue({"BINLENS_TEXT_FIXTURE_64", "KERNEL32.dll", "FixtureEntry", "BINLENS_RCDATA_FIXTURE"} <= long_values)
        self.assertNotIn("ExitProcess", long_values)  # 11 characters
        for item in long_only["strings"]:
            self.assertGreaterEqual(len(item["value"]), 12)

        filtered = extract_strings(pe, min_len=5, encoding="ascii", filter=r"Fixture|KERNEL")
        self.assertEqual({s["value"] for s in filtered["strings"]}, {"FixtureEntry", "KERNEL32.dll"})
        self.assertEqual(filtered["filter"], r"Fixture|KERNEL")

        regex = extract_strings(pe, min_len=4, encoding="ascii", filter=r"^BINLENS_TEXT")
        self.assertEqual([s["value"] for s in regex["strings"]], ["BINLENS_TEXT_FIXTURE_64"])

    def test_strings_errors_and_limits(self) -> None:
        pe = self.path("fixture_pe64.exe")
        with self.assertRaises(InvalidArgument) as ctx:
            extract_strings(pe, filter="[")
        self.assertEqual(ctx.exception.code, "invalid_argument")
        with self.assertRaises(InvalidArgument):
            extract_strings(pe, encoding="latin1")
        with self.assertRaises(InvalidArgument):
            extract_strings(pe, min_len=0)
        with self.assertRaises(InvalidArgument):
            extract_strings(pe, min_len=True)
        with self.assertRaises(FileAccessError):
            extract_strings(self.path("missing.bin"))

        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            result = extract_strings(str(empty))
            self.assertEqual(result["count"], 0)
            self.assertEqual(result["strings"], [])

            many = Path(tmp) / "many.bin"
            many.write_bytes(b"\x00".join(f"s{i:04d}".encode() for i in range(5001)))
            capped = extract_strings(str(many), min_len=5, encoding="ascii")
            self.assertTrue(capped["truncated"])
            self.assertEqual(capped["count"], 5000)
            self.assertEqual(capped["strings"][0]["value"], "s0000")


class ImportsTests(FixtureTestCase):
    def test_imports_pe(self) -> None:
        result = get_imports(self.path("fixture_pe64.exe"))
        self.assertEqual(result["format"], "PE")
        self.assertEqual(result["dll_count"], 1)
        self.assertEqual(result["import_count"], 1)
        self.assertEqual(result["imports"][0]["dll"], "KERNEL32.dll")
        self.assertEqual(result["imports"][0]["functions"][0]["name"], "ExitProcess")
        self.assertEqual(result["export_count"], 1)
        self.assertEqual(result["exports"]["symbols"][0]["name"], "FixtureEntry")
        self.assertEqual(result["resources"]["types"], {"RCDATA": 1})
        self.assertEqual(result["import_fingerprint_tokens"], ["kernel32.exitprocess"])
        self.assertEqual(result["imphash_lite"], hashlib.md5(b"kernel32.exitprocess").hexdigest())
        json.dumps(result)

        variant = get_imports(self.path("fixture_pe64_variant.exe"))
        self.assertEqual([f["name"] for f in variant["imports"][0]["functions"]], ["ExitProcess", "Sleep"])
        self.assertEqual(variant["import_count"], 2)

    def test_imports_elf(self) -> None:
        result = get_imports(self.path("fixture_elf64"))
        self.assertEqual(result["format"], "ELF")
        self.assertEqual(result["needed"], ["libc.so.6"])
        self.assertEqual(result["soname"], "fixture_soname.so")
        self.assertEqual(result["imports"][0]["name"], "puts")
        self.assertEqual([s["name"] for s in result["imports"]], ["puts", "__libc_start_main"])
        self.assertEqual([s["name"] for s in result["exports"]], ["fixture_export"])
        self.assertEqual(result["dynsym"], {"total": 4, "import_count": 2, "export_count": 1})
        self.assertEqual(result["relocations"]["total"], 2)
        self.assertEqual(result["relocations"]["by_type"], {"R_X86_64_JUMP_SLOT": 2})
        self.assertEqual(result["relocations"]["entries"][0]["symbol"], "puts")
        self.assertEqual(result["import_fingerprint_tokens"], ["lib:libc.so.6", "sym:puts", "sym:__libc_start_main"])

        result32 = get_imports(self.path("fixture_elf32"))
        self.assertEqual(result32["needed"], ["libc.so.6"])
        self.assertEqual(result32["soname"], "fixture32.so")
        self.assertEqual([s["name"] for s in result32["imports"]], ["puts"])
        self.assertEqual([s["name"] for s in result32["exports"]], ["fixture_export32"])
        self.assertEqual(result32["relocations"]["by_section"], {".rel.plt": 1})

    def test_imports_macho(self) -> None:
        result = get_imports(self.path("fixture_macho64"))
        self.assertEqual(result["format"], "Mach-O")
        self.assertEqual(result["dylibs"], ["/usr/lib/libSystem.B.dylib"])
        self.assertEqual([s["name"] for s in result["imports"]], ["_printf"])
        self.assertEqual([s["name"] for s in result["exports"]], ["_fixture_entry"])
        self.assertEqual(result["symbols"], {"present": True, "total": 2, "import_count": 1, "export_count": 1})
        self.assertEqual(result["import_fingerprint_tokens"], ["lib:/usr/lib/libsystem.b.dylib", "sym:_printf"])
        self.assertFalse(result["imports_truncated"])

        fat = get_imports(self.path("fixture_macho_fat"))
        self.assertEqual(fat["format"], "Mach-O")
        self.assertEqual(fat["dylibs"], ["/usr/lib/libSystem.B.dylib"])


class EntropyMapTests(FixtureTestCase):
    def test_entropy_map_blocks_and_peaks(self) -> None:
        path = self.path("fixture_pe64.exe")
        data = Path(path).read_bytes()
        result = entropy_map(path, block_size=512)
        self.assertEqual(result["file_size"], len(data))
        self.assertEqual(result["block_size"], 512)
        self.assertEqual(result["total_blocks"], 4)
        self.assertEqual(result["returned_blocks"], 4)
        self.assertFalse(result["blocks_truncated"])
        self.assertEqual([b["offset"] for b in result["blocks"]], [0, 512, 1024, 1536])
        self.assertEqual([b["size"] for b in result["blocks"]], [512, 512, 512, 512])
        for block in result["blocks"]:
            expected = round(entropy(data[block["offset"] : block["offset"] + block["size"]]), 4)
            self.assertAlmostEqual(block["entropy"], expected, places=4)
        entropies = [p["entropy"] for p in result["top_peaks"]]
        self.assertEqual(entropies, sorted(entropies, reverse=True))
        self.assertEqual(result["top_peaks"][0]["entropy"], result["max_entropy"])
        self.assertEqual(len(result["top_peaks"]), 4)
        self.assertAlmostEqual(result["overall_entropy"], round(entropy(data), 4), places=4)
        self.assertAlmostEqual(result["mean_entropy"], round(sum(b["entropy"] for b in result["blocks"]) / 4, 4), places=4)
        self.assertEqual(result["high_entropy_blocks"], 0)
        self.assertFalse(result["packing_suspected"])
        for peak in result["top_peaks"]:
            self.assertEqual(peak["offset_hex"], hex(peak["offset"]))
        json.dumps(result)

    def test_entropy_map_irregular_blocks_and_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            data = bytes((i * 17 + 3) % 256 for i in range(1000))
            path.write_bytes(data)
            result = entropy_map(str(path), 300)
            self.assertEqual([b["size"] for b in result["blocks"]], [300, 300, 300, 100])
            self.assertEqual([b["offset"] for b in result["blocks"]], [0, 300, 600, 900])
            self.assertEqual(result["total_blocks"], 4)
            default = entropy_map(str(path))
            self.assertEqual(default["block_size"], 4096)
            self.assertEqual(default["total_blocks"], 1)
            self.assertEqual(default["blocks"][0]["size"], 1000)
            minimum_block = entropy_map(str(path), 64)
            self.assertEqual(minimum_block["block_size"], 64)
            self.assertEqual(minimum_block["total_blocks"], 16)
            self.assertEqual(minimum_block["returned_blocks"], 16)
            self.assertEqual(minimum_block["blocks"][-1]["size"], 40)
            self.assertGreaterEqual(minimum_block["max_entropy"], 0.0)
            for bad_size in (1, 63):
                with self.assertRaises(InvalidArgument):
                    entropy_map(str(path), bad_size)

    def test_entropy_map_high_entropy_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random.bin"
            data = b"".join(hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(160))
            path.write_bytes(data)  # 5120 bytes
            result = entropy_map(str(path), 512)
            self.assertEqual(result["total_blocks"], 10)
            self.assertGreater(result["mean_entropy"], 7.2)
            self.assertTrue(result["packing_suspected"])
            self.assertEqual(result["high_entropy_blocks"], 10)
            self.assertGreater(result["top_peaks"][0]["entropy"], 7.2)
            self.assertEqual(result["top_peaks"][0]["size"], 512)

            with mock.patch.object(analysis, "MAX_ENTROPY_BLOCKS", 2):
                capped = entropy_map(str(path), 512)
            self.assertEqual(capped["total_blocks"], 10)
            self.assertEqual(capped["returned_blocks"], 2)
            self.assertTrue(capped["blocks_truncated"])
            self.assertEqual(len(capped["blocks"]), 2)
            self.assertEqual(len(capped["top_peaks"]), 8)
            # Peaks and statistics still cover all ten blocks.
            self.assertEqual(capped["high_entropy_blocks"], 10)
            self.assertAlmostEqual(capped["mean_entropy"], result["mean_entropy"], places=4)

    def test_entropy_map_errors(self) -> None:
        pe = self.path("fixture_pe64.exe")
        for bad in (0, 1, 63, -5, "512", True, 1_048_577):
            with self.assertRaises(InvalidArgument):
                entropy_map(pe, bad)
        with self.assertRaises(FileAccessError):
            entropy_map(self.path("missing.bin"))
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            with self.assertRaises(BinaryFormatError) as ctx:
                entropy_map(str(empty))
            self.assertEqual(ctx.exception.code, "empty_file")


class HexdumpTests(FixtureTestCase):
    def test_hexdump_basic_and_clamping(self) -> None:
        path = self.path("fixture_pe64.exe")
        data = Path(path).read_bytes()
        result = hexdump(path, offset=0, length=16)
        self.assertEqual(result["file_size"], 2048)
        self.assertEqual(result["length"], 16)
        self.assertFalse(result["truncated"])
        self.assertEqual(len(result["lines"]), 1)
        line = result["lines"][0]
        self.assertEqual(line["offset"], 0)
        self.assertEqual(line["offset_hex"], "0x0")
        self.assertEqual(line["hex"], "4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00")
        self.assertEqual(line["ascii"], "MZ..............")

        default = hexdump(path)
        self.assertEqual(default["length"], 256)
        self.assertEqual(len(default["lines"]), 16)
        self.assertEqual(default["lines"][0]["ascii"], "MZ..............")
        self.assertEqual(default["lines"][15]["offset"], 240)

        at_text = hexdump(path, offset=0x200, length=32)
        self.assertEqual(at_text["lines"][0]["offset"], 0x200)
        self.assertEqual(at_text["lines"][0]["offset_hex"], "0x200")
        self.assertEqual(at_text["lines"][0]["hex"], "48 31 c0 c3 42 49 4e 4c 45 4e 53 5f 54 45 58 54")
        self.assertEqual(at_text["lines"][0]["ascii"], "H1..BINLENS_TEXT")
        self.assertEqual(at_text["lines"][1]["ascii"], "_FIXTURE_64.....")
        self.assertEqual(at_text["lines"][1]["hex"].split()[:4], [f"{b:02x}" for b in data[0x210:0x214]])

        unaligned = hexdump(path, offset=0x201, length=10)
        self.assertEqual(unaligned["length"], 10)
        self.assertTrue(unaligned["lines"][0]["hex"].startswith("31 c0 c3 42"))
        self.assertEqual(unaligned["lines"][0]["offset"], 0x201)

        clamped = hexdump(path, offset=2040, length=100)
        self.assertEqual(clamped["length"], 8)
        self.assertTrue(clamped["truncated"])
        self.assertEqual(len(clamped["lines"]), 1)
        self.assertEqual(clamped["lines"][0]["offset"], 2040)

        dump_garbage = hexdump(self.path("garbage.bin"), offset=0, length=4)
        self.assertEqual(dump_garbage["length"], 4)
        self.assertEqual(len(dump_garbage["lines"]), 1)

    def test_hexdump_errors(self) -> None:
        pe = self.path("fixture_pe64.exe")
        with self.assertRaises(InvalidArgument) as ctx:
            hexdump(pe, offset=2048, length=16)
        self.assertEqual(ctx.exception.code, "offset_out_of_range")
        with self.assertRaises(InvalidArgument):
            hexdump(pe, offset=-1)
        with self.assertRaises(InvalidArgument):
            hexdump(pe, offset=True)
        with self.assertRaises(InvalidArgument):
            hexdump(pe, length=0)
        with self.assertRaises(InvalidArgument):
            hexdump(pe, length=65537)
        with self.assertRaises(InvalidArgument):
            hexdump(pe, offset="0x200")
        with self.assertRaises(FileAccessError):
            hexdump(self.path("missing.bin"))
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            with self.assertRaises(BinaryFormatError) as ctx:
                hexdump(str(empty))
            self.assertEqual(ctx.exception.code, "empty_file")


class IOCTests(FixtureTestCase):
    def test_ioc_extract_elf64_exact(self) -> None:
        result = ioc_extract(self.path("fixture_elf64"))
        self.assertEqual(result["urls"], [
            "http://198.51.100.23:8080/beacon",
            "http://fixture.example.com/x",
            "https://fixture.example.com/api/v1?q=binlens",
        ])
        self.assertEqual(result["ipv4"], ["198.51.100.23"])
        self.assertEqual(result["domains"], ["fixture.example.com"])
        self.assertEqual(result["registry_keys"], ["HKCU\\Software\\BinLensFixture\\Run"])
        self.assertEqual(result["emails"], ["admin@fixture.example.com"])
        self.assertEqual(set(result["file_paths"]), {
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/bin/curl",
            "C:\\Users\\Public\\binlens_fixture.log",
        })
        self.assertEqual(result["counts"], {
            "urls": 3, "ipv4": 1, "domains": 1, "registry_keys": 1, "emails": 1, "file_paths": 3,
        })
        self.assertEqual(result["total_unique"], 10)
        self.assertTrue(all(result[k] == sorted(result[k]) for k in ("urls", "domains", "registry_keys", "emails", "file_paths")))
        json.dumps(result)

    def test_ioc_extract_ascii_and_wide(self) -> None:
        result = ioc_extract(self.path("iocs.bin"))
        self.assertEqual(set(result["urls"]), {
            "ftp://203.0.113.7/drop.bin",
            "http://198.51.100.23:8080/beacon",
            "https://malware.example.org/gate.php?id=42",
            "https://wide.example.net/beacon",
        })
        self.assertEqual(result["ipv4"], ["198.51.100.23", "203.0.113.7", "203.0.113.99"])
        self.assertEqual(set(result["domains"]), {
            "c2.example.net", "example.net", "fixture.example.com", "malware.example.org", "wide.example.net",
        })
        self.assertEqual(set(result["registry_keys"]), {
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc",
            "HKLM\\Software\\WideFixture",
        })
        self.assertEqual(set(result["emails"]), {"admin@fixture.example.com", "wide-user@example.net"})
        self.assertEqual(set(result["file_paths"]), {
            "/etc/cron.d/persistence",
            "/usr/local/bin/beacon",
            "C:\\Users\\Public\\dropper.exe",
            "D:\\Temp\\wide_payload.exe",
            "\\\\fileserver\\share\\payload.dll",
        })
        # False-positive guards: URL paths, local filenames, invalid octets, DLL names.
        for bogus in ("gate.php", "drop.bin", "KERNEL32.dll", "config.json", "readme.txt", "document.pdf", "NOT_A_DOMAIN.dll"):
            self.assertNotIn(bogus.lower(), result["domains"])
            self.assertNotIn(bogus.lower(), {d.lower() for d in result["domains"]})
        self.assertNotIn("999.1.2.3", result["ipv4"])
        self.assertNotIn("not-an-ip", result["ipv4"])
        # The UTF-16LE strings really contributed.
        self.assertIn("203.0.113.99", result["ipv4"])
        self.assertIn("wide-user@example.net", result["emails"])
        self.assertIn("D:\\Temp\\wide_payload.exe", result["file_paths"])
        self.assertEqual(result["counts"], {k: len(result[k]) for k in result["counts"]})
        self.assertEqual(result["total_unique"], sum(result["counts"].values()))
        self.assertEqual(result["total_unique"], 22)

    def test_ioc_extract_pe_and_edge_cases(self) -> None:
        pe = ioc_extract(self.path("fixture_pe64.exe"))
        self.assertEqual(pe["urls"], ["https://fixture.example.com/binlens-pe"])
        self.assertEqual(pe["ipv4"], ["203.0.113.9"])
        self.assertEqual(pe["domains"], ["fixture.example.com"])
        self.assertEqual(pe["emails"], ["contact@fixture.example.com"])
        self.assertEqual(pe["registry_keys"], [])
        self.assertEqual(pe["file_paths"], [])

        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            result = ioc_extract(str(empty))
            self.assertEqual(result["total_unique"], 0)
            for key in ("urls", "ipv4", "domains", "registry_keys", "emails", "file_paths"):
                self.assertEqual(result[key], [])
            self.assertEqual(result["counts"], {k: 0 for k in result["counts"]})

        garbage = ioc_extract(self.path("garbage.bin"))
        self.assertEqual(garbage["total_unique"], sum(len(garbage[k]) for k in ("urls", "ipv4", "domains", "registry_keys", "emails", "file_paths")))
        self.assertEqual(garbage["total_unique"], 0)


class DiffTests(FixtureTestCase):
    def test_diff_identical(self) -> None:
        pe = self.path("fixture_pe64.exe")
        result = diff_binaries(pe, pe)
        self.assertTrue(result["identical"])
        self.assertEqual(result["similarity"], 1.0)
        self.assertEqual(result["verdict"], "identical")
        self.assertEqual(result["header"]["score"], 1.0)
        self.assertEqual(result["sections"]["score"], 1.0)
        self.assertEqual(result["imports"]["score"], 1.0)
        self.assertTrue(all(f["match"] for f in result["header"]["fields"]))
        self.assertTrue(result["imports"]["imphash_lite_match"])
        self.assertEqual(result["overall_similarity"], result["similarity"])
        self.assertEqual(result["header_similarity"], 1.0)
        self.assertEqual(result["section_similarity"], 1.0)
        self.assertEqual(result["import_similarity"], 1.0)
        json.dumps(result)

        elf = diff_binaries(self.path("fixture_elf64"), self.path("fixture_elf64"))
        self.assertTrue(elf["identical"])
        self.assertEqual(elf["similarity"], 1.0)
        self.assertEqual(elf["verdict"], "identical")

    def test_diff_variant_and_cross_format(self) -> None:
        result = diff_binaries(self.path("fixture_pe64.exe"), self.path("fixture_pe64_variant.exe"))
        self.assertFalse(result["identical"])
        self.assertEqual(result["similarity"], 0.825)
        self.assertEqual(result["verdict"], "similar")
        self.assertEqual(result["header"]["score"], 1.0)
        self.assertEqual(result["header"]["matches"], 5)
        self.assertEqual(result["sections"]["score"], 1.0)
        self.assertEqual(result["sections"]["common"], [".rdata", ".rsrc", ".text"])
        self.assertEqual(result["sections"]["only_a"], [])
        self.assertEqual(result["sections"]["only_b"], [])
        self.assertEqual(result["imports"]["score"], 0.5)
        self.assertEqual(result["imports"]["common"], ["kernel32.exitprocess"])
        self.assertEqual(result["imports"]["only_a"], [])
        self.assertEqual(result["imports"]["only_b"], ["kernel32.sleep"])
        self.assertFalse(result["imports"]["imphash_lite_match"])
        self.assertEqual(len(result["sections"]["matched"]), 3)
        self.assertEqual(result["a"]["format"], "PE")
        self.assertEqual(result["b"]["format"], "PE")

        cross = diff_binaries(self.path("fixture_pe64.exe"), self.path("fixture_elf64"))
        self.assertFalse(cross["identical"])
        self.assertLess(cross["similarity"], 0.55)
        self.assertEqual(cross["verdict"], "different")
        fields = {f["field"]: f for f in cross["header"]["fields"]}
        self.assertEqual(set(fields), {"format", "arch", "bits", "endianness", "entry_point"})
        self.assertFalse(fields["format"]["match"])
        self.assertTrue(fields["arch"]["match"])
        self.assertTrue(fields["bits"]["match"])
        self.assertFalse(fields["entry_point"]["match"])
        self.assertNotIn(".rsrc", cross["sections"]["common"])
        self.assertIn(".text", cross["sections"]["common"])

    def test_diff_errors(self) -> None:
        with self.assertRaises(FileAccessError):
            diff_binaries(self.path("fixture_pe64.exe"), self.path("missing.bin"))
        with self.assertRaises(BinaryFormatError):
            diff_binaries(self.path("fixture_pe64.exe"), self.path("garbage.bin"))
        with self.assertRaises(InvalidArgument):
            diff_binaries(None, self.path("fixture_pe64.exe"))


class DisasmTests(FixtureTestCase):
    def test_capstone_missing_is_structured(self) -> None:
        pe = self.path("fixture_pe64.exe")
        with mock.patch.dict(sys.modules, {"capstone": None}):
            with self.assertRaises(CapstoneMissingError) as ctx:
                disasm(pe, "FixtureEntry", 4)
        err = ctx.exception
        self.assertEqual(err.code, "capstone_missing")
        self.assertEqual(err.to_dict()["code"], "capstone_missing")
        self.assertIn("pip install capstone", err.message)
        self.assertEqual(err.details["install"], "pip install capstone")
        self.assertIn("binlens-mcp[disasm]", err.details["install_extra"])
        target = err.details["resolved_target"]
        self.assertEqual(target["file_offset"], 0x200)
        self.assertEqual(target["file_offset_hex"], "0x200")
        self.assertEqual(target["virtual_address"], 0x140001000)
        self.assertEqual(target["kind"], "symbol")
        self.assertEqual(target["symbol"], "FixtureEntry")
        json.dumps(err.to_dict())

        with mock.patch.dict(sys.modules, {"capstone": None}):
            with self.assertRaises(CapstoneMissingError) as ctx:
                disasm(self.path("fixture_elf64"), "fixture_export", 4)
            self.assertEqual(ctx.exception.details["resolved_target"]["file_offset"], 0x220)
            with self.assertRaises(CapstoneMissingError) as ctx:
                disasm(self.path("fixture_macho_fat"), "_fixture_entry", 2)
            self.assertEqual(ctx.exception.details["resolved_target"]["file_offset"], 0x1200)
            self.assertEqual(ctx.exception.details["resolved_target"]["virtual_address"], 0x100000200)

    def test_target_resolution_errors_before_capstone(self) -> None:
        pe = self.path("fixture_pe64.exe")
        with mock.patch.dict(sys.modules, {"capstone": None}):
            with self.assertRaises(InvalidArgument) as ctx:
                disasm(pe, "no_such_symbol", 4)
            self.assertEqual(ctx.exception.code, "symbol_not_found")
            self.assertIn("FixtureEntry", ctx.exception.details["available_exports"])

            with self.assertRaises(InvalidArgument) as ctx:
                disasm(pe, 999999, 4)
            self.assertEqual(ctx.exception.code, "offset_out_of_range")

            with self.assertRaises(InvalidArgument) as ctx:
                disasm(pe, -1, 4)
            self.assertEqual(ctx.exception.code, "offset_out_of_range")

            with self.assertRaises(InvalidArgument) as ctx:
                disasm(pe, "vaddr:0x10", 4)
            self.assertEqual(ctx.exception.code, "unmapped_address")

            with self.assertRaises(InvalidArgument) as ctx:
                disasm(pe, "vaddr:notanumber", 4)
            self.assertEqual(ctx.exception.code, "invalid_argument")

            with self.assertRaises(InvalidArgument):
                disasm(pe, "0x200", 0)
            with self.assertRaises(InvalidArgument):
                disasm(pe, "0x200", 257)
            with self.assertRaises(InvalidArgument):
                disasm(pe, True, 4)
            with self.assertRaises(InvalidArgument):
                disasm(pe, "", 4)

            with self.assertRaises(InvalidArgument) as ctx:
                disasm(self.path("fixture_macho32_be"), "entry", 4)
            self.assertEqual(ctx.exception.code, "entry_point_not_available")

            with self.assertRaises(FileAccessError):
                disasm(self.path("missing.bin"))
            with self.assertRaises(BinaryFormatError):
                disasm(self.path("garbage.bin"))

    def test_disasm_success_with_fake_capstone(self) -> None:
        pe = self.path("fixture_pe64.exe")
        data = Path(pe).read_bytes()

        class FakeInsn:
            def __init__(self, address: int, raw: bytes, mnemonic: str, op_str: str):
                self.address = address
                self.bytes = raw
                self.mnemonic = mnemonic
                self.op_str = op_str

        class FakeCs:
            last_init: tuple[int, int] | None = None
            last_disasm: tuple[bytes, int] | None = None

            def __init__(self, arch: int, mode: int):
                FakeCs.last_init = (arch, mode)
                self.arch = arch
                self.mode = mode

            def disasm(self, code: bytes, address: int):
                FakeCs.last_disasm = (bytes(code), address)
                yield FakeInsn(address, bytes(code[:3]), "xor", "rax, rax")
                yield FakeInsn(address + 3, bytes(code[3:4]), "ret", "")

        fake_capstone = types.SimpleNamespace(
            CS_ARCH_X86=1, CS_ARCH_ARM64=2, CS_ARCH_PPC=3,
            CS_MODE_64=10, CS_MODE_32=20, CS_MODE_ARM=30, CS_MODE_BIG_ENDIAN=0x40000000,
            Cs=FakeCs, __version__="fake-1.0",
        )
        with mock.patch.dict(sys.modules, {"capstone": fake_capstone}):
            result = disasm(pe, "FixtureEntry", 1)
            self.assertEqual(FakeCs.last_init, (1, 10))
            self.assertEqual(FakeCs.last_disasm[0], data[0x200:0x210])
            self.assertEqual(FakeCs.last_disasm[1], 0x140001000)
            self.assertEqual(result["format"], "PE")
            self.assertEqual(result["arch"], "x86-64")
            self.assertEqual(result["capstone_version"], "fake-1.0")
            self.assertEqual(result["count_requested"], 1)
            self.assertEqual(result["count"], 1)
            self.assertEqual(result["bytes_available"], 16)
            self.assertEqual(len(result["instructions"]), 1)
            insn = result["instructions"][0]
            self.assertEqual(insn["address"], 0x140001000)
            self.assertEqual(insn["address_hex"], "0x140001000")
            self.assertEqual(insn["bytes"], "4831c0")
            self.assertEqual(insn["mnemonic"], "xor")
            self.assertEqual(insn["op_str"], "rax, rax")
            self.assertEqual(insn["text"], "xor rax, rax")
            self.assertEqual(result["target"]["file_offset"], 0x200)

            # PE32 -> 32-bit mode; vaddr: prefix converts VA to file offset.
            result32 = disasm(self.path("fixture_pe32.exe"), "vaddr:0x401000", 2)
            self.assertEqual(FakeCs.last_init, (1, 20))
            self.assertEqual(result32["target"]["kind"], "virtual_address")
            self.assertEqual(result32["target"]["file_offset"], 0x200)
            self.assertEqual(result32["target"]["virtual_address"], 0x401000)

            # Mach-O fat: symbol resolution maps to the slice's file-absolute offset.
            fat = disasm(self.path("fixture_macho_fat"), "_fixture_entry", 2)
            self.assertEqual(fat["target"]["file_offset"], 0x1200)
            self.assertEqual(fat["target"]["virtual_address"], 0x100000200)
            self.assertEqual(FakeCs.last_disasm[1], 0x100000200)

            # Big-endian PowerPC picks the big-endian mode bit.
            ppc = disasm(self.path("fixture_macho32_be"), "0xa0", 2)
            self.assertEqual(FakeCs.last_init, (3, 20 | 0x40000000))
            self.assertEqual(ppc["target"]["kind"], "file_offset")
            self.assertEqual(ppc["target"]["file_offset"], 0xA0)
            self.assertEqual(ppc["target"]["virtual_address"], 0x10A0)
            json.dumps(result)

    def test_disasm_with_real_capstone_when_installed(self) -> None:
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("optional capstone package is not installed")
        pe = disasm(self.path("fixture_pe64.exe"), "FixtureEntry", 4)
        self.assertGreaterEqual(pe["count"], 2)
        self.assertEqual(pe["instructions"][0]["text"], "xor rax, rax")
        self.assertEqual(pe["instructions"][1]["mnemonic"], "ret")
        elf = disasm(self.path("fixture_elf64"), "fixture_export", 8)
        self.assertGreaterEqual(elf["count"], 4)
        self.assertEqual(elf["target"]["file_offset"], 0x220)
        self.assertEqual(elf["instructions"][0]["mnemonic"], "endbr64")
        macho = disasm(self.path("fixture_macho64"), "entry", 4)
        self.assertEqual(macho["instructions"][0]["mnemonic"], "push")
        self.assertEqual(macho["target"]["virtual_address"], 0x100000200)


class YaraLiteTests(FixtureTestCase):
    def scan_temp(self, data: bytes, rules):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(data)
            return scan_yara_lite(str(path), rules)

    def test_dsl_rules_and_offsets(self) -> None:
        pe = self.path("fixture_pe64.exe")
        data = Path(pe).read_bytes()
        source = r'''
        // comment line
        rule PE_Things : fixture pe {
          meta:
            author = "binlens"
            score = 5
            active = true
          strings:
            $a = "FixtureEntry" ascii
            $b = "this string is absent" nocase
            $c = /Exit[A-Za-z]+/
          condition:
            any of them
        }
        /* block
           comment */
        rule Both_Needed {
          strings:
            $k = "KERNEL32" nocase
            $no = "not here"
          condition:
            $k and not $no
        }
        rule All_Fail { strings: $x = "absolutely_absent" condition: all of them }
        '''
        result = scan_yara_lite(pe, source)
        self.assertEqual(result["rule_count"], 3)
        self.assertEqual(result["matched_rule_count"], 2)
        self.assertEqual(result["total_hits"], 3)
        rules = {r["name"]: r for r in result["rules"]}

        things = rules["PE_Things"]
        self.assertTrue(things["matched"])
        self.assertEqual(things["tags"], ["fixture", "pe"])
        self.assertEqual(things["meta"], {"author": "binlens", "score": 5, "active": True})
        self.assertEqual(things["matched_string_ids"], ["$a", "$c"])
        self.assertEqual(things["hit_count"], 2)
        self.assertFalse(things["truncated"])
        hits = {h["string_id"]: h for h in things["hits"]}
        self.assertEqual(data[hits["$a"]["offset"] : hits["$a"]["offset"] + 12], b"FixtureEntry")
        self.assertEqual(hits["$a"]["matched"], "FixtureEntry")
        self.assertEqual(hits["$a"]["encoding"], "ascii")
        self.assertEqual(hits["$a"]["length"], 12)
        self.assertEqual(hits["$a"]["offset_hex"], hex(hits["$a"]["offset"]))
        self.assertEqual(hits["$c"]["matched"], "ExitProcess")
        self.assertEqual(hits["$c"]["encoding"], "regex")
        self.assertEqual(data[hits["$c"]["offset"] : hits["$c"]["offset"] + 11], b"ExitProcess")
        # Hits are sorted by offset.
        self.assertEqual([h["offset"] for h in things["hits"]], sorted(h["offset"] for h in things["hits"]))

        both = rules["Both_Needed"]
        self.assertTrue(both["matched"])
        self.assertEqual(both["matched_string_ids"], ["$k"])
        self.assertEqual(both["hits"][0]["matched"], "KERNEL32")  # original case preserved

        all_fail = rules["All_Fail"]
        self.assertFalse(all_fail["matched"])
        self.assertEqual(all_fail["hits"], [])
        json.dumps(result)

    def test_structured_rules_and_conditions(self) -> None:
        pe = self.path("fixture_pe64.exe")
        rules = [
            {
                "name": "Structured",
                "tags": ["pe"],
                "strings": [
                    {"id": "$a", "type": "string", "value": "kernel32", "nocase": True},
                    {"id": "$b", "type": "regex", "value": r"Exit\w+", "nocase": True},
                ],
                "condition": "$a and $b",
            },
            {
                "name": "DictPatterns",
                "strings": {"$a": "FixtureEntry", "$b": {"regex": "KERNEL32\\.dll", "nocase": True}},
                "condition": "all of them",
            },
            {"name": "Short", "strings": ["FixtureEntry", "KERNEL32"], "condition": "2 of them"},
            {"name": "NoneCheck", "strings": {"$a": "FixtureEntry", "$b": "absent_xyz"}, "condition": "none of them"},
            {"name": "NoneTrue", "strings": {"$a": "absent_xyz", "$b": "also_absent"}, "condition": "none of them"},
            {"name": "Paren", "strings": {"$a": "FixtureEntry", "$b": "absent_xyz"}, "condition": "($a or $b) and not $b"},
            {"name": "ShorthandRegex", "regex": r"KERNEL32\.dll", "condition": "any of them"},
            {"name": "ShorthandPattern", "pattern": "FixtureEntry"},
            {"name": "Truthy", "strings": {"$a": "absent_xyz"}, "condition": "true"},
            {"name": "Falsy", "strings": {"$a": "FixtureEntry"}, "condition": "false"},
        ]
        result = scan_yara_lite(pe, rules)
        by_name = {r["name"]: r for r in result["rules"]}
        self.assertTrue(by_name["Structured"]["matched"])
        self.assertEqual(by_name["Structured"]["matched_string_ids"], ["$a", "$b"])
        self.assertEqual(by_name["Structured"]["hit_count"], 2)
        self.assertEqual({h["encoding"] for h in by_name["Structured"]["hits"]}, {"ascii", "regex"})
        self.assertTrue(by_name["DictPatterns"]["matched"])
        self.assertTrue(by_name["Short"]["matched"])
        self.assertEqual({h["string_id"] for h in by_name["Short"]["hits"]}, {"$s1", "$s2"})
        self.assertFalse(by_name["NoneCheck"]["matched"])
        self.assertEqual(by_name["NoneCheck"]["matched_string_ids"], ["$a"])  # $a hit, but $b is absent so rule fails
        self.assertTrue(by_name["NoneTrue"]["matched"])
        self.assertTrue(by_name["Paren"]["matched"])
        self.assertTrue(by_name["ShorthandRegex"]["matched"])
        self.assertEqual(by_name["ShorthandRegex"]["matched_string_ids"], ["$a"])
        self.assertTrue(by_name["ShorthandPattern"]["matched"])
        self.assertTrue(by_name["Truthy"]["matched"])
        self.assertFalse(by_name["Falsy"]["matched"])
        self.assertEqual(result["matched_rule_count"], 8)

        # Rules passed as a JSON-encoded string also work.
        as_json = scan_yara_lite(pe, json.dumps([{"name": "JsonRules", "strings": {"$a": "ExitProcess"}}]))
        self.assertEqual(as_json["rules"][0]["name"], "JsonRules")
        self.assertTrue(as_json["rules"][0]["matched"])

    def test_wide_matches_and_utf16_offsets(self) -> None:
        iocs = self.path("iocs.bin")
        data = Path(iocs).read_bytes()
        result = scan_yara_lite(iocs, 'rule Wide { strings: $w = "wide.example.net" wide ascii condition: any of them }')
        rule = result["rules"][0]
        self.assertTrue(rule["matched"])
        wide_hits = [h for h in rule["hits"] if h["encoding"] == "utf16le"]
        ascii_hits = [h for h in rule["hits"] if h["encoding"] == "ascii"]
        self.assertEqual(len(wide_hits), 2)
        self.assertEqual(ascii_hits, [])
        for hit in wide_hits:
            raw = data[hit["offset"] : hit["offset"] + hit["length"]]
            self.assertEqual(raw, "wide.example.net".encode("utf-16-le"))
            self.assertEqual(hit["matched"], "wide.example.net")
            self.assertEqual(hit["length"], len("wide.example.net") * 2)

        # wide + nocase searches UTF-16LE case-insensitively.
        nocase = scan_yara_lite(iocs, [{"name": "WideNoCase", "strings": [{"id": "$w", "value": "WIDE-USER@EXAMPLE.NET", "wide": True, "ascii": False, "nocase": True}], "condition": "any of them"}])
        self.assertTrue(nocase["rules"][0]["matched"])
        hit = nocase["rules"][0]["hits"][0]
        self.assertEqual(hit["encoding"], "utf16le")
        self.assertEqual(data[hit["offset"] : hit["offset"] + hit["length"]], "wide-user@example.net".encode("utf-16-le"))

    def test_hex_escapes_match_raw_bytes(self) -> None:
        result = self.scan_temp(
            b"\x00\x90\x00\xcc\x01\x7fA",
            r'''
            rule RawBytes {
              strings:
                $high = "\x90"
                $pair = "\xcc\x01"
                $low = "\x7f\x41"
              condition:
                all of them
            }
            ''',
        )
        rule = result["rules"][0]
        self.assertTrue(rule["matched"])
        self.assertEqual(rule["matched_string_ids"], ["$high", "$low", "$pair"])
        spans = {(h["string_id"], h["offset"], h["length"], h["encoding"]) for h in rule["hits"]}
        self.assertEqual(
            spans,
            {("$high", 1, 1, "ascii"), ("$pair", 3, 2, "ascii"), ("$low", 5, 2, "ascii")},
        )

        # A raw-byte escape also works in a wide literal: \x90 becomes 90 00.
        wide = self.scan_temp(b"Q\x00\x90\x00R", r'rule WideByte { strings: $w = "\x90" wide condition: any of them }')
        wide_rule = wide["rules"][0]
        self.assertTrue(wide_rule["matched"])
        self.assertEqual(
            [(h["offset"], h["length"], h["encoding"]) for h in wide_rule["hits"]],
            [(2, 2, "utf16le")],
        )

    def test_wide_modifier_alone_searches_utf16le_only(self) -> None:
        result = self.scan_temp(
            b"AB|A\x00B\x00",
            r'''
            rule Encodings {
              strings:
                $plain = "AB"
                $wide_only = "AB" wide
                $utf16 = "AB" utf16le
                $both = "AB" wide ascii
                $ascii_only = "AB" ascii
              condition:
                any of them
            }
            ''',
        )
        hits = result["rules"][0]["hits"]

        def spans(string_id):
            return sorted((h["offset"], h["encoding"]) for h in hits if h["string_id"] == string_id)

        self.assertEqual(spans("$plain"), [(0, "ascii")])
        self.assertEqual(spans("$wide_only"), [(3, "utf16le")])
        self.assertEqual(spans("$utf16"), [(3, "utf16le")])
        self.assertEqual(spans("$both"), [(0, "ascii"), (3, "utf16le")])
        self.assertEqual(spans("$ascii_only"), [(0, "ascii")])

    def test_overlapping_and_regex_hits(self) -> None:
        result = self.scan_temp(b"aaaa", {"name": "Overlap", "strings": {"$a": "aa"}})
        hits = result["rules"][0]["hits"]
        self.assertEqual([h["offset"] for h in hits], [0, 1, 2])
        self.assertTrue(result["rules"][0]["matched"])

        result = self.scan_temp(
            b"xx ERROR 42 yy error 7 zz",
            {"name": "Regex", "strings": [{"id": "$r", "type": "regex", "value": r"error \d+", "nocase": True}], "condition": "any of them"},
        )
        hits = result["rules"][0]["hits"]
        self.assertEqual([(h["offset"], h["matched"]) for h in hits], [(3, "ERROR 42"), (15, "error 7")])

        result = self.scan_temp(
            b"first\nsecond",
            {"name": "Multiline", "strings": [{"id": "$r", "type": "regex", "value": r"^second$", "multiline": True}]},
        )
        self.assertTrue(result["rules"][0]["matched"])
        self.assertEqual(result["rules"][0]["hits"][0]["offset"], 6)

        result = self.scan_temp(
            b"aaa\nbbb",
            {"name": "Dotall", "strings": [{"id": "$r", "type": "regex", "value": "a.*b", "dotall": True}]},
        )
        self.assertTrue(result["rules"][0]["matched"])
        self.assertEqual(result["rules"][0]["hits"][0]["matched"], "aaa\nbbb")

    def test_hit_cap_marks_truncated(self) -> None:
        result = self.scan_temp(b"a" * 1500, {"name": "Many", "strings": {"$a": "a"}})
        rule = result["rules"][0]
        self.assertTrue(rule["matched"])
        self.assertTrue(rule["truncated"])
        self.assertEqual(rule["hit_count"], 1000)
        self.assertEqual(len(rule["hits"]), 1000)

    def test_rule_errors(self) -> None:
        pe = self.path("fixture_pe64.exe")
        bad_cases = [
            ("rule X { strings: $a = \"x\" condition: $b }", "unknown pattern reference"),
            ("rule X { strings: $a = /a*/ condition: any of them }", "must not match the empty string"),
            ("rule X { strings: $a = /[/ condition: any of them }", "missing closing"),
            ("rule X { strings: $a = \"x\" condition: }", "condition must be a non-empty string"),
            ("rule X { strings: $a = \"x\" }", "missing condition"),
            ("not a rule", "expected 'rule"),
            ("rule X { strings: $a = \"x\" condition: any of them ", "missing closing"),
            ("rule X {\n strings:\n  $a = \"x\"\n  $a = \"y\"\n condition:\n  any of them\n}", "duplicate pattern id"),
            ("rule X { strings: $a = \"x\" $a = \"y\" condition: any of them }", "unsupported string modifier"),
            ("rule X { strings: $a = \"x\" condition: any of them } rule X { strings: $b = \"y\" condition: any of them }", "Duplicate rule name"),
            ("rule X { strings: $a = \"\" condition: any of them }", "non-empty"),
            ("rule X { strings: $a = \"x\" widee condition: any of them }", "unsupported string modifier"),
            ("rule X { strings: $a = /x/ wide condition: any of them }", "unsupported regex modifier"),
            ("rule X { strings: $a = /x/z condition: any of them }", "unsupported regex flag"),
            ("rule X { meta: author = \"a\" meta: score = 1 strings: $a = \"x\" condition: any of them }", "duplicate"),
            ("", "No rules found"),
            ("/* unterminated", "Unterminated block comment"),
        ]
        for source, needle in bad_cases:
            with self.subTest(source=source):
                with self.assertRaises(InvalidArgument) as ctx:
                    scan_yara_lite(pe, source)
                self.assertEqual(ctx.exception.code, "invalid_argument")
                self.assertIn(needle.lower(), ctx.exception.message.lower())

        structured_bad = [
            [],
            "not-a-list",  # handled below separately because strings are DSL
            [{"strings": {"$a": "x"}}],
            [{"name": "X"}],
            [{"name": "X", "strings": []}],
            [{"name": "X", "strings": [{"id": "a", "value": "x"}]}],
            [{"name": "X", "strings": [{"id": "$a", "value": ""}]}],
            [{"name": "X", "strings": [{"id": "$a", "type": "glob", "value": "x"}]}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x", "ascii": False, "wide": False}]}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x", "wide": "yes"}]}],
            [{"name": "X", "strings": [{"id": "$a", "type": "regex", "value": "x", "wide": True}]}],
            [{"name": "X", "strings": [{"id": "$a", "type": "regex", "value": "("}]}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}, {"id": "$a", "value": "y"}]}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "condition": "$b"}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "condition": "($a"}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "condition": "$a xor $a"}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "condition": "any of those"}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "tags": [123]}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "meta": []}],
            [{"name": "X", "strings": [{"id": "$a", "value": "x"}], "condition": 5}],
            [{"name": "bad name", "strings": {"$a": "x"}}],
        ]
        for bad in structured_bad:
            with self.subTest(bad=bad):
                with self.assertRaises(InvalidArgument):
                    scan_yara_lite(pe, bad)
        for bad_top in (None, 42, {"name": "X", "strings": "not patterns"}):
            with self.assertRaises(InvalidArgument):
                scan_yara_lite(pe, bad_top)
        with self.assertRaises(FileAccessError):
            scan_yara_lite(self.path("missing.bin"), 'rule R { strings: $a = "x" condition: any of them }')


if __name__ == "__main__":
    unittest.main()
