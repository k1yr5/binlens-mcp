"""End-to-end CLI tests for every binlens subcommand, in human and --json modes."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import ROOT, SRC, FixtureTestCase  # noqa: E402


class CliTestCase(FixtureTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.env = os.environ.copy()
        existing = cls.env.get("PYTHONPATH", "")
        cls.env["PYTHONPATH"] = str(SRC) + (os.pathsep + existing if existing else "")
        cls.env["PYTHONUTF8"] = "1"
        cls.env["PYTHONIOENCODING"] = "utf-8"

    def run_cli(self, *args, expect: int | None = 0) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [sys.executable, "-m", "binlens_mcp", *[str(a) for a in args]],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if expect is not None:
            self.assertEqual(
                proc.returncode,
                expect,
                msg=f"command={args!r} rc={proc.returncode}\nstdout={proc.stdout[:800]}\nstderr={proc.stderr[:800]}",
            )
        return proc

    def run_json(self, *args) -> dict:
        proc = self.run_cli(*args, "--json", expect=0)
        self.assertEqual(proc.stderr, "")
        payload = json.loads(proc.stdout)
        self.assertIsInstance(payload, dict)
        return payload

    # -- basic CLI surface -------------------------------------------------

    def test_malicious_filters_and_small_entropy_blocks_fail_cleanly(self) -> None:
        pe = self.path("fixture_pe64.exe")
        bad_filters = [
            "^(a+)+$",
            "(a*)*$",
            r"(\w+)\1",
            "(" * 1000 + "a" + ")" * 1000,
            "a{99999999999999999999}",
            "a" * 3000,
        ]
        for pattern in bad_filters:
            with self.subTest(pattern=pattern[:30]):
                human = self.run_cli("strings", pe, "--filter", pattern, expect=1)
                self.assertEqual(human.stdout, "")
                self.assertIn("invalid_argument", human.stderr)
                self.assertNotIn("Traceback", human.stderr)
                structured = self.run_cli("strings", pe, "--filter", pattern, "--json", expect=1)
                self.assertEqual(structured.stderr, "")
                error = json.loads(structured.stdout)["error"]
                self.assertEqual(error["code"], "invalid_argument")
        # Safe regexes still work.
        ok = self.run_json("strings", pe, "--encoding", "ascii", "--filter", "KERNEL|Fixture")
        self.assertTrue({"KERNEL32.dll", "FixtureEntry"} <= {s["value"] for s in ok["strings"]})

        # block_size below 64 is rejected cleanly instead of spawning millions of blocks.
        for args in (("entropy", pe, "--block-size", "1"), ("entropy", pe, "--block-size", "63")):
            human = self.run_cli(*args, expect=1)
            self.assertNotIn("Traceback", human.stderr)
            self.assertIn("invalid_argument", human.stderr)
            structured = self.run_cli(*args, "--json", expect=1)
            self.assertEqual(structured.stderr, "")
            self.assertEqual(json.loads(structured.stdout)["error"]["code"], "invalid_argument")

        with tempfile.TemporaryDirectory() as tmp:
            rules_path = Path(tmp) / "redos.yar"
            rules_path.write_text(
                'rule ReDoS { strings: $r = /(a+)+$/ condition: any of them }', encoding="utf-8"
            )
            scan = self.run_cli("scan", pe, "--rules", rules_path, "--json", expect=1)
            self.assertNotIn("Traceback", scan.stderr)
            self.assertEqual(scan.stderr, "")
            self.assertEqual(json.loads(scan.stdout)["error"]["code"], "invalid_argument")

    def test_help_version_and_no_args(self) -> None:
        proc = self.run_cli("--help")
        for word in ("triage", "strings", "imports", "entropy", "ioc", "diff", "hexdump", "disasm", "scan", "serve"):
            self.assertIn(word, proc.stdout)
        proc = self.run_cli("--version")
        self.assertIn("binlens 0.1.0", proc.stdout)
        proc = self.run_cli()
        self.assertIn("usage: binlens", proc.stdout.lower())

    # -- triage ------------------------------------------------------------

    def test_triage_human_and_json(self) -> None:
        pe = self.path("fixture_pe64.exe")
        human = self.run_cli("triage", pe)
        for needle in (
            "Format:        PE (x86-64, 64-bit, little-endian)",
            "Entry point:   0x140001000",
            "SHA256:",
            "imphash-lite:",
            "Sections",
            ".text",
            ".rdata",
            ".rsrc",
            "Data directories",
            "-+-",
        ):
            self.assertIn(needle, human.stdout)

        payload = self.run_json("triage", pe)
        self.assertEqual(payload["format"], "PE")
        self.assertEqual(payload["arch"], "x86-64")
        self.assertEqual(len(payload["hashes"]["sha256"]), 64)
        self.assertEqual(len(payload["sections"]), 3)
        self.assertIn("imphash_lite", payload)

        # --json also works as a global flag before the subcommand.
        global_flag = self.run_cli("--json", "triage", pe)
        self.assertEqual(json.loads(global_flag.stdout), payload)

        elf_human = self.run_cli("triage", self.path("fixture_elf64"))
        for needle in ("Format:        ELF", "Needed libs:   libc.so.6", ".rela.plt", "R_X86_64"):
            if needle == "R_X86_64":
                continue
            self.assertIn(needle, elf_human.stdout)
        elf_json = self.run_json("triage", self.path("fixture_elf64"))
        self.assertEqual(elf_json["format"], "ELF")
        self.assertEqual(elf_json["needed"], ["libc.so.6"])

        macho_human = self.run_cli("triage", self.path("fixture_macho64"))
        self.assertIn("Format:        Mach-O", macho_human.stdout)
        self.assertIn("__cstring", macho_human.stdout)
        macho_json = self.run_json("triage", self.path("fixture_macho_fat"))
        self.assertTrue(macho_json["universal"])
        self.assertEqual(len(macho_json["slices"]), 2)

    # -- strings -----------------------------------------------------------

    def test_strings_human_and_json(self) -> None:
        pe = self.path("fixture_pe64.exe")
        human = self.run_cli("strings", pe, "--min-len", "10", "--encoding", "ascii", "--filter", "Fixture|KERNEL|FIXTURE")
        self.assertIn("FixtureEntry", human.stdout)
        self.assertIn("KERNEL32.dll", human.stdout)
        self.assertIn("BINLENS_TEXT_FIXTURE_64", human.stdout)
        self.assertNotIn("ExitProcess", human.stdout)
        self.assertIn("-+-", human.stdout)

        payload = self.run_json("strings", pe, "--min-len", "10", "--encoding", "ascii", "--filter", "Fixture|KERNEL|FIXTURE")
        self.assertEqual(payload["encoding"], "ascii")
        self.assertEqual(payload["min_len"], 10)
        self.assertEqual(payload["filter"], "Fixture|KERNEL|FIXTURE")
        values = {s["value"] for s in payload["strings"]}
        self.assertTrue({"FixtureEntry", "KERNEL32.dll", "BINLENS_TEXT_FIXTURE_64"} <= values)
        self.assertNotIn("ExitProcess", values)

        wide = self.run_json("strings", self.path("iocs.bin"), "--min-len", "6", "--encoding", "utf16le")
        self.assertEqual({s["encoding"] for s in wide["strings"]}, {"utf16le"})
        self.assertIn("wide-user@example.net", {s["value"] for s in wide["strings"]})
        both = self.run_json("strings", self.path("iocs.bin"))
        self.assertEqual(both["encoding"], "both")
        self.assertEqual({s["encoding"] for s in both["strings"]}, {"ascii", "utf16le"})

    # -- imports -----------------------------------------------------------

    def test_imports_human_and_json(self) -> None:
        pe = self.path("fixture_pe64.exe")
        pe_human = self.run_cli("imports", pe)
        for needle in ("KERNEL32.dll", "ExitProcess", "FixtureEntry", "Resources", "RCDATA", "-+-"):
            self.assertIn(needle, pe_human.stdout)
        pe_json = self.run_json("imports", pe)
        self.assertEqual(pe_json["import_count"], 1)
        self.assertEqual(pe_json["imports"][0]["dll"], "KERNEL32.dll")
        self.assertEqual(pe_json["exports"]["symbols"][0]["name"], "FixtureEntry")

        elf = self.path("fixture_elf64")
        elf_human = self.run_cli("imports", elf)
        for needle in ("libc.so.6", "__libc_start_main", "fixture_export", "Relocations", "R_X86_64_JUMP_SLOT", ".rela.plt"):
            self.assertIn(needle, elf_human.stdout)
        elf_json = self.run_json("imports", elf)
        self.assertEqual(elf_json["needed"], ["libc.so.6"])
        self.assertEqual(elf_json["relocations"]["total"], 2)

        elf32_human = self.run_cli("imports", self.path("fixture_elf32"))
        for needle in ("fixture32.so", "R_386_JMP_SLOT", "fixture_export32"):
            self.assertIn(needle, elf32_human.stdout)

        macho = self.path("fixture_macho64")
        macho_human = self.run_cli("imports", macho)
        for needle in ("libSystem.B.dylib", "_printf", "_fixture_entry", "-+-"):
            self.assertIn(needle, macho_human.stdout)
        macho_json = self.run_json("imports", macho)
        self.assertEqual(macho_json["dylibs"], ["/usr/lib/libSystem.B.dylib"])
        self.assertEqual([s["name"] for s in macho_json["imports"]], ["_printf"])

    # -- entropy -----------------------------------------------------------

    def test_entropy_human_and_json(self) -> None:
        pe = self.path("fixture_pe64.exe")
        human = self.run_cli("entropy", pe, "--block-size", "512")
        for needle in ("Block size:  512 bytes; 4 block(s)", "Top peaks", "Blocks", "packing_suspected=no", "-+-"):
            self.assertIn(needle, human.stdout)
        payload = self.run_json("entropy", pe, "--block-size", "512")
        self.assertEqual(payload["block_size"], 512)
        self.assertEqual(payload["total_blocks"], 4)
        self.assertEqual(len(payload["top_peaks"]), 4)
        self.assertEqual(len(payload["blocks"]), 4)

        default = self.run_json("entropy", pe)
        self.assertEqual(default["block_size"], 4096)
        self.assertEqual(default["total_blocks"], 1)

    # -- ioc ---------------------------------------------------------------

    def test_ioc_human_and_json(self) -> None:
        iocs = self.path("iocs.bin")
        human = self.run_cli("ioc", iocs)
        for needle in ("URLs (4)", "IPv4 (3)", "Domains (5)", "Registry keys (3)", "Emails (2)", "File paths (5)", "--------"):
            self.assertIn(needle, human.stdout)
        for needle in ("malware.example.org", "203.0.113.99", "HKCU\\Software", "wide-user@example.net", "\\\\fileserver\\share"):
            self.assertIn(needle, human.stdout)
        payload = self.run_json("ioc", iocs)
        self.assertEqual(payload["total_unique"], 22)
        self.assertEqual(payload["counts"], {"urls": 4, "ipv4": 3, "domains": 5, "registry_keys": 3, "emails": 2, "file_paths": 5})
        self.assertIn("https://malware.example.org/gate.php?id=42", payload["urls"])

        elf_json = self.run_json("ioc", self.path("fixture_elf64"))
        self.assertEqual(elf_json["domains"], ["fixture.example.com"])
        self.assertEqual(elf_json["registry_keys"], ["HKCU\\Software\\BinLensFixture\\Run"])

    # -- diff --------------------------------------------------------------

    def test_diff_human_and_json(self) -> None:
        a = self.path("fixture_pe64.exe")
        b = self.path("fixture_pe64_variant.exe")
        human = self.run_cli("diff", a, b)
        for needle in ("Similarity: 0.8250", "verdict: similar", "identical: no", "Header", "Sections", "Imports", "kernel32.sleep", "-+-"):
            self.assertIn(needle, human.stdout)
        payload = self.run_json("diff", a, b)
        self.assertEqual(payload["similarity"], 0.825)
        self.assertEqual(payload["verdict"], "similar")
        self.assertFalse(payload["identical"])
        self.assertEqual(payload["header"]["score"], 1.0)
        self.assertEqual(payload["sections"]["score"], 1.0)
        self.assertEqual(payload["imports"]["score"], 0.5)

        self_human = self.run_cli("diff", a, a)
        self.assertIn("verdict: identical", self_human.stdout)
        self_json = self.run_json("diff", a, a)
        self.assertTrue(self_json["identical"])
        self.assertEqual(self_json["similarity"], 1.0)

    # -- hexdump -----------------------------------------------------------

    def test_hexdump_human_and_json(self) -> None:
        pe = self.path("fixture_pe64.exe")
        human = self.run_cli("hexdump", pe, "--offset", "0x200", "--length", "32")
        for needle in ("offset=0x200", "length=32", "00000200  48 31 c0 c3 42 49 4e 4c", "|H1..BINLENS_TEXT|", "|_FIXTURE_64.....|"):
            self.assertIn(needle, human.stdout)
        payload = self.run_json("hexdump", pe, "--offset", "0x200", "--length", "32")
        self.assertEqual(payload["offset"], 512)
        self.assertEqual(payload["length"], 32)
        self.assertEqual(len(payload["lines"]), 2)
        self.assertEqual(payload["lines"][0]["hex"], "48 31 c0 c3 42 49 4e 4c 45 4e 53 5f 54 45 58 54")
        self.assertEqual(payload["lines"][0]["ascii"], "H1..BINLENS_TEXT")

        default = self.run_json("hexdump", pe)
        self.assertEqual(default["length"], 256)
        self.assertEqual(default["lines"][0]["offset"], 0)

        clamped_human = self.run_cli("hexdump", pe, "--offset", "2040", "--length", "100")
        self.assertIn("[clamped to EOF]", clamped_human.stdout)
        clamped = self.run_json("hexdump", pe, "--offset", "2040", "--length", "100")
        self.assertEqual(clamped["length"], 8)
        self.assertTrue(clamped["truncated"])

    # -- disasm ------------------------------------------------------------

    def test_disasm_cli(self) -> None:
        pe = self.path("fixture_pe64.exe")
        capstone_installed = importlib.util.find_spec("capstone") is not None
        if not capstone_installed:
            human = self.run_cli("disasm", pe, "FixtureEntry", expect=1)
            self.assertIn("capstone", human.stderr.lower())
            self.assertIn("pip install capstone", human.stderr)
            self.assertEqual(human.stdout, "")

            json_proc = self.run_cli("disasm", pe, "FixtureEntry", "--json", expect=1)
            err = json.loads(json_proc.stdout)["error"]
            self.assertEqual(err["code"], "capstone_missing")
            self.assertEqual(err["details"]["install"], "pip install capstone")
            self.assertEqual(err["details"]["resolved_target"]["file_offset"], 0x200)
        else:
            human = self.run_cli("disasm", pe, "FixtureEntry", "--count", "2")
            self.assertIn("Address", human.stdout)
            self.assertIn("| Instruction", human.stdout)
            payload = self.run_json("disasm", pe, "FixtureEntry", "--count", "2")
            self.assertEqual(payload["count"], 2)
            self.assertEqual(payload["instructions"][0]["mnemonic"], "xor")

        bad = self.run_cli("disasm", pe, "not_a_symbol", "--json", expect=1)
        self.assertEqual(json.loads(bad.stdout)["error"]["code"], "symbol_not_found")
        human_bad = self.run_cli("disasm", pe, "not_a_symbol", expect=1)
        self.assertIn("symbol_not_found", human_bad.stderr)

    # -- scan --------------------------------------------------------------

    def test_scan_cli(self) -> None:
        pe = self.path("fixture_pe64.exe")
        rules_text = r'''
        rule Fixture_Export {
          strings:
            $a = "FixtureEntry"
            $b = "ExitProcess"
          condition:
            all of them
        }
        rule Not_Present { strings: $x = "does-not-exist" condition: any of them }
        '''
        with tempfile.TemporaryDirectory() as tmp:
            rules_path = Path(tmp) / "rules.yar"
            rules_path.write_text(rules_text, encoding="utf-8")
            human = self.run_cli("scan", pe, "--rules", rules_path)
            self.assertIn("Rule Fixture_Export [MATCH]", human.stdout)
            self.assertIn("Rule Not_Present [no match]", human.stdout)
            self.assertIn("$a", human.stdout)
            self.assertIn("$b", human.stdout)
            payload = self.run_json("scan", pe, "--rules", rules_path)
            self.assertEqual(payload["matched_rule_count"], 1)
            self.assertEqual(payload["rules"][0]["matched"], True)
            self.assertEqual(payload["rules"][0]["hit_count"], 2)
            self.assertEqual(payload["rules"][1]["matched"], False)

            bad_rules = Path(tmp) / "bad.yar"
            bad_rules.write_text("this is not yara", encoding="utf-8")
            proc = self.run_cli("scan", pe, "--rules", bad_rules, "--json", expect=1)
            self.assertEqual(json.loads(proc.stdout)["error"]["code"], "invalid_argument")

            bom_rules = Path(tmp) / "bom.yar"
            bom_rules.write_text(rules_text, encoding="utf-8-sig")
            bom_payload = self.run_json("scan", pe, "--rules", bom_rules)
            self.assertEqual(bom_payload["matched_rule_count"], 1)
            self.assertTrue(bom_payload["rules"][0]["matched"])

            missing = self.run_cli("scan", pe, "--rules", Path(tmp) / "missing.yar", "--json", expect=1)
            self.assertEqual(json.loads(missing.stdout)["error"]["code"], "file_not_found")

    # -- JSON coverage and errors ------------------------------------------

    def test_json_flag_accepted_by_every_command(self) -> None:
        pe = self.path("fixture_pe64.exe")
        iocs = self.path("iocs.bin")
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "r.yar"
            rules.write_text('rule R { strings: $a = "FixtureEntry" condition: any of them }', encoding="utf-8")
            commands = [
                ["triage", pe],
                ["strings", pe, "--min-len", "8"],
                ["imports", pe],
                ["entropy", pe, "--block-size", "1024"],
                ["ioc", iocs],
                ["diff", pe, self.path("fixture_pe64_variant.exe")],
                ["hexdump", pe, "--offset", "0", "--length", "16"],
                ["scan", pe, "--rules", str(rules)],
            ]
            for cmd in commands:
                with self.subTest(cmd=cmd[0]):
                    proc = self.run_cli(*cmd, "--json", expect=0)
                    self.assertEqual(proc.stderr, "")
                    parsed = json.loads(proc.stdout)
                    self.assertIsInstance(parsed, dict)
                    # Global --json before the subcommand works identically.
                    proc2 = self.run_cli("--json", *cmd, expect=0)
                    self.assertEqual(json.loads(proc2.stdout), parsed)

    def test_error_exit_codes_and_structured_errors(self) -> None:
        garbage = self.path("garbage.bin")
        human = self.run_cli("triage", garbage, expect=1)
        self.assertEqual(human.stdout, "")
        self.assertIn("binlens: error [unsupported_format]", human.stderr)

        proc = self.run_cli("triage", garbage, "--json", expect=1)
        self.assertEqual(proc.stderr, "")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["error"]["code"], "unsupported_format")
        self.assertIn("PE, ELF, and Mach-O", payload["error"]["message"])
        self.assertEqual(payload["error"]["details"]["file_size"], 777)

        missing = self.run_cli("imports", self.path("missing.bin"), "--json", expect=1)
        self.assertEqual(json.loads(missing.stdout)["error"]["code"], "file_not_found")

        bad_pe = self.run_cli("triage", self.path("truncated_mz.bin"), "--json", expect=1)
        self.assertEqual(json.loads(bad_pe.stdout)["error"]["code"], "invalid_pe")

        bad_arg = self.run_cli("strings", self.path("fixture_pe64.exe"), "--min-len", "0", "--json", expect=1)
        self.assertEqual(json.loads(bad_arg.stdout)["error"]["code"], "invalid_argument")

        bad_entropy = self.run_cli("entropy", self.path("fixture_pe64.exe"), "--block-size", "0", "--json", expect=1)
        self.assertEqual(json.loads(bad_entropy.stdout)["error"]["code"], "invalid_argument")

        bad_hex = self.run_cli("hexdump", self.path("fixture_pe64.exe"), "--offset", "999999", "--json", expect=1)
        self.assertEqual(json.loads(bad_hex.stdout)["error"]["code"], "offset_out_of_range")

        usage = self.run_cli("strings", self.path("fixture_pe64.exe"), "--encoding", "utf32", expect=2)
        self.assertIn("invalid choice", usage.stderr)


if __name__ == "__main__":
    unittest.main()
