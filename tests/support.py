"""Shared test helpers: source path setup and lazily generated fixtures."""

from __future__ import annotations

import atexit
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES_SCRIPT_DIR = ROOT / "tests" / "fixtures"
for entry in (str(SRC), str(FIXTURES_SCRIPT_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import gen_fixtures  # noqa: E402  (path is prepared above)

_FIXTURE_DIR: Path | None = None


def fixture_dir() -> Path:
    """Generate fixtures once per test process and clean them up at exit."""

    global _FIXTURE_DIR
    if _FIXTURE_DIR is None:
        directory = Path(tempfile.mkdtemp(prefix="binlens-fixtures-"))
        gen_fixtures.generate_all(directory)
        atexit.register(shutil.rmtree, directory, ignore_errors=True)
        _FIXTURE_DIR = directory
    return _FIXTURE_DIR


def fixture(name: str) -> str:
    return str(fixture_dir() / name)


class FixtureTestCase(unittest.TestCase):
    """Base class that exposes fixture paths as ``self.fx / name``."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.fx = fixture_dir()

    def path(self, name: str) -> str:
        return str(self.fx / name)
