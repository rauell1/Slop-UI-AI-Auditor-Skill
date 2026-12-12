#!/usr/bin/env python3
"""The CLI version, package.json and the newest CHANGELOG release must agree."""

import contextlib
import io
import json
import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))

import scan_slop  # noqa: E402


class VersionTest(unittest.TestCase):
    def test_version_flag(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            scan_slop.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(scan_slop.VERSION, out.getvalue())

    def test_matches_package_json(self) -> None:
        package = REPO_ROOT / "package.json"
        if not package.exists():
            self.skipTest("package.json not present (skill installed on its own)")
        self.assertEqual(json.loads(package.read_text(encoding="utf-8"))["version"], scan_slop.VERSION)

    def test_matches_changelog(self) -> None:
        changelog = REPO_ROOT / "CHANGELOG.md"
        if not changelog.exists():
            self.skipTest("CHANGELOG.md not present (skill installed on its own)")
        m = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog.read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(m, "CHANGELOG.md has no released version heading")
        self.assertEqual(m.group(1), scan_slop.VERSION)


if __name__ == "__main__":
    unittest.main()
