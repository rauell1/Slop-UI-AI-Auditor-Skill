#!/usr/bin/env python3
"""Tests for --changed-since (pull request mode)."""

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))

import scan_slop  # noqa: E402


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class ChangedSinceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _git(self.root, "init", "-q")
        _git(self.root, "config", "user.email", "test@example.com")
        _git(self.root, "config", "user.name", "test")
        (self.root / "repo.ts").write_text(
            "export function byId(db: any, id: string) {\n  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n}\n"
        )
        (self.root / "legacy.ts").write_text("export const x = eval('1+1');\n")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-qm", "base")
        _git(self.root, "branch", "base")
        (self.root / "route.ts").write_text(
            "import { byId } from './repo';\napp.get('/users/:id', (req, res) => byId(db, req.params.id));\n"
        )
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-qm", "feature")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *args: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = scan_slop.main([str(self.root), *args])
        return code, out.getvalue(), err.getvalue()

    def test_reports_new_call_into_unchanged_helper(self) -> None:
        code, out, _ = self._run("--format", "json", "--changed-since", "base")
        self.assertEqual(code, 0)
        report = json.loads(out)
        rules = {(f["rule_id"], f["file"]) for f in report["findings"]}
        self.assertIn(("sql-injection-user-input", "repo.ts"), rules)
        self.assertNotIn("legacy.ts", {f["file"] for f in report["findings"]})
        self.assertEqual(report["summary"]["changed_since"]["changed_files"], 1)
        self.assertEqual(report["summary"]["total_findings"], len(report["findings"]))

    def test_unknown_ref_exits_2(self) -> None:
        code, _, err = self._run("--changed-since", "no-such-ref")
        self.assertEqual(code, 2)
        self.assertIn("cannot diff against `no-such-ref`", err)


if __name__ == "__main__":
    unittest.main()
