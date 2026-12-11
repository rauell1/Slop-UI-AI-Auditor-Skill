#!/usr/bin/env python3
"""The built-in copy of rules.json must match the file, and scan_slop.py must still work
when it is copied on its own (without the rules/ folder)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
SCANNER = SKILL_ROOT / "scripts" / "scan_slop.py"
RULES = SKILL_ROOT / "rules" / "rules.json"
sys.path.insert(0, str(SKILL_ROOT / "scripts"))

import scan_slop  # noqa: E402

SAMPLE = "app.get('/', (req, res) => {\n  res.redirect(req.query.next);\n});\n"


class TestRulesFallback(unittest.TestCase):
    def test_embedded_copy_matches_rules_json(self) -> None:
        rules_bytes = RULES.read_bytes()
        embedded = zlib.decompress(base64.b64decode("".join(scan_slop._EMBEDDED_RULES_B64)))
        self.assertEqual(
            embedded,
            rules_bytes,
            "The built-in rules in scan_slop.py are out of date. Run: python3 scripts/embed_rules.py",
        )
        self.assertEqual(scan_slop._EMBEDDED_RULES_SHA256, hashlib.sha256(rules_bytes).hexdigest())

    def test_skill_layout_loads_rules_json(self) -> None:
        self.assertEqual(Path(scan_slop.RULES_SOURCE).resolve(), RULES.resolve())

    def _run(self, script: Path, target: Path, env_extra: dict = None) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != scan_slop.RULES_JSON_ENV}
        env.update(env_extra or {})
        return subprocess.run(
            [sys.executable, str(script), str(target), "--format", "json"],
            capture_output=True, text=True, env=env, timeout=120,
        )

    def test_standalone_script_uses_builtin_rules_with_same_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lone = tmp_path / "tool" / "scan_slop.py"
            lone.parent.mkdir()
            shutil.copy(SCANNER, lone)
            target = tmp_path / "app"
            target.mkdir()
            (target / "r.js").write_text(SAMPLE, encoding="utf-8")

            standalone = self._run(lone, target)
            self.assertEqual(standalone.returncode, 0, standalone.stderr)
            self.assertIn("built-in copy of the rules", standalone.stderr)
            full = self._run(SCANNER, target)
            self.assertEqual(full.returncode, 0, full.stderr)
            self.assertNotIn("built-in copy", full.stderr)

            a, b = json.loads(standalone.stdout), json.loads(full.stdout)
            self.assertEqual(a["metadata"]["rules_source"], "embedded")
            self.assertEqual(b["metadata"]["rules_source"], "rules.json")
            key = lambda f: (f["file"], f["line"], f["rule_id"], f["severity"])  # noqa: E731
            self.assertEqual(sorted(map(key, a["findings"])), sorted(map(key, b["findings"])))
            self.assertIn("open-redirect-user-input", {f["rule_id"] for f in a["findings"]})

    def test_rules_json_beside_a_copied_script_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp)
            shutil.copy(SCANNER, tool / "scan_slop.py")
            shutil.copy(RULES, tool / "rules.json")
            result = self._run(tool / "scan_slop.py", tool)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("built-in copy", result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["metadata"]["rules_source"], "rules.json")
            self.assertEqual(report["findings"], [])

    def test_missing_override_file_gives_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            result = self._run(SCANNER, Path(tmp), {scan_slop.RULES_JSON_ENV: str(missing)})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not exist", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_broken_rules_file_gives_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "rules.json"
            bad.write_text("{ not json", encoding="utf-8")
            result = self._run(SCANNER, Path(tmp), {scan_slop.RULES_JSON_ENV: str(bad)})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("could not read the rules", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
