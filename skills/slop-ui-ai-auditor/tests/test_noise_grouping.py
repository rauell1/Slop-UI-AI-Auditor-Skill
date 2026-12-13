#!/usr/bin/env python3
"""Low-impact rules that fire many times are grouped in CLI reports; security rules never are."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import scan_slop  # noqa: E402

TODO = "export function f(): number {\n  // TODO: implement properly\n  return 1;\n}\n"
SECRET = 'const key = "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c";\nexport default key;\n'


class TestNoiseGrouping(unittest.TestCase):
    def _repo(self, files):
        tmp = tempfile.TemporaryDirectory(prefix="slop-noise-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content, encoding="utf-8")
        return root

    def _run(self, root, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = scan_slop.main([str(root), "--format", "json", *extra])
        return code, json.loads(buf.getvalue())

    def test_groups_noisy_rule_above_threshold(self) -> None:
        root = self._repo({f"src/m{i}.ts": TODO for i in range(30)})
        _, report = self._run(root)
        todos = [f for f in report["findings"] if f["rule_id"] == "todo-stub"]
        self.assertEqual(len(todos), scan_slop.GROUP_EXAMPLES)
        self.assertEqual(report["summary"]["grouped"]["todo-stub"], {"total": 30, "shown": 5, "files": 30})

        _, full = self._run(root, "--all-findings")
        self.assertEqual(len([f for f in full["findings"] if f["rule_id"] == "todo-stub"]), 30)
        self.assertNotIn("grouped", full["summary"])

    def test_below_threshold_not_grouped(self) -> None:
        root = self._repo({f"src/m{i}.ts": TODO for i in range(10)})
        _, report = self._run(root)
        self.assertEqual(len([f for f in report["findings"] if f["rule_id"] == "todo-stub"]), 10)
        self.assertNotIn("grouped", report["summary"])
        _, low = self._run(root, "--group-threshold", "3")
        self.assertEqual(low["summary"]["grouped"]["todo-stub"]["total"], 10)

    def test_security_rules_never_grouped(self) -> None:
        root = self._repo({f"src/k{i}.ts": SECRET for i in range(30)})
        _, report = self._run(root)
        self.assertEqual(len([f for f in report["findings"] if f["rule_id"] == "secret-literal"]), 30)
        self.assertNotIn("grouped", report["summary"])

    def test_gate_counts_hidden_findings(self) -> None:
        root = self._repo({f"src/m{i}.ts": TODO for i in range(30)})
        code, report = self._run(root, "--fail-on", "medium", "--group-threshold", "0", "--max-findings", "1")
        self.assertEqual(code, 1)
        self.assertLessEqual(report["summary"]["total_findings"], 1)

    def test_cap_applies_after_grouping(self) -> None:
        files = {f"src/m{i}.ts": TODO for i in range(30)}
        files.update({f"src/k{i}.ts": SECRET for i in range(3)})
        root = self._repo(files)
        _, report = self._run(root, "--max-findings", "6")
        s = report["summary"]
        self.assertTrue(s["truncated"])
        self.assertEqual(s["total_before_truncation"], 8)  # 3 secrets plus 5 grouped TODO examples
        self.assertEqual(s["total_findings"], 6)
        self.assertEqual([f["rule_id"] for f in report["findings"][:3]], ["secret-literal"] * 3)


if __name__ == "__main__":
    unittest.main()
