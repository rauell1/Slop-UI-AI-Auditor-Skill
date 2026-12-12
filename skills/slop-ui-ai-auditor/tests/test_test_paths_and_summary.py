#!/usr/bin/env python3
"""Findings in test code are lowered unless --include-tests is given, and a truncated report keeps per-rule counts."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import scan_slop  # noqa: E402

SSRF = "export async function h(req: any) {\n  return fetch(req.query.url, { signal: AbortSignal.timeout(5000) });\n}\n"


class TestPathsAndSummary(unittest.TestCase):
    def _repo(self, files):
        tmp = tempfile.TemporaryDirectory(prefix="slop-tests-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content, encoding="utf-8")
        return root

    def test_is_test_path(self) -> None:
        for rel in ("tests/a.ts", "src/__tests__/a.ts", "a.spec.ts", "pkg/b.test.js", "docs_src/x.py",
                    "examples/app.py", "test_views.py", "handler_test.go", "packages/x/test/y.ts"):
            self.assertTrue(scan_slop.is_test_path(rel), rel)
        for rel in ("src/latest.ts", "contest/app.py", "src/testing.ts", "server/attest.js"):
            self.assertFalse(scan_slop.is_test_path(rel), rel)

    def test_test_code_lowered_and_gate(self) -> None:
        root = self._repo({"tests/h.test.ts": SSRF})
        report = scan_slop.scan_repository(root)
        hits = [f for f in report["findings"] if f["rule_id"] == "ssrf-user-controlled-url"]
        self.assertEqual([f["severity"] for f in hits], ["Low"])
        self.assertTrue(hits[0]["message"].endswith(scan_slop.TEST_CODE_NOTE))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scan_slop.main([str(root), "--format", "json", "--fail-on", "high"]), 0)
            self.assertEqual(scan_slop.main([str(root), "--format", "json", "--fail-on", "high", "--include-tests"]), 1)
        full = scan_slop.scan_repository(root, include_tests=True)
        self.assertIn("Critical", {f["severity"] for f in full["findings"]})

    def test_truncation_keeps_counts(self) -> None:
        files = {f"src/h{i}.ts": SSRF for i in range(5)}
        root = self._repo(files)
        report = scan_slop.scan_repository(root, max_findings=2)
        summary = report["summary"]
        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["total_findings"], 2)
        self.assertEqual(summary["total_before_truncation"], 5)
        self.assertEqual(summary["by_rule"], {"ssrf-user-controlled-url": 5})
        md = scan_slop.format_markdown(report)
        self.assertIn("3 more findings were cut", md)
        self.assertIn("--max-findings 5", md)
        json.dumps(report)


if __name__ == "__main__":
    unittest.main()
