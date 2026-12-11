#!/usr/bin/env python3
"""Regression unit tests for verified external-audit behaviours and precision rules."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
REPO_ROOT = SKILL_DIR.parent.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import scan_slop  # noqa: E402


TAINT_RULE_IDS = {
    "ssrf-user-controlled-url",
    "path-traversal-user-input",
    "shell-command-interpolation",
    "reflected-cors-origin",
    "open-redirect-user-input",
    "sql-injection-user-input",
    "xss-user-input",
    "template-injection-user-input",
    "code-eval-user-input",
    "nosql-injection-user-input",
    "orm-operator-injection-user-input",
    "header-injection-user-input",
}


class TestAuditRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cases_path = REPO_ROOT / "tests" / "parity" / "cases.json"
        all_cases = json.loads(cases_path.read_text(encoding="utf-8"))
        cls.precision_cases: List[Dict[str, object]] = [
            c for c in all_cases if c.get("suite") == "precision"
        ]
        cls.audit_cases: List[Dict[str, object]] = [
            c for c in all_cases if c.get("suite") == "audit"
        ]

    def _scan_files(self, files: Dict[str, str]) -> List[Dict[str, object]]:
        with tempfile.TemporaryDirectory(prefix="slop-audit-reg-") as tmp:
            root = Path(tmp)
            for rel, content in files.items():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            return list(scan_slop.scan_repository(root)["findings"])

    def _assert_case(self, case: Dict[str, object]) -> None:
        name = str(case["name"])
        findings = self._scan_files(case["files"])  # type: ignore[arg-type]
        expected_rule = str(case["expected_rule"])
        expected_file = case.get("expected_file")
        expected_severity = case.get("expected_severity")

        if expected_rule == "none":
            taint_hits = [
                (f["file"], f["line"], f["rule_id"], f["severity"])
                for f in findings
                if f["rule_id"] in TAINT_RULE_IDS
            ]
            self.assertEqual(
                taint_hits,
                [],
                f"Expected no taint findings in {name}, got {taint_hits}",
            )
            return

        matches = [
            f
            for f in findings
            if f["rule_id"] == expected_rule
            and (not expected_file or f["file"] == expected_file)
            and (not expected_severity or f["severity"] == expected_severity)
        ]
        observed = [(f["file"], f["line"], f["rule_id"], f["severity"]) for f in findings]
        self.assertTrue(
            len(matches) > 0,
            f"Case {name}: expected ({expected_file}, {expected_rule}, {expected_severity}), got {observed}",
        )

    def test_precision_rule_refinements(self) -> None:
        self.assertEqual(len(self.precision_cases), 7)
        for case in self.precision_cases:
            with self.subTest(case=case["name"]):
                self._assert_case(case)

    def test_external_audit_regressions(self) -> None:
        self.assertEqual(len(self.audit_cases), 21)
        for case in self.audit_cases:
            with self.subTest(case=case["name"]):
                self._assert_case(case)


if __name__ == "__main__":
    unittest.main()
