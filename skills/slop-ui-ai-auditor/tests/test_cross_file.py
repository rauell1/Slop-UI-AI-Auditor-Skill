#!/usr/bin/env python3
"""Unit tests for cross-file request-input taint tracking across JS/TS and Python import styles."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
REPO_ROOT = SKILL_DIR.parent.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import scan_slop  # noqa: E402


EXPECTED_RULES = {
    "r4-django-cbv-catch": "ssrf-user-controlled-url",
    "r4-flask-view-args-catch": "path-traversal-user-input",
    "r4-go-branch-reassign-catch": "xss-user-input",
    "r4-go-sql-concat-catch": "sql-injection-user-input",
    "r4-go-gin-ssrf-catch": "ssrf-user-controlled-url",
    "r4-go-exec-command-catch": "shell-command-interpolation",
    "r4-php-sql-concat-catch": "sql-injection-user-input",
    "r4-php-echo-xss-catch": "xss-user-input",
    "r4-ruby-where-interp-catch": "sql-injection-user-input",
    "r4-ruby-redirect-params-catch": "open-redirect-user-input",
    "r4-java-sql-concat-catch": "sql-injection-user-input",
    "r4-kotlin-path-file-catch": "path-traversal-user-input",
    "r4-http-session-catch": "ssrf-user-controlled-url",
    "r4-nosql-raw-id-catch": "nosql-injection-user-input",
    "es-named-catch": "ssrf-user-controlled-url",
    "es-namespace-catch": "ssrf-user-controlled-url",
    "es-aliased-catch": "ssrf-user-controlled-url",
    "es-default-catch": "ssrf-user-controlled-url",
    "es-anon-default-catch": "ssrf-user-controlled-url",
    "es-barrel-star-catch": "open-redirect-user-input",
    "es-barrel-rename-catch": "open-redirect-user-input",
    "es-at-alias-catch": "ssrf-user-controlled-url",
    "es-js-to-ts-catch": "ssrf-user-controlled-url",
    "cjs-destructured-catch": "path-traversal-user-input",
    "cjs-module-catch": "path-traversal-user-input",
    "cjs-default-fn-catch": "path-traversal-user-input",
    "cjs-exports-prop-catch": "path-traversal-user-input",
    "xfile-return-catch": "open-redirect-user-input",
    "xfile-two-hop-catch": "ssrf-user-controlled-url",
    "py-from-import-catch": "ssrf-user-controlled-url",
    "py-relative-import-catch": "path-traversal-user-input",
    "py-from-pkg-mod-alias-catch": "ssrf-user-controlled-url",
    "py-import-pkg-mod-catch": "ssrf-user-controlled-url",
    "py-import-pkg-mod-alias-catch": "ssrf-user-controlled-url",
    "py-init-reexport-catch": "ssrf-user-controlled-url",
}


class TestCrossFileTaint(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cases_path = REPO_ROOT / "tests" / "parity" / "cases.json"
        all_cases = json.loads(cases_path.read_text(encoding="utf-8"))
        cls.cases = [c for c in all_cases if not c.get("suite")]

    def test_all_parity_cases_accounted_for(self) -> None:
        catch_names = {c["name"] for c in self.cases if c["name"].endswith("-catch")}
        self.assertEqual(catch_names, set(EXPECTED_RULES))

    def test_cross_file_import_styles_and_safe_twins(self) -> None:
        for case in self.cases:
            name = case["name"]
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory(prefix="slop-xfile-") as tmp:
                    root = Path(tmp)
                    for rel, content in case["files"].items():
                        dest = root / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_text(content, encoding="utf-8")
                    res = scan_slop.scan_repository(root)
                    rules = {f["rule_id"] for f in res["findings"]}
                    if name.endswith("-catch"):
                        self.assertIn(EXPECTED_RULES[name], rules, f"Expected hit in {name}, got {rules}")
                    else:
                        self.assertEqual(rules, set(), f"Expected 0 hits in safe twin {name}, got {rules}")


if __name__ == "__main__":
    unittest.main()
