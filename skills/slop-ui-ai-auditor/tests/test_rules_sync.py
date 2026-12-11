#!/usr/bin/env python3
"""Verify rules/rules.json syntax, regex portability, and 1:1 sync with scan_slop.py."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SKILL_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = SKILL_ROOT / "scripts"
RULES_JSON_PATH = SKILL_ROOT / "rules" / "rules.json"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scan_slop  # noqa: E402

PYTHON_NAMED_GROUP_RE = re.compile(r"\(\?P<")
POSSESSIVE_QUANTIFIER_RE = re.compile(r"(?<!\\)(?:[*+?]|\{\d+(?:,\d*)?\})\+")
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def _iter_all_patterns(data: dict):
    for key, pat in data.get("shared_patterns", {}).items():
        yield f"shared_patterns.{key}", pat, ""

    for idx, entry in enumerate(data.get("line_rules", [])):
        rid = entry.get("rule_id", f"index-{idx}")
        yield f"line_rules[{rid}].pattern", entry["pattern"], entry.get("flags", "")
        if "ts_pattern" in entry:
            yield f"line_rules[{rid}].ts_pattern", entry["ts_pattern"], entry.get("flags", "")

    for lang in ("js", "py"):
        for idx, entry in enumerate(data.get("taint_sinks", {}).get(lang, [])):
            rid = f"{lang}[{idx}:{entry.get('rule_id', '?')}]"
            yield f"taint_sinks.{rid}.pattern", entry["pattern"], entry.get("flags", "")
            for field_name in ("require", "require_raw", "skip_if", "skip_if_raw", "extra_sanitizer"):
                if field_name in entry:
                    yield (
                        f"taint_sinks.{rid}.{field_name}",
                        entry[field_name],
                        entry.get(f"{field_name}_flags", ""),
                    )


class RulesSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = json.loads(RULES_JSON_PATH.read_text(encoding="utf-8"))

    def test_all_patterns_compile_and_are_portable(self) -> None:
        checked = 0
        for label, pat, flags_str in _iter_all_patterns(self.data):
            checked += 1
            self.assertIsNone(
                PYTHON_NAMED_GROUP_RE.search(pat),
                f"{label} uses Python-only (?P<...>) group syntax",
            )
            self.assertIsNone(
                POSSESSIVE_QUANTIFIER_RE.search(pat),
                f"{label} uses non-portable possessive quantifier syntax",
            )
            flags = 0
            if "i" in flags_str:
                flags |= re.IGNORECASE
            if "m" in flags_str:
                flags |= re.MULTILINE
            if "s" in flags_str:
                flags |= re.DOTALL
            try:
                re.compile(pat, flags)
            except re.error as exc:
                self.fail(f"{label} failed to compile in Python re: {exc}")
        self.assertGreater(checked, 40)

    def test_scan_slop_loaded_rules_match_rules_json(self) -> None:
        expected_line_ids = [
            entry["rule_id"]
            for entry in self.data["line_rules"]
            if entry.get("engine") != "ts"
        ]
        actual_line_ids = [rule.rule_id for rule in scan_slop.LINE_RULES]
        self.assertEqual(actual_line_ids, expected_line_ids)

        expected_js_sinks = [
            (entry["rule_id"], entry["severity"])
            for entry in self.data["taint_sinks"]["js"]
        ]
        actual_js_sinks = [(sink.rule_id, sink.severity) for sink in scan_slop.JS_TAINT_SINKS]
        self.assertEqual(actual_js_sinks, expected_js_sinks)

        expected_py_sinks = [
            (entry["rule_id"], entry["severity"])
            for entry in self.data["taint_sinks"]["py"]
        ]
        actual_py_sinks = [(sink.rule_id, sink.severity) for sink in scan_slop.PY_TAINT_SINKS]
        self.assertEqual(actual_py_sinks, expected_py_sinks)

    def test_required_metadata_fields_present(self) -> None:
        for entry in self.data["line_rules"]:
            self.assertIn(entry["severity"], VALID_SEVERITIES)
            self.assertTrue(entry["message"].strip())
            self.assertTrue(entry["remediation"].strip())
        for lang in ("js", "py"):
            for entry in self.data["taint_sinks"][lang]:
                self.assertIn(entry["severity"], VALID_SEVERITIES)
                self.assertTrue(entry["message"].strip())
                self.assertTrue(entry["remediation"].strip())


if __name__ == "__main__":
    unittest.main()
