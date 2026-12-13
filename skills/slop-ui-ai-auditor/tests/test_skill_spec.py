#!/usr/bin/env python3
"""Validate agentskills.io frontmatter, Claude Code marketplace manifest, licenses, and eval suites."""

import json
import re
import sys
import unittest
from pathlib import Path
from typing import Dict, Union

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
REPO_ROOT = SKILL_DIR.parent.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import scan_slop  # noqa: E402

ALLOWED_FRONTMATTER_KEYS = {
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
}


def parse_frontmatter(markdown_text: str) -> Dict[str, Union[str, Dict[str, str]]]:
    """Minimal stdlib YAML frontmatter parser supporting scalar, folded (> / |), and 1-level maps."""
    if not markdown_text.startswith("---\n"):
        raise AssertionError("SKILL.md must start with YAML frontmatter delimiter '---'")
    match = re.match(r"^---\n(.*?)\n---\n", markdown_text, re.DOTALL)
    if not match:
        raise AssertionError("SKILL.md frontmatter is missing closing '---' delimiter")

    lines = match.group(1).splitlines()
    data: Dict[str, Union[str, Dict[str, str]]] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([a-zA-Z0-9_-]+):\s*(.*)$", line)
        if not m:
            raise AssertionError(f"Unparseable YAML frontmatter line: {line!r}")
        key, rest = m.group(1), m.group(2).strip()
        if rest in (">", "|"):
            folded = []
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or lines[i].strip() == ""):
                if lines[i].strip():
                    folded.append(lines[i].strip())
                i += 1
            data[key] = " ".join(folded)
        elif rest == "":
            nested: Dict[str, str] = {}
            i += 1
            while i < len(lines) and lines[i].startswith("  "):
                sub = lines[i].strip()
                if sub and not sub.startswith("#"):
                    sm = re.match(r"^([a-zA-Z0-9_-]+):\s*(.+)$", sub)
                    if not sm:
                        raise AssertionError(f"Unparseable nested YAML line under {key}: {sub!r}")
                    val = sm.group(2).strip()
                    if (val.startswith('"') and val.endswith('"')) or (
                        val.startswith("'") and val.endswith("'")
                    ):
                        val = val[1:-1]
                    nested[sm.group(1)] = val
                i += 1
            data[key] = nested
        else:
            if (rest.startswith('"') and rest.endswith('"')) or (
                rest.startswith("'") and rest.endswith("'")
            ):
                rest = rest[1:-1]
            data[key] = rest
            i += 1
    return data


class SkillSpecTest(unittest.TestCase):
    def test_skill_md_frontmatter_meets_agentskills_spec(self) -> None:
        skill_md = SKILL_DIR / "SKILL.md"
        text = skill_md.read_text(encoding="utf-8")
        fm = parse_frontmatter(text)

        unexpected = set(fm.keys()) - ALLOWED_FRONTMATTER_KEYS
        self.assertEqual(unexpected, set(), f"Unexpected frontmatter keys: {unexpected}")

        name = fm.get("name")
        self.assertIsInstance(name, str)
        assert isinstance(name, str)
        self.assertRegex(name, r"^[a-z0-9-]+$")
        self.assertFalse(name.startswith("-") or name.endswith("-") or "--" in name)
        self.assertLessEqual(len(name), 64)
        self.assertEqual(name, SKILL_DIR.name)

        desc = fm.get("description")
        self.assertIsInstance(desc, str)
        assert isinstance(desc, str)
        self.assertGreater(len(desc), 20)
        self.assertLessEqual(len(desc), 1024)
        self.assertNotIn("<", desc)
        self.assertNotIn(">", desc)
        self.assertIn("Use when", desc)
        self.assertIn("Do not use", desc)

        self.assertEqual(fm.get("license"), "MIT")

        compat = fm.get("compatibility")
        self.assertIsInstance(compat, str)
        assert isinstance(compat, str)
        self.assertGreater(len(compat), 10)
        self.assertLessEqual(len(compat), 500)

        meta = fm.get("metadata")
        self.assertIsInstance(meta, dict)
        assert isinstance(meta, dict)
        self.assertEqual(meta.get("version"), scan_slop.VERSION)
        self.assertTrue(meta.get("author"))
        self.assertTrue(meta.get("repository"))
        for k, v in meta.items():
            self.assertIsInstance(k, str)
            self.assertIsInstance(v, str)

    def test_license_files_present_and_synced(self) -> None:
        skill_license = SKILL_DIR / "LICENSE.txt"
        self.assertTrue(skill_license.is_file(), "Missing skills/slop-ui-ai-auditor/LICENSE.txt")
        skill_text = skill_license.read_text(encoding="utf-8")
        self.assertIn("MIT License", skill_text)

        root_license = REPO_ROOT / "LICENSE"
        if root_license.exists():
            self.assertEqual(root_license.read_text(encoding="utf-8"), skill_text)

    def test_claude_plugin_marketplace_manifest(self) -> None:
        manifest_path = REPO_ROOT / ".claude-plugin" / "marketplace.json"
        if not manifest_path.exists():
            self.skipTest(".claude-plugin/marketplace.json not present (skill installed on its own)")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(manifest.get("name"))
        self.assertTrue(manifest.get("owner", {}).get("name"))
        self.assertEqual(manifest.get("metadata", {}).get("version"), scan_slop.VERSION)

        plugins = manifest.get("plugins")
        self.assertIsInstance(plugins, list)
        self.assertGreaterEqual(len(plugins), 1)
        for plugin in plugins:
            self.assertTrue(plugin.get("name"))
            self.assertTrue(plugin.get("description"))
            skills = plugin.get("skills")
            self.assertIsInstance(skills, list)
            self.assertGreaterEqual(len(skills), 1)
            for rel_skill in skills:
                skill_root = (REPO_ROOT / rel_skill).resolve()
                self.assertTrue(
                    (skill_root / "SKILL.md").is_file(),
                    f"Marketplace skill path missing SKILL.md: {rel_skill}",
                )

    def test_trigger_evals_schema_and_balance(self) -> None:
        trigger_path = SKILL_DIR / "evals" / "trigger-evals.json"
        self.assertTrue(trigger_path.is_file(), "Missing evals/trigger-evals.json")
        cases = json.loads(trigger_path.read_text(encoding="utf-8"))
        self.assertIsInstance(cases, list)

        seen_queries = set()
        positives = 0
        negatives = 0
        for idx, item in enumerate(cases):
            self.assertIsInstance(item, dict, f"trigger eval #{idx} must be an object")
            query = item.get("query")
            should_trigger = item.get("should_trigger")
            self.assertIsInstance(query, str)
            self.assertGreater(len(query.strip()), 15)
            self.assertIsInstance(should_trigger, bool)
            self.assertNotIn(query, seen_queries, f"Duplicate trigger eval query: {query}")
            seen_queries.add(query)
            if should_trigger:
                positives += 1
            else:
                negatives += 1

        self.assertGreaterEqual(positives, 8, "Need at least 8 should_trigger queries")
        self.assertGreaterEqual(negatives, 8, "Need at least 8 should_not_trigger queries")

    def test_audit_evals_schema_and_fixtures(self) -> None:
        evals_path = SKILL_DIR / "evals" / "evals.json"
        self.assertTrue(evals_path.is_file(), "Missing evals/evals.json")
        doc = json.loads(evals_path.read_text(encoding="utf-8"))

        self.assertEqual(doc.get("skill_name"), SKILL_DIR.name)
        evals = doc.get("evals")
        self.assertIsInstance(evals, list)
        self.assertGreaterEqual(len(evals), 3)

        seen_ids = set()
        for item in evals:
            eid = item.get("id")
            self.assertIsInstance(eid, int)
            self.assertNotIn(eid, seen_ids)
            seen_ids.add(eid)
            self.assertIsInstance(item.get("prompt"), str)
            self.assertTrue(item["prompt"].strip())
            self.assertIsInstance(item.get("expected_output"), str)
            self.assertTrue(item["expected_output"].strip())

            expectations = item.get("expectations")
            self.assertIsInstance(expectations, list)
            self.assertGreaterEqual(len(expectations), 3)
            for exp in expectations:
                self.assertIsInstance(exp, str)
                self.assertTrue(exp.strip())

            files = item.get("files", [])
            self.assertIsInstance(files, list)
            for rel_file in files:
                target = SKILL_DIR / rel_file
                self.assertTrue(target.is_file(), f"Eval #{eid} references missing file: {rel_file}")

    def test_eval_fixture_detected_with_include_tests_and_downgraded_by_default(self) -> None:
        evals_dir = SKILL_DIR / "evals"
        default_report = scan_slop.scan_repository(evals_dir)
        # Inside fixtures/, findings are downgraded to Low unless --include-tests is passed.
        high_or_crit_default = [
            f for f in default_report["findings"] if f["severity"] in ("Critical", "High")
        ]
        self.assertEqual(high_or_crit_default, [])

        full_report = scan_slop.scan_repository(evals_dir, include_tests=True)
        high_or_crit_full = [
            f for f in full_report["findings"] if f["severity"] in ("Critical", "High")
        ]
        self.assertGreaterEqual(len(high_or_crit_full), 2)
        rule_ids = {f["rule_id"] for f in full_report["findings"]}
        self.assertIn("ssrf-user-controlled-url", rule_ids)

    def test_no_em_or_en_dashes_in_spec_and_eval_files(self) -> None:
        targets = [
            SKILL_DIR / "SKILL.md",
            SKILL_DIR / "LICENSE.txt",
            SKILL_DIR / "evals" / "README.md",
            SKILL_DIR / "evals" / "trigger-evals.json",
            SKILL_DIR / "evals" / "evals.json",
        ]
        manifest = REPO_ROOT / ".claude-plugin" / "marketplace.json"
        if manifest.exists():
            targets.append(manifest)

        for path in targets:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Em dash found in {path}")
            self.assertNotIn("\u2013", text, f"En dash found in {path}")


if __name__ == "__main__":
    unittest.main()
