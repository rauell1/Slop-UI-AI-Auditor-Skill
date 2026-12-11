#!/usr/bin/env python3
"""Unit tests for SARIF 2.1.0 output, baseline suppression, and inline slop-ignore comments."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_slop  # noqa: E402


class TestSarifBaselineIgnore(unittest.TestCase):
    def test_sarif_schema_levels_and_code_flows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="slop-sarif-") as tmp:
            root = Path(tmp)
            (root / "server").mkdir(parents=True)
            (root / "server" / "fetchHelper.ts").write_text(
                "export async function loadRemote(target: string) {\n"
                "  return fetch(target, { signal: AbortSignal.timeout(5000) });\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "server" / "handler.ts").write_text(
                "import { loadRemote } from './fetchHelper';\n"
                "export async function handle(req: any) {\n"
                "  const url = req.query.url;\n"
                "  return loadRemote(url);\n"
                "}\n",
                encoding="utf-8",
            )
            report = scan_slop.scan_repository(root)
            sarif = json.loads(scan_slop.format_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "slop-ui-ai-auditor")
            rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
            self.assertIn("ssrf-user-controlled-url", rules)

            ssrf_results = [r for r in run["results"] if r["ruleId"] == "ssrf-user-controlled-url"]
            self.assertEqual(len(ssrf_results), 1)
            res = ssrf_results[0]
            self.assertEqual(res["level"], "error")
            self.assertIn("codeFlows", res)
            tfl = res["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertGreaterEqual(len(tfl), 2)
            uris = [
                loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
                for loc in tfl
            ]
            self.assertIn("server/handler.ts", uris)
            self.assertIn("server/fetchHelper.ts", uris)

    def test_baseline_survives_line_shift_and_flags_new_finding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="slop-baseline-") as tmp:
            root = Path(tmp)
            target = root / "app.ts"
            baseline_file = root / "baseline.json"
            target.write_text(
                "export function run(req: any) {\n"
                "  const targetUrl = req.query.url;\n"
                "  fetch(targetUrl, { signal: AbortSignal.timeout(5000) });\n"
                "}\n",
                encoding="utf-8",
            )
            first = scan_slop.scan_repository(root)
            self.assertEqual(len(first["findings"]), 1)
            scan_slop.write_baseline(baseline_file, first["findings"])

            # Shift existing finding down by 4 blank lines and add a brand new finding
            target.write_text(
                "\n\n\n\n"
                "export function run(req: any, res: any) {\n"
                "  const targetUrl = req.query.url;\n"
                "  fetch(targetUrl, { signal: AbortSignal.timeout(5000) });\n"
                "  const nextUrl = req.query.next;\n"
                "  return res.redirect(nextUrl);\n"
                "}\n",
                encoding="utf-8",
            )
            second = scan_slop.scan_repository(root)
            baseline_keys = scan_slop.load_baseline(baseline_file)
            suppressed = scan_slop.apply_baseline_filter(second, baseline_keys)
            self.assertEqual(suppressed, 1)
            self.assertEqual([f["rule_id"] for f in second["findings"]], ["open-redirect-user-input"])

    def test_inline_ignore_requires_reason_and_records_suppression(self) -> None:
        with tempfile.TemporaryDirectory(prefix="slop-ignore-") as tmp:
            root = Path(tmp)
            (root / "routes.ts").write_text(
                "export function handle(req: any, res: any) {\n"
                "  const a = req.query.a;\n"
                "  // slop-ignore: open-redirect-user-input validated by reverse proxy allowlist\n"
                "  res.redirect(a);\n"
                "  const b = req.query.b;\n"
                "  // slop-ignore: open-redirect-user-input\n"
                "  res.redirect(b);\n"
                "}\n",
                encoding="utf-8",
            )
            report = scan_slop.scan_repository(root)
            remaining = [(f["line"], f["rule_id"]) for f in report["findings"]]
            self.assertEqual(remaining, [(7, "open-redirect-user-input")])
            self.assertEqual(len(report["suppressions"]), 1)
            self.assertEqual(report["suppressions"][0]["line"], 4)
            self.assertIn("allowlist", report["suppressions"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
