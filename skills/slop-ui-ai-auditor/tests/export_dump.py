#!/usr/bin/env python3
"""Print the CLI JSON findings, SARIF and baseline for each case in a JSON file (used by scripts/export-parity.ts)."""

import json
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_slop  # noqa: E402


def main() -> int:
    cases = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out = {}
    for case in cases:
        with tempfile.TemporaryDirectory(prefix="slop-export-") as tmp:
            root = Path(tmp)
            for rel, content in case["files"].items():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            report = scan_slop.scan_repository(root)
            # Python-only AST rules have no browser counterpart.
            report["findings"] = [f for f in report["findings"] if not str(f["rule_id"]).startswith("ast-py-")]
            baseline = root.parent / f"{root.name}.baseline.json"
            scan_slop.write_baseline(baseline, report["findings"])
            out[case["name"]] = {
                "findings": report["findings"],
                "suppressions": report["suppressions"],
                "sarif": scan_slop.format_sarif(report),
                "baseline": baseline.read_text(encoding="utf-8"),
            }
            baseline.unlink()
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
