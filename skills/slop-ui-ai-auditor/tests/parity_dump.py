#!/usr/bin/env python3
"""Dump sorted `file:line:rule_id` findings for parity diffing against scripts/parity.ts."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
REPO_ROOT = SKILL_DIR.parent.parent
SCRIPTS_DIR = SKILL_DIR / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_slop  # noqa: E402


def dump_case(name: str, files: Dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="slop-parity-") as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        res = scan_slop.scan_repository(root)
        entries = sorted(
            {
                f"{f['file']}:{f['line']}:{f['rule_id']}:{f['severity']}"
                for f in res["findings"]
                if not f["rule_id"].startswith("ast-py-")
            }
        )
        print(f"=== {name} ===")
        for entry in entries:
            print(entry)


def load_web_bench_fixtures():
    script = (
        "import { BENCHMARK_FIXTURES } from './src/lib/scannerBenchmark.ts';"
        "console.log(JSON.stringify(BENCHMARK_FIXTURES));"
    )
    out = subprocess.check_output(
        ["npx", "tsx", "-e", script],
        cwd=str(REPO_ROOT),
        text=True,
    )
    return json.loads(out)


PY_AST_ONLY_FIXTURES = {"py-sql-fstring", "py-debug-mode"}


def main() -> int:
    cases_path = REPO_ROOT / "tests" / "parity" / "cases.json"
    parity_cases = json.loads(cases_path.read_text(encoding="utf-8"))
    for item in parity_cases:
        dump_case(f"parity:{item['name']}", item["files"])

    for fx in load_web_bench_fixtures():
        if fx["id"] in PY_AST_ONLY_FIXTURES:
            continue
        files = {fx["filename"]: fx["content"]}
        for extra in fx.get("extraFiles") or []:
            files[extra["path"]] = extra["content"]
        dump_case(f"web-bench:{fx['id']}", files)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
