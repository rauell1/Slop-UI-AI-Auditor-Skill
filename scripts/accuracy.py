#!/usr/bin/env python3
"""Measure scanner accuracy on labeled outside test suites (OWASP Benchmark for Python and Java).

    python3 scripts/accuracy.py                         # scan both suites, print the scorecard
    python3 scripts/accuracy.py --suite owasp-benchmark-python
    python3 scripts/accuracy.py --json results.json     # also write the scorecard as JSON
    python3 scripts/accuracy.py --bandit                # compare with Bandit (pip install bandit)
    python3 scripts/accuracy.py --semgrep-rules PATH    # compare with Semgrep using local rules
    python3 scripts/accuracy.py --write-expected        # store the scanner's counts in tests/accuracy/expected.json
    python3 scripts/accuracy.py --check                 # CI: fail when any count differs from expected.json

None of these test cases were used to write the rules, so the numbers show how the scanner does on
code it has never seen. Each suite lists every test case with its vulnerability category, its CWE
and whether it is a real vulnerability. A test case counts as flagged when a tool reports a finding
in that test case's file whose CWE matches the test case's CWE (tests/accuracy/suites.json maps rule
ids to CWEs). Categories the scanner has no rule for are listed as not covered rather than scored.

The score per category is the OWASP Benchmark score: true positive rate minus false positive rate.
0 means no better than guessing, 100 means every real issue found with no false alarms.

Clones are kept in .corpus/accuracy/ (or --workdir) at the pinned commits.
"""

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "skills" / "slop-ui-ai-auditor" / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import scan_slop  # noqa: E402
from update_corpus_snapshot import checkout  # noqa: E402

SUITES = REPO_ROOT / "tests" / "accuracy" / "suites.json"
EXPECTED = REPO_ROOT / "tests" / "accuracy" / "expected.json"
TEST_NAME_RE = re.compile(r"(BenchmarkTest\d+)")
CWE_RE = re.compile(r"CWE-(\d+)")

Flags = Dict[str, Set[int]]  # test name -> CWEs reported in its file


def load_expected(path: Path) -> List[Tuple[str, str, bool, int]]:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            rows.append((row[0].strip(), row[1].strip(), row[2].strip() == "true", int(row[3])))
    return rows


def _add(flags: Flags, path: str, cwe: Optional[int]) -> None:
    m = TEST_NAME_RE.search(path)
    if m and cwe:
        flags.setdefault(m.group(1), set()).add(cwe)


def flags_from_scanner(root: Path, rule_cwe: Dict[str, int]) -> Tuple[Flags, Set[int]]:
    report = scan_slop.scan_repository(root, max_findings=10 ** 7, include_tests=True)
    flags: Flags = {}
    for f in report["findings"]:
        _add(flags, str(f["file"]), rule_cwe.get(str(f["rule_id"])))
    return flags, set(rule_cwe.values())


def flags_from_bandit(root: Path, bandit_cwe: Dict[str, int]) -> Tuple[Flags, Set[int]]:
    exe = shutil.which("bandit")
    if not exe:
        raise SystemExit("bandit is not installed: pip install bandit")
    out = subprocess.run([exe, "-r", str(root), "-f", "json", "-q"], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, universal_newlines=True)
    flags: Flags = {}
    for r in json.loads(out.stdout or "{}").get("results", []):
        _add(flags, r["filename"], bandit_cwe.get(r["test_id"]))
    return flags, set(bandit_cwe.values())


def flags_from_semgrep(root: Path, rules: Path) -> Tuple[Flags, Optional[Set[int]]]:
    exe = shutil.which("semgrep")
    if not exe:
        raise SystemExit("semgrep is not installed: pip install semgrep")
    out = subprocess.run([exe, "scan", "--config", str(rules), "--json", "--metrics", "off", "--quiet", str(root)],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
    flags: Flags = {}
    for r in json.loads(out.stdout or "{}").get("results", []):
        cwes = r.get("extra", {}).get("metadata", {}).get("cwe") or []
        if isinstance(cwes, str):
            cwes = [cwes]
        for c in cwes:
            m = CWE_RE.search(str(c))
            if m:
                _add(flags, r["path"], int(m.group(1)))
    return flags, None  # coverage is whatever the rules report


def score(rows: List[Tuple[str, str, bool, int]], flags: Flags, covered: Optional[Set[int]]) -> Dict[str, object]:
    cats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "cwe": 0})
    for name, cat, real, cwe in rows:
        hit = cwe in flags.get(name, ())
        c = cats[cat]
        c["cwe"] = cwe
        c["tp" if real and hit else "fn" if real else "fp" if hit else "tn"] += 1
    out: Dict[str, object] = {}
    tot = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for cat in sorted(cats):
        c = cats[cat]
        is_covered = covered is None and (c["tp"] + c["fp"]) > 0 or covered is not None and c["cwe"] in covered
        tpr = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
        fpr = c["fp"] / (c["fp"] + c["tn"]) if c["fp"] + c["tn"] else 0.0
        out[cat] = dict(c, covered=is_covered, tpr=round(100 * tpr, 1), fpr=round(100 * fpr, 1),
                        score=round(100 * (tpr - fpr), 1))
        if is_covered:
            for k in tot:
                tot[k] += c[k]
    covered_cats = [k for k, v in out.items() if v["covered"]]
    avg = round(sum(out[k]["score"] for k in covered_cats) / len(covered_cats), 1) if covered_cats else 0.0
    precision = tot["tp"] / (tot["tp"] + tot["fp"]) if tot["tp"] + tot["fp"] else 0.0
    recall = tot["tp"] / (tot["tp"] + tot["fn"]) if tot["tp"] + tot["fn"] else 0.0
    return {"categories": out, "covered_average_score": avg, "covered_totals": tot,
            "covered_precision": round(100 * precision, 1), "covered_recall": round(100 * recall, 1)}


def print_card(suite: str, tool: str, card: Dict[str, object]) -> None:
    print(f"\n## {suite}: {tool}\n")
    print("| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for cat, c in card["categories"].items():  # type: ignore[union-attr]
        real = c["tp"] + c["fn"]
        if not c["covered"]:
            print(f"| {cat} | {c['cwe']} | {real} | | | | | | | not covered |")
            continue
        print(f"| {cat} | {c['cwe']} | {real} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
              f"{c['tpr']} | {c['fpr']} | {c['score']} |")
    t = card["covered_totals"]
    print(f"\nCovered categories: average score {card['covered_average_score']}, precision "
          f"{card['covered_precision']} %, recall {card['covered_recall']} % "
          f"(TP {t['tp']}, FP {t['fp']}, FN {t['fn']}, TN {t['tn']})")  # type: ignore[index]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", action="append", help="suite name from tests/accuracy/suites.json (repeatable)")
    parser.add_argument("--workdir", default=str(REPO_ROOT / ".corpus" / "accuracy"))
    parser.add_argument("--bandit", action="store_true", help="also score Bandit (Python suites only)")
    parser.add_argument("--semgrep-rules", help="also score Semgrep with this local rules folder")
    parser.add_argument("--json", help="write all scorecards to this JSON file")
    parser.add_argument("--write-expected", action="store_true", help="store scanner counts in tests/accuracy/expected.json")
    parser.add_argument("--check", action="store_true", help="fail when scanner counts differ from expected.json")
    args = parser.parse_args()

    cfg = json.loads(SUITES.read_text(encoding="utf-8"))
    results: Dict[str, Dict[str, object]] = {}
    for suite in cfg["suites"]:
        if args.suite and suite["name"] not in args.suite:
            continue
        dest = Path(args.workdir) / suite["name"]
        checkout(suite["url"], suite["sha"], dest)
        rows = load_expected(dest / suite["expected"])
        code = dest / suite["testcode"]
        cards: Dict[str, object] = {}
        flags, covered = flags_from_scanner(code, cfg["rule_cwe"])
        cards["slop-ui-ai-auditor"] = score(rows, flags, covered)
        if args.bandit and suite["language"] == "python":
            flags, covered = flags_from_bandit(code, cfg["bandit_cwe"])
            cards["bandit"] = score(rows, flags, covered)
        if args.semgrep_rules:
            lang_rules = Path(args.semgrep_rules) / suite["language"]
            flags, covered_opt = flags_from_semgrep(code, lang_rules if lang_rules.is_dir() else Path(args.semgrep_rules))
            cards["semgrep"] = score(rows, flags, covered_opt)
        print(f"\n# {suite['name']} ({len(rows)} test cases, commit {suite['sha'][:7]})")
        for tool, card in cards.items():
            print_card(suite["name"], tool, card)  # type: ignore[arg-type]
        results[suite["name"]] = cards
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    actual = {
        name: {cat: {k: c[k] for k in ("tp", "fn", "fp", "tn")}
               for cat, c in cards["slop-ui-ai-auditor"]["categories"].items() if c["covered"]}  # type: ignore[index]
        for name, cards in results.items()
    }
    if args.write_expected:
        EXPECTED.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
        print(f"\nwrote {EXPECTED.relative_to(REPO_ROOT)}")
    if args.check:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        diffs = []
        for name in actual:
            for cat in sorted(set(actual[name]) | set(expected.get(name, {}))):
                a, e = actual[name].get(cat), expected.get(name, {}).get(cat)
                if a != e:
                    diffs.append(f"{name} {cat}: expected {e}, got {a}")
        if diffs:
            print("\nAccuracy counts changed. If the change is intended, run "
                  "`python3 scripts/accuracy.py --write-expected` and explain it in the PR:")
            for d in diffs:
                print(f"  {d}")
            return 1
        print("\naccuracy counts match tests/accuracy/expected.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
