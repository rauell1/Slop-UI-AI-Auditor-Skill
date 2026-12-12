#!/usr/bin/env python3
"""Real-world regression corpus: scan pinned open-source repositories and compare findings per rule.

    python3 scripts/update_corpus_snapshot.py            # clone/scan, rewrite tests/corpus/expected.json
    python3 scripts/update_corpus_snapshot.py --check    # fail with a readable diff when counts change

Repositories and their pinned commits are listed in tests/corpus/corpus.json. Clones are kept in
.corpus/ (or --workdir) so repeated runs only fetch once.
"""

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Dict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "skills" / "slop-ui-ai-auditor" / "scripts"))

import scan_slop  # noqa: E402

CORPUS = REPO_ROOT / "tests" / "corpus" / "corpus.json"
EXPECTED = REPO_ROOT / "tests" / "corpus" / "expected.json"


def checkout(url: str, sha: str, dest: Path) -> None:
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", url], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, universal_newlines=True)
    if head.returncode == 0 and head.stdout.strip() == sha:
        return
    subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", sha], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "--force", sha], check=True)


def counts_for(root: Path) -> Dict[str, int]:
    report = scan_slop.scan_repository(root, max_findings=100000)
    return dict(sorted(Counter(str(f["rule_id"]) for f in report["findings"]).items()))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with expected.json instead of rewriting it")
    parser.add_argument("--workdir", default=str(REPO_ROOT / ".corpus"), help="where to keep the clones")
    args = parser.parse_args()

    actual: Dict[str, Dict[str, int]] = {}
    for repo in json.loads(CORPUS.read_text(encoding="utf-8")):
        dest = Path(args.workdir) / repo["name"]
        checkout(repo["url"], repo["sha"], dest)
        actual[repo["name"]] = counts_for(dest)
        print(f"{repo['name']}: {sum(actual[repo['name']].values())} findings in {len(actual[repo['name']])} rules")

    if not args.check:
        EXPECTED.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {EXPECTED.relative_to(REPO_ROOT)}")
        return 0

    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    changes = []
    for name in sorted(set(expected) | set(actual)):
        exp, act = expected.get(name, {}), actual.get(name, {})
        for rule in sorted(set(exp) | set(act)):
            if exp.get(rule, 0) != act.get(rule, 0):
                delta = act.get(rule, 0) - exp.get(rule, 0)
                changes.append(f"  {name:10} {rule:40} expected {exp.get(rule, 0):4}  got {act.get(rule, 0):4}  ({delta:+d})")
    if changes:
        print("\nFinding counts changed on the real-world corpus:")
        print("\n".join(changes))
        print("\nIf the change is intended (a new rule, or a fixed false positive), run:")
        print("  python3 scripts/update_corpus_snapshot.py")
        print("and commit tests/corpus/expected.json with an explanation.")
        return 1
    print("corpus counts match tests/corpus/expected.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
