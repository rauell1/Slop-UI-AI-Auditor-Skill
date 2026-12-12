#!/usr/bin/env python3
"""Build slop-ui-ai-auditor.zip with the same files and paths as the workbench "Download Skill" button.

    python3 scripts/build_skill_zip.py [--output dist/slop-ui-ai-auditor.zip]

The file list is read from src/lib/skillBundle.ts (each `bundlePath`), so the release ZIP and the
browser download cannot drift apart.
"""

import argparse
import re
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_TS = REPO_ROOT / "src" / "lib" / "skillBundle.ts"
SKILLS_DIR = REPO_ROOT / "skills"


def bundle_paths() -> list:
    text = BUNDLE_TS.read_text(encoding="utf-8")
    name = re.search(r"export const SKILL_NAME = '([^']+)'", text).group(1)
    paths = [f"{name}/{rel}" for rel in re.findall(r"bundlePath: `\$\{SKILL_NAME\}/([^`]+)`", text)]
    if not paths:
        raise SystemExit(f"no bundlePath entries found in {BUNDLE_TS}")
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", default=str(REPO_ROOT / "dist" / "slop-ui-ai-auditor.zip"))
    args = parser.parse_args()
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in bundle_paths():
            src = SKILLS_DIR / rel
            if not src.is_file():
                print(f"missing bundle file: {src}", file=sys.stderr)
                return 1
            info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, src.read_bytes())
            print(f"  {rel}")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
