#!/usr/bin/env python3
"""False positives found by scanning nine live Next.js projects (December 2026), and the true
positives next to them that must still be reported."""

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Set, Tuple

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))

import scan_slop  # noqa: E402


def scan(files: Dict[str, str]) -> Set[Tuple[str, int, str]]:
    with tempfile.TemporaryDirectory(prefix="slop-followups-") as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        findings: List[Dict[str, object]] = list(scan_slop.scan_repository(root, include_tests=True)["findings"])
    return {(str(f["file"]), int(f["line"]), str(f["rule_id"])) for f in findings}  # type: ignore[arg-type]


class TestLiveProjectFollowups(unittest.TestCase):
    def test_open_next_build_output_is_ignored(self) -> None:
        self.assertIn(".open-next", scan_slop.IGNORED_DIRS)
        hits = scan({".open-next/worker.js": "const r = eval(process.argv[2]);\n", "src/ok.ts": "export const x = 1;\n"})
        self.assertFalse([h for h in hits if h[0].startswith(".open-next/")], hits)

    def test_tagged_sql_templates_are_not_interpolation(self) -> None:
        hits = scan({
            "src/db.ts": (
                "export async function q(db: any, sql: any, tx: any, id: string) {\n"
                "  await db.execute(sql`SELECT id FROM users WHERE id = ${id}`);\n"
                "  await db.$executeRaw`DELETE FROM sessions WHERE user_id = ${id}`;\n"
                "  await db.$queryRaw`SELECT * FROM t WHERE id = ${id}`;\n"
                "  await tx`INSERT INTO audit(user_id) VALUES(${id})`;\n"
                "  const q1 = `SELECT * FROM users WHERE id = ${id}`;\n"
                "  const q2 = String.raw`DELETE FROM users WHERE id = ${id}`;\n"
                "  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
                "}\n"
            )
        })
        sql_lines = sorted(h[1] for h in hits if h[2] == "sql-string-interpolation")
        self.assertEqual(sql_lines, [6, 7, 8])

    def test_constant_exec_and_eval_method_definitions(self) -> None:
        hits = scan({
            "scripts/x.mjs": (
                "import { execSync } from 'node:child_process';\n"
                "const head = execSync('git rev-parse HEAD', { encoding: 'utf8' });\n"
                "const st = execSync(\"git status --porcelain\");\n"
                "export function run(cmd) {\n"
                "  return execSync(`git ${cmd}`);\n"
                "}\n"
            ),
            "src/redis.test.ts": (
                "const fake = {\n"
                "  async eval(script: string, keys: string[]) {\n"
                "    return keys.length;\n"
                "  },\n"
                "};\n"
                "export const r = eval(process.argv[2]);\n"
            ),
        })
        evals = sorted((h[0], h[1]) for h in hits if h[2] == "command-eval-sink")
        self.assertEqual(evals, [("scripts/x.mjs", 5), ("src/redis.test.ts", 6)])

    def test_path_guard_through_helper_parameter(self) -> None:
        hits = scan({
            "src/fs.ts": (
                "import path from 'node:path';\n"
                "export function resolveWithin(baseDir: string, rel: unknown): string | null {\n"
                "  const relative = String(rel ?? '');\n"
                "  const base = path.resolve(baseDir);\n"
                "  const resolved = path.resolve(base, relative);\n"
                "  if (resolved !== base && !resolved.startsWith(base + path.sep)) return null;\n"
                "  return resolved;\n"
                "}\n"
            ),
            "src/route.ts": "import { resolveWithin } from './fs';\nexport function handle(req: any) {\n  return resolveWithin('/data', req.query.f);\n}\n",
        })
        self.assertFalse([h for h in hits if h[2] == "path-traversal-user-input"], hits)

    def test_path_guard_on_derived_variable(self) -> None:
        guarded = (
            "import path from 'node:path';\nimport fs from 'node:fs';\n"
            "export function handler(req: any, res: any) {\n"
            "  const f = req.query.f;\n"
            "  const base = path.resolve('/data');\n"
            "  const resolved = path.resolve(base, f);\n"
            "  if (!resolved.startsWith(base + path.sep)) return res.status(400).end();\n"
            "  res.send(fs.readFileSync(resolved));\n"
            "}\n"
        )
        self.assertFalse([h for h in scan({"src/a.ts": guarded}) if h[2] == "path-traversal-user-input"])
        unguarded = guarded.replace("  if (!resolved.startsWith(base + path.sep)) return res.status(400).end();\n", "")
        self.assertTrue([h for h in scan({"src/a.ts": unguarded}) if h[2] == "path-traversal-user-input"])

    def test_focus_ring_on_nearby_line(self) -> None:
        hits = scan({
            "src/input.tsx": (
                "export function Input({ className }: { className?: string }) {\n"
                "  return (\n"
                "    <input\n"
                "      className={cn(\n"
                "        'flex h-9 w-full rounded-md border outline-none',\n"
                "        'focus-visible:ring-2 focus-visible:ring-ring',\n"
                "        className\n"
                "      )}\n"
                "    />\n"
                "  );\n"
                "}\n"
                "export function Bare() {\n"
                "  return <input className=\"rounded-md border outline-none\" />;\n"
                "}\n"
            )
        })
        self.assertEqual(sorted(h[1] for h in hits if h[2] == "focus-outline-removed"), [13])


if __name__ == "__main__":
    unittest.main()
