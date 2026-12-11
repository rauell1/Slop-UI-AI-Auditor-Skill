#!/usr/bin/env python3
"""Unit tests for incremental --watch caching and --jobs parallel worker parity."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_slop  # noqa: E402


class TestCacheAndJobs(unittest.TestCase):
    def test_watch_cache_reuses_unchanged_and_invalidates_reverse_importers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="slop-cache-") as tmp:
            root = Path(tmp)
            (root / "helper.ts").write_text(
                "export function runSink(val: string) {\n"
                "  return fetch(val, { signal: AbortSignal.timeout(5000) });\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "caller.ts").write_text(
                "import { runSink } from './helper';\n"
                "export function handle(req: any) {\n"
                "  return runSink(req.query.u);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "unrelated.ts").write_text(
                "export function greet(name: string) {\n"
                "  return 'hi ' + name;\n"
                "}\n",
                encoding="utf-8",
            )

            cache = scan_slop._WatchCache()
            r1 = scan_slop.scan_repository(root, cache=cache)
            self.assertEqual([f["rule_id"] for f in r1["findings"]], ["ssrf-user-controlled-url"])
            self.assertEqual(cache.static_cache_hits, 0)

            # Second pass with no changes reuses all static entries and taint parses
            r2 = scan_slop.scan_repository(root, cache=cache)
            self.assertEqual([f["rule_id"] for f in r2["findings"]], ["ssrf-user-controlled-url"])
            self.assertGreaterEqual(cache.static_cache_hits, 3)
            self.assertGreaterEqual(cache.taint_parse_hits, 2)
            self.assertGreaterEqual(cache.taint_summary_hits, 2)

            # Mutate helper.ts so it no longer reaches a sink; caller.ts summary must invalidate
            helper_path = root / "helper.ts"
            helper_path.write_text(
                "export function runSink(val: string) {\n"
                "  return encodeURIComponent(val);\n"
                "}\n",
                encoding="utf-8",
            )
            st = helper_path.stat()
            os.utime(helper_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

            r3 = scan_slop.scan_repository(root, cache=cache)
            self.assertEqual(r3["findings"], [])

    def test_parallel_jobs_matches_single_process(self) -> None:
        with tempfile.TemporaryDirectory(prefix="slop-jobs-") as tmp:
            root = Path(tmp)
            for idx in range(24):
                (root / f"mod_{idx}.ts").write_text(
                    f"export function clean_{idx}(x: number) {{ return x + {idx}; }}\n",
                    encoding="utf-8",
                )
            (root / "sink.ts").write_text(
                "export async function send(u: string) {\n"
                "  return fetch(u, { signal: AbortSignal.timeout(5000) });\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "route.ts").write_text(
                "import { send } from './sink';\n"
                "export function get(req: any) {\n"
                "  return send(req.query.target);\n"
                "}\n",
                encoding="utf-8",
            )
            single = scan_slop.scan_repository(root, jobs=1)
            parallel = scan_slop.scan_repository(root, jobs=2)
            self.assertEqual(single["findings"], parallel["findings"])
            self.assertEqual(single["summary"]["files_scanned"], parallel["summary"]["files_scanned"])


if __name__ == "__main__":
    unittest.main()
