/**
 * Checks that the workbench exports (JSON findings, SARIF, baseline) equal the CLI output
 * for every parity case and benchmark fixture. Metadata, timestamps and tool versions are not compared.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildBaseline, buildJsonReport, formatBaseline, formatSarif } from '../src/lib/exportFormats';
import { BENCHMARK_FIXTURES } from '../src/lib/scannerBenchmark';
import { scanProjectFiles } from '../src/lib/slopScanner';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PY_AST_ONLY_FIXTURES = new Set(['py-sql-fstring', 'py-debug-mode']);

const cases: { name: string; files: Record<string, string> }[] = [];
for (const item of JSON.parse(fs.readFileSync(path.join(repoRoot, 'tests', 'parity', 'cases.json'), 'utf8'))) {
  cases.push({ name: `parity:${item.name}`, files: item.files });
}
for (const fx of BENCHMARK_FIXTURES) {
  if (PY_AST_ONLY_FIXTURES.has(fx.id)) continue;
  const files: Record<string, string> = { [fx.filename]: fx.content };
  for (const extra of fx.extraFiles ?? []) files[extra.path] = extra.content;
  cases.push({ name: `web-bench:${fx.id}`, files });
}

const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'slop-export-')), 'cases.json');
fs.writeFileSync(tmp, JSON.stringify(cases));
const cli = JSON.parse(
  execFileSync('python3', [path.join(repoRoot, 'skills/slop-ui-ai-auditor/tests/export_dump.py'), tmp], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  }),
);

let failures = 0;
const fail = (name: string, what: string, expected: string, actual: string) => {
  failures += 1;
  const exp = expected.split('\n');
  const act = actual.split('\n');
  const at = exp.findIndex((l, i) => l !== act[i]);
  console.log(`FAIL ${name} (${what}) first difference at line ${at + 1}:\n  cli: ${exp[at]}\n  web: ${act[at]}`);
};

for (const c of cases) {
  const files = Object.entries(c.files).map(([p, content]) => ({ path: p, content, bytes: Buffer.byteLength(content) }));
  const report = scanProjectFiles(files);
  const json = buildJsonReport(report.findings, report.suppressions ?? [], files.length);
  const want = cli[c.name];
  const wantFindings = JSON.stringify(want.findings, null, 2);
  const gotFindings = JSON.stringify(json.findings, null, 2);
  if (wantFindings !== gotFindings) fail(c.name, 'json findings', wantFindings, gotFindings);
  const wantSupp = JSON.stringify(want.suppressions, null, 2);
  const gotSupp = JSON.stringify(json.suppressions, null, 2);
  if (wantSupp !== gotSupp) fail(c.name, 'json suppressions', wantSupp, gotSupp);
  const sarif = formatSarif(json.findings);
  if (want.sarif !== sarif) fail(c.name, 'sarif', want.sarif, sarif);
  const baseline = formatBaseline(await buildBaseline(json.findings));
  if (want.baseline !== baseline) fail(c.name, 'baseline', want.baseline, baseline);
}

console.log(`${cases.length} cases, ${failures} export mismatches`);
process.exit(failures ? 1 : 0);
