import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanProjectFiles } from '../src/lib/slopScanner';
import { BENCHMARK_FIXTURES } from '../src/lib/scannerBenchmark';

interface ParityCase {
  name: string;
  files: Record<string, string>;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const casesPath = path.join(repoRoot, 'tests', 'parity', 'cases.json');
const parityCases: ParityCase[] = JSON.parse(fs.readFileSync(casesPath, 'utf8'));

function dumpCase(name: string, files: Record<string, string>): void {
  const entries = Object.entries(files).map(([filePath, content]) => ({
    path: filePath,
    content,
    bytes: Buffer.byteLength(content, 'utf8'),
  }));
  const report = scanProjectFiles(entries);
  const lines = Array.from(
    new Set(report.findings.map((f) => `${f.file}:${f.line}:${f.ruleId}:${f.severity}`)),
  ).sort();
  console.log(`=== ${name} ===`);
  for (const line of lines) {
    console.log(line);
  }
}

for (const item of parityCases) {
  dumpCase(`parity:${item.name}`, item.files);
}

const PY_AST_ONLY_FIXTURES = new Set(['py-sql-fstring', 'py-debug-mode']);

for (const fx of BENCHMARK_FIXTURES) {
  if (PY_AST_ONLY_FIXTURES.has(fx.id)) continue;
  const files: Record<string, string> = { [fx.filename]: fx.content };
  if (fx.extraFiles) {
    for (const extra of fx.extraFiles) {
      files[extra.path] = extra.content;
    }
  }
  dumpCase(`web-bench:${fx.id}`, files);
}
