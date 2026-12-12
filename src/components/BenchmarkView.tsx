import { useMemo, useState } from 'react';
import { Check, Copy, Play } from 'lucide-react';
import {
  runClientBenchmark,
  type BenchmarkFixtureKind,
  type BenchmarkSummary,
} from '../lib/scannerBenchmark';

type CaseFilter = 'all' | BenchmarkFixtureKind;

const BENCHMARK_CLI =
  'python3 .agents/skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py --scale-files 500';
const RUNTIME_VERIFY_CLI =
  'node .agents/skills/slop-ui-ai-auditor/scripts/verify_runtime.mjs http://localhost:3000';

export function BenchmarkView() {
  const [scaleFiles, setScaleFiles] = useState<number>(500);
  const [result, setResult] = useState<BenchmarkSummary>(() => runClientBenchmark(500));
  const [filter, setFilter] = useState<CaseFilter>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const visibleCases = useMemo(() => {
    if (filter === 'all') return result.cases;
    return result.cases.filter((c) => c.kind === filter);
  }, [result.cases, filter]);

  const handleRun = (targetScale = scaleFiles) => {
    setScaleFiles(targetScale);
    setResult(runClientBenchmark(targetScale));
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch (err) {
      console.warn('Clipboard copy unavailable:', err);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Scanner Accuracy &amp; Throughput Benchmarks
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Empirically verify rule precision, recall, README domain/brand detection, and multi-file
            scan throughput in your browser, or run the Python AST benchmark and Node runtime
            verifier in CI.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md"
            role="group"
            aria-label="Synthetic repository size"
          >
            {([200, 500, 1000] as const).map((count) => (
              <button
                key={count}
                type="button"
                onClick={() => handleRun(count)}
                className={`px-2.5 py-1.5 text-xs font-mono tabular-nums rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  scaleFiles === count
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {count} files
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => handleRun(scaleFiles)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Re-run Suite</span>
          </button>
        </div>
      </div>

      {/* 4-column KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Precision</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {result.precision}%
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            TP {result.tp} · FP {result.fp}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Recall</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {result.recall}%
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            TN {result.tn} · FN {result.fn}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">F1 &amp; Domain Check</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {result.f1}%
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            README + Brand: {result.domainBrandPassed ? 'Passed' : 'Failed'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Browser Throughput</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {result.filesPerSec.toLocaleString()} f/s
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {result.scaleFiles} files in {result.scaleElapsedMs} ms · {result.cleanTreeFalsePositives} FP
          </div>
        </div>
      </section>

      {/* Fixture Matrix Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            Rule Fixture Suite ({result.passedCases} / {result.totalCases} Passed)
          </div>

          <div className="inline-flex items-center gap-1 text-xs">
            {(
              [
                { id: 'all', label: `All (${result.totalCases})` },
                {
                  id: 'must_catch',
                  label: `Must Catch (${result.cases.filter((c) => c.kind === 'must_catch').length})`,
                },
                {
                  id: 'must_ignore',
                  label: `Must Ignore (${result.cases.filter((c) => c.kind === 'must_ignore').length})`,
                },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  filter === tab.id
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50/60 dark:bg-slate-950/40 border-b border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-semibold">Case</th>
                <th className="px-5 py-2.5 font-semibold">Type</th>
                <th className="px-5 py-2.5 font-semibold">Expected</th>
                <th className="px-5 py-2.5 font-semibold">Observed</th>
                <th className="px-5 py-2.5 font-semibold">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {visibleCases.map((item) => (
                <tr key={item.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-5 py-3">
                    <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                      {item.id}
                    </div>
                    <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {item.description}
                    </div>
                  </td>
                  <td className="px-5 py-3 whitespace-nowrap text-slate-600 dark:text-slate-400">
                    {item.kind === 'must_catch' ? 'Must catch' : 'Must ignore'}
                  </td>
                  <td className="px-5 py-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {item.expectedRule ?? 'None'}
                  </td>
                  <td className="px-5 py-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {item.matchedRules.length > 0 ? item.matchedRules.join(', ') : 'None'}
                  </td>
                  <td className="px-5 py-3 whitespace-nowrap font-semibold">
                    <span
                      className={
                        item.passed
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-700 dark:text-red-400'
                      }
                    >
                      {item.passed ? 'Pass' : 'Fail'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* CLI Benchmark + Runtime Verification Commands */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
        <div className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              CLI Python AST + Cross-File Taint Benchmark Harness (156 fixtures + 3,000-file graph throughput)
            </div>
            <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto">
              {BENCHMARK_CLI}
            </code>
          </div>
          <button
            type="button"
            onClick={() => handleCopy('bench-cli', BENCHMARK_CLI)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            {copiedKey === 'bench-cli' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Command</span>
              </>
            )}
          </button>
        </div>

        <div className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Live Runtime Security Headers, SEO, TTFB &amp; Playwright Overflow Verifier
            </div>
            <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto">
              {RUNTIME_VERIFY_CLI}
            </code>
          </div>
          <button
            type="button"
            onClick={() => handleCopy('runtime-cli', RUNTIME_VERIFY_CLI)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            {copiedKey === 'runtime-cli' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Command</span>
              </>
            )}
          </button>
        </div>
      </section>
    </div>
  );
}
