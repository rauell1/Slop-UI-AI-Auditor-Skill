import { type ChangeEvent, useRef, useState } from 'react';
import { FileJson, FileUp, ShieldCheck, Square } from 'lucide-react';
import {
  buildBaseline,
  buildJsonReport,
  formatBaseline,
  formatSarif,
  parseBaseline,
  toCliFinding,
  sortCliFindings,
} from '../lib/exportFormats';
import type { InlineSuppression, ScanFinding, ScanProgress } from '../lib/slopScanner';

interface ScanToolbarProps {
  /** Findings after the baseline filter (what the JSON and SARIF exports contain). */
  findings: ScanFinding[];
  /** Findings before the baseline filter (what "Download baseline" records). */
  allFindings: ScanFinding[];
  suppressions: InlineSuppression[];
  filesScanned: number;
  scanning: boolean;
  progress: ScanProgress | null;
  cancelled: boolean;
  onCancel?: () => void;
  baselineName: string | null;
  baselineHidden: number;
  onLoadBaseline: (fingerprints: Set<string>, name: string) => void;
  onClearBaseline: () => void;
}

function download(name: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const buttonClass =
  'inline-flex items-center gap-1.5 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 hover:border-slate-400 disabled:opacity-45 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100';

export function ScanToolbar({
  findings,
  allFindings,
  suppressions,
  filesScanned,
  scanning,
  progress,
  cancelled,
  onCancel,
  baselineName,
  baselineHidden,
  onLoadBaseline,
  onClearBaseline,
}: ScanToolbarProps) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [baselineError, setBaselineError] = useState<string | null>(null);
  const empty = allFindings.length === 0;

  const handleBaselineFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
      onLoadBaseline(parseBaseline(await file.text()), file.name);
      setBaselineError(null);
    } catch (err) {
      setBaselineError(err instanceof Error ? err.message : 'Could not read baseline file');
    }
  };

  const pct = progress && progress.total ? Math.round((progress.done / progress.total) * 100) : 0;

  return (
    <div className="px-5 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2 text-xs">
      {scanning ? (
        <div className="flex items-center gap-2 mr-auto" role="status" aria-live="polite">
          <span className="text-slate-700 dark:text-slate-300 tabular-nums">
            {progress?.phase === 'files'
              ? `Scanning files ${progress.done} / ${progress.total}`
              : `Tracing request input across ${progress?.total ?? 0} files`}
          </span>
          <span className="w-24 h-1.5 rounded bg-slate-200 dark:bg-slate-800 overflow-hidden" aria-hidden="true">
            <span className="block h-full bg-slate-900 dark:bg-slate-100" style={{ width: `${pct}%` }} />
          </span>
          {onCancel && (
            <button type="button" onClick={onCancel} className={buttonClass}>
              <Square className="w-3 h-3" aria-hidden="true" /> Cancel
            </button>
          )}
        </div>
      ) : (
        <span className="mr-auto text-slate-500 dark:text-slate-400">
          {cancelled
            ? 'Scan cancelled.'
            : baselineName
              ? `Baseline ${baselineName}: ${baselineHidden} known ${baselineHidden === 1 ? 'finding' : 'findings'} hidden`
              : 'Export matches scan_slop.py output.'}
          {baselineError && <span className="ml-2 text-red-700 dark:text-red-400">{baselineError}</span>}
        </span>
      )}

      <button
        type="button"
        disabled={scanning || empty}
        className={buttonClass}
        onClick={() =>
          download(
            'slop-report.json',
            `${JSON.stringify(buildJsonReport(findings, suppressions, filesScanned), null, 2)}\n`,
            'application/json',
          )
        }
      >
        <FileJson className="w-3 h-3" aria-hidden="true" /> JSON
      </button>
      <button
        type="button"
        disabled={scanning || empty}
        className={buttonClass}
        onClick={() =>
          download('slop.sarif', `${formatSarif(sortCliFindings(findings.map(toCliFinding)))}\n`, 'application/sarif+json')
        }
      >
        <FileJson className="w-3 h-3" aria-hidden="true" /> SARIF
      </button>
      <button
        type="button"
        disabled={scanning || empty}
        className={buttonClass}
        onClick={async () =>
          download(
            '.slop-baseline.json',
            formatBaseline(await buildBaseline(sortCliFindings(allFindings.map(toCliFinding)))),
            'application/json',
          )
        }
      >
        <ShieldCheck className="w-3 h-3" aria-hidden="true" /> Download baseline
      </button>
      {baselineName ? (
        <button type="button" className={buttonClass} onClick={onClearBaseline}>
          Clear baseline
        </button>
      ) : (
        <button type="button" className={buttonClass} onClick={() => fileRef.current?.click()}>
          <FileUp className="w-3 h-3" aria-hidden="true" /> Load baseline
        </button>
      )}
      <input
        ref={fileRef}
        type="file"
        accept=".json,application/json"
        className="hidden"
        aria-label="Load baseline file"
        onChange={handleBaselineFile}
      />
    </div>
  );
}
