import { type ScanFinding, type Severity } from '../lib/slopScanner';

export type ScannerViewMode = 'snippet' | 'folder' | 'github';
export type SeverityFilter = 'All' | Severity;

interface ScanFindingsPanelProps {
  mode: ScannerViewMode;
  isEmptyInput: boolean;
  isGitHubLoading: boolean;
  activeFindings: ScanFinding[];
  filteredFindings: ScanFinding[];
  counts: Record<Severity, number>;
  severityFilter: SeverityFilter;
  onChangeSeverityFilter: (filter: SeverityFilter) => void;
  onLoadSampleSnippet: () => void;
  onTriggerFolderPicker: () => void;
  onScanSampleGitHub: () => void;
}

function severityStyle(severity: Severity): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-700 dark:text-red-400 font-semibold';
    case 'High':
      return 'text-amber-700 dark:text-amber-400 font-semibold';
    case 'Medium':
      return 'text-slate-700 dark:text-slate-300 font-medium';
    case 'Low':
      return 'text-slate-500 dark:text-slate-400 font-medium';
  }
}

export function ScanFindingsPanel({
  mode,
  isEmptyInput,
  isGitHubLoading,
  activeFindings,
  filteredFindings,
  counts,
  severityFilter,
  onChangeSeverityFilter,
  onLoadSampleSnippet,
  onTriggerFolderPicker,
  onScanSampleGitHub,
}: ScanFindingsPanelProps) {
  return (
    <div className="xl:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
          {filteredFindings.length}{' '}
          {filteredFindings.length === 1 ? 'Lead Shown' : 'Leads Shown'}
        </div>

        <div className="flex flex-wrap items-center gap-1 text-xs font-mono tabular-nums">
          {(
            [
              { id: 'All', label: `All (${activeFindings.length})` },
              { id: 'Critical', label: `Critical (${counts.Critical})` },
              { id: 'High', label: `High (${counts.High})` },
              { id: 'Medium', label: `Medium (${counts.Medium})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => onChangeSeverityFilter(tab.id)}
              className={`px-2 py-1 rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                severityFilter === tab.id
                  ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 font-medium'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {isEmptyInput ? (
        <div className="p-10 text-center">
          <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
            {mode === 'snippet'
              ? 'Paste code or pick a sample fixture.'
              : mode === 'folder'
                ? 'Connect a live folder or drop source files on the left.'
                : 'Enter any public GitHub URL or owner/repo on the left.'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
            Checks secrets, SQL/command injection, wildcard CORS, unsafe HTML/token storage, stale
            AI models, missing timeouts/token caps, Performance/SEO gaps, and accessibility
            regressions.
          </p>
          {mode === 'snippet' ? (
            <button
              type="button"
              onClick={onLoadSampleSnippet}
              className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              Load Insecure API Sample
            </button>
          ) : mode === 'folder' ? (
            <button
              type="button"
              onClick={onTriggerFolderPicker}
              className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              Choose Local Project Folder
            </button>
          ) : (
            <button
              type="button"
              disabled={isGitHubLoading}
              onClick={onScanSampleGitHub}
              className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white disabled:opacity-45 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              Scan Sample Repo (pmndrs/zustand)
            </button>
          )}
        </div>
      ) : filteredFindings.length === 0 ? (
        <div className="p-10 text-center">
          <p className="text-sm font-medium text-emerald-700 dark:text-emerald-400">
            {activeFindings.length === 0
              ? 'No deterministic leads triggered.'
              : `No ${severityFilter} findings matched.`}
          </p>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 max-w-md mx-auto">
            {activeFindings.length === 0
              ? 'Proceed to manual architectural review using the Security, Performance & SEO, AI Slop, and 21st-Century UI/UX checklists.'
              : 'Switch severity filter back to All to inspect other leads.'}
          </p>
        </div>
      ) : (
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {filteredFindings.map((finding) => (
            <div
              key={finding.id}
              className="p-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={severityStyle(finding.severity)}>{finding.severity}</span>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                    ·
                  </span>
                  <span className="text-slate-600 dark:text-slate-400">{finding.category}</span>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                    ·
                  </span>
                  <code className="font-mono text-slate-700 dark:text-slate-300">
                    {finding.ruleId}
                  </code>
                </div>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {mode !== 'snippet' && finding.file
                    ? `${finding.file}:${finding.line}`
                    : `Line ${finding.line}`}
                </span>
              </div>

              <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                {finding.message}
              </p>

              <pre className="mt-2 px-3 py-2 bg-slate-100 dark:bg-slate-950 text-slate-800 dark:text-slate-200 rounded text-xs font-mono overflow-x-auto border border-slate-200/70 dark:border-slate-800">
                {finding.snippet}
              </pre>

              <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
                <span className="font-medium text-slate-800 dark:text-slate-200">
                  Fix direction:{' '}
                </span>
                {finding.remediation}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
