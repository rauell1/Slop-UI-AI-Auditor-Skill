import type { ReactNode } from 'react';
import { type InlineSuppression, type ScanFinding, type Severity } from '../lib/slopScanner';

export type ScannerViewMode = 'snippet' | 'folder' | 'github';
export type SeverityFilter = 'All' | Severity;

interface ScanFindingsPanelProps {
  mode: ScannerViewMode;
  isEmptyInput: boolean;
  isGitHubLoading: boolean;
  activeFindings: ScanFinding[];
  filteredFindings: ScanFinding[];
  suppressions?: InlineSuppression[];
  counts: Record<Severity, number>;
  severityFilter: SeverityFilter;
  activeLocation?: { file: string; line: number } | null;
  onSelectLocation?: (file: string, line: number) => void;
  onChangeSeverityFilter: (filter: SeverityFilter) => void;
  onLoadSampleSnippet: () => void;
  onTriggerFolderPicker: () => void;
  onScanSampleGitHub: () => void;
  /** Export, baseline and progress controls shown under the header. */
  toolbar?: ReactNode;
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

function traceRoleStyle(role: 'source' | 'call' | 'return' | 'sink'): string {
  switch (role) {
    case 'source':
      return 'text-sky-700 dark:text-sky-400';
    case 'call':
      return 'text-slate-700 dark:text-slate-300';
    case 'return':
      return 'text-violet-700 dark:text-violet-400';
    case 'sink':
      return 'text-red-700 dark:text-red-400';
  }
}

export function ScanFindingsPanel({
  mode,
  isEmptyInput,
  isGitHubLoading,
  activeFindings,
  filteredFindings,
  suppressions = [],
  counts,
  severityFilter,
  activeLocation = null,
  onSelectLocation,
  onChangeSeverityFilter,
  onLoadSampleSnippet,
  onTriggerFolderPicker,
  onScanSampleGitHub,
  toolbar,
}: ScanFindingsPanelProps) {
  return (
    <div className="xl:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
          {filteredFindings.length}{' '}
          {filteredFindings.length === 1 ? 'Lead Shown' : 'Leads Shown'}
          {suppressions.length > 0 && (
            <span className="ml-2 font-normal text-slate-500 dark:text-slate-400">
              ({suppressions.length} suppressed inline)
            </span>
          )}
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

      {toolbar}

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
            Checks secrets, SQL/command injection, SSRF, XSS, SSTI, NoSQL and header injection,
            wildcard CORS, stale AI models, missing timeouts/token caps, Performance/SEO gaps, and
            accessibility regressions.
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
          {filteredFindings.map((finding) => {
            const targetFile = finding.file ?? '';
            return (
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
                  {onSelectLocation ? (
                    <button
                      type="button"
                      onClick={() => onSelectLocation(targetFile, finding.line)}
                      className="font-mono text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-2 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 rounded"
                    >
                      {mode !== 'snippet' && finding.file
                        ? `${finding.file}:${finding.line}`
                        : `Line ${finding.line}`}
                    </button>
                  ) : (
                    <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {mode !== 'snippet' && finding.file
                        ? `${finding.file}:${finding.line}`
                        : `Line ${finding.line}`}
                    </span>
                  )}
                </div>

                <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                  {finding.message}
                </p>

                <pre className="mt-2 px-3 py-2 bg-slate-100 dark:bg-slate-950 text-slate-800 dark:text-slate-200 rounded text-xs font-mono overflow-x-auto border border-slate-200/70 dark:border-slate-800">
                  {finding.snippet}
                </pre>

                {finding.trace && finding.trace.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                    <span className="text-slate-500 dark:text-slate-400 font-sans font-medium mr-0.5">
                      Trace:
                    </span>
                    {finding.trace.map((step, sIdx) => {
                      const isSelected =
                        activeLocation !== null &&
                        activeLocation.line === step.line &&
                        (mode === 'snippet' || activeLocation.file === step.file);
                      const stepLoc =
                        mode === 'snippet' ? `L${step.line}` : `${step.file}:${step.line}`;
                      return (
                        <span
                          key={`${step.file}:${step.line}:${step.role}:${sIdx}`}
                          className="inline-flex items-center gap-1.5"
                        >
                          {sIdx > 0 && (
                            <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">
                              -&gt;
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={() => onSelectLocation?.(step.file, step.line)}
                            title={`${step.role}: ${step.label} (${stepLoc})`}
                            className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                              isSelected
                                ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 border-slate-900 dark:border-slate-100'
                                : 'bg-slate-50 dark:bg-slate-950/70 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-400 dark:hover:border-slate-600'
                            }`}
                          >
                            <span
                              className={
                                isSelected ? 'font-semibold' : `font-semibold ${traceRoleStyle(step.role)}`
                              }
                            >
                              {step.role}
                            </span>
                            <span className="opacity-80">{step.label}</span>
                            <span className="opacity-65 tabular-nums">({stepLoc})</span>
                          </button>
                        </span>
                      );
                    })}
                  </div>
                )}

                <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
                  <span className="font-medium text-slate-800 dark:text-slate-200">
                    Fix direction:{' '}
                  </span>
                  {finding.remediation}
                </p>
              </div>
            );
          })}
        </div>
      )}

      {suppressions.length > 0 && (
        <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 px-4 py-3">
          <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Inline Suppressions ({suppressions.length})
          </p>
          <ul className="mt-1.5 space-y-1 text-xs font-mono text-slate-600 dark:text-slate-400">
            {suppressions.map((sup, idx) => (
              <li key={`${sup.file}:${sup.line}:${sup.ruleId}:${idx}`} className="flex flex-wrap gap-x-2">
                <span className="text-slate-800 dark:text-slate-200">
                  {mode !== 'snippet' ? `${sup.file}:${sup.line}` : `Line ${sup.line}`}
                </span>
                <span>{sup.ruleId}</span>
                <span className="font-sans text-slate-500 dark:text-slate-400">
                  Reason: {sup.reason}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
