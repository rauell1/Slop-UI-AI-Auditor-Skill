import { type ChangeEvent, type DragEvent, useMemo, useRef, useState } from 'react';
import { ArrowRight, Check, Copy, Download, FolderUp, Trash2, Upload } from 'lucide-react';
import {
  formatMultiFileMarkdownReport,
  SAMPLE_FIXTURES,
  scanCodeSnippet,
  scanProjectFiles,
  shouldScanUploadedPath,
  type MultiFileScanReport,
  type ScanFinding,
  type Severity,
  type UploadedSourceFile,
} from '../lib/slopScanner';
import { triggerDownload } from '../lib/zip';

interface ScannerSandboxViewProps {
  onApplyDetectedDomain: (blueprintId: string) => void;
}

type ScannerMode = 'snippet' | 'folder';
type SeverityFilter = 'All' | Severity;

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

export function ScannerSandboxView({ onApplyDetectedDomain }: ScannerSandboxViewProps) {
  const [mode, setMode] = useState<ScannerMode>('snippet');
  const [selectedFixtureId, setSelectedFixtureId] = useState<string>(SAMPLE_FIXTURES[0].id);
  const [filename, setFilename] = useState<string>(SAMPLE_FIXTURES[0].filename);
  const [code, setCode] = useState<string>(SAMPLE_FIXTURES[0].code);
  const [copiedReport, setCopiedReport] = useState(false);

  // Multi-file / Folder scan state
  const [uploadedFiles, setUploadedFiles] = useState<UploadedSourceFile[]>([]);
  const [skippedCount, setSkippedCount] = useState(0);
  const [isScanningFiles, setIsScanningFiles] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');

  const folderInputRef = useRef<HTMLInputElement>(null);
  const filesInputRef = useRef<HTMLInputElement>(null);

  const snippetFindings: ScanFinding[] = useMemo(
    () => scanCodeSnippet(filename, code),
    [filename, code],
  );

  const multiFileReport: MultiFileScanReport | null = useMemo(() => {
    if (uploadedFiles.length === 0) return null;
    return scanProjectFiles(uploadedFiles, skippedCount);
  }, [uploadedFiles, skippedCount]);

  const activeFindings = mode === 'snippet' ? snippetFindings : (multiFileReport?.findings ?? []);

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'All') return activeFindings;
    return activeFindings.filter((f) => f.severity === severityFilter);
  }, [activeFindings, severityFilter]);

  const counts = useMemo(() => {
    const acc: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const f of activeFindings) acc[f.severity] += 1;
    return acc;
  }, [activeFindings]);

  const handleLoadFixture = (fixtureId: string) => {
    const fixture = SAMPLE_FIXTURES.find((f) => f.id === fixtureId);
    if (!fixture) return;
    setMode('snippet');
    setSelectedFixtureId(fixture.id);
    setFilename(fixture.filename);
    setCode(fixture.code);
    setSeverityFilter('All');
  };

  const handleClear = () => {
    if (mode === 'snippet') {
      setSelectedFixtureId('');
      setFilename('src/example.ts');
      setCode('');
    } else {
      setUploadedFiles([]);
      setSkippedCount(0);
    }
    setSeverityFilter('All');
  };

  const ingestFileList = async (fileList: FileList | File[]) => {
    const rawFiles = Array.from(fileList);
    if (rawFiles.length === 0) return;
    setIsScanningFiles(true);
    setMode('folder');
    setSeverityFilter('All');

    const accepted: UploadedSourceFile[] = [];
    let skipped = 0;

    for (const file of rawFiles) {
      const relPath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      if (!shouldScanUploadedPath(relPath, file.size)) {
        skipped += 1;
        continue;
      }
      try {
        const text = await file.text();
        // Skip binary-looking buffers containing null bytes
        if (text.includes('\u0000')) {
          skipped += 1;
          continue;
        }
        accepted.push({ path: relPath, content: text, bytes: file.size });
      } catch {
        skipped += 1;
      }
    }

    setUploadedFiles(accepted);
    setSkippedCount(skipped);
    setIsScanningFiles(false);
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    if (event.target.files) {
      void ingestFileList(event.target.files);
    }
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    if (event.dataTransfer.files && event.dataTransfer.files.length > 0) {
      void ingestFileList(event.dataTransfer.files);
    }
  };

  const buildMarkdownReport = (): string => {
    if (mode === 'folder' && multiFileReport) {
      return formatMultiFileMarkdownReport(multiFileReport);
    }
    const lines = [
      `## Pre-Scan Leads for \`${filename}\``,
      '',
      `Total: ${snippetFindings.length} (Critical: ${counts.Critical}, High: ${counts.High}, Medium: ${counts.Medium}, Low: ${counts.Low})`,
      '',
      '| Severity | Line | Rule | Finding | Recommended Fix |',
      '| :--- | :--- | :--- | :--- | :--- |',
      ...snippetFindings.map(
        (f) =>
          `| **${f.severity}** | L${f.line} | \`${f.ruleId}\` | ${f.message} | ${f.remediation} |`,
      ),
    ];
    return lines.join('\n');
  };

  const handleCopyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(buildMarkdownReport());
      setCopiedReport(true);
      setTimeout(() => setCopiedReport(false), 1800);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleDownloadReport = (format: 'md' | 'json') => {
    if (format === 'md') {
      triggerDownload(
        new Blob([buildMarkdownReport()], { type: 'text/markdown' }),
        'slop-audit-report.md',
      );
      return;
    }
    const payload =
      mode === 'folder' && multiFileReport
        ? multiFileReport
        : { filename, counts, findings: snippetFindings };
    triggerDownload(
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
      'slop-audit-report.json',
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Deterministic Security, SEO &amp; Slop Scanner
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Run the exact rules from{' '}
            <code className="font-mono text-xs text-slate-800 dark:text-slate-200">
              scripts/scan_slop.py
            </code>{' '}
            locally in your browser—either against a single code snippet or an entire uploaded
            project folder with zero data leaving your device.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            disabled={activeFindings.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            {copiedReport ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Copied Report</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Markdown</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => handleDownloadReport('md')}
            disabled={activeFindings.length === 0 && !multiFileReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>.md</span>
          </button>

          <button
            type="button"
            onClick={() => handleDownloadReport('json')}
            disabled={activeFindings.length === 0 && !multiFileReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>.json</span>
          </button>

          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Mode switcher + Sample fixtures */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div
          className="inline-flex items-center p-1 bg-slate-100 dark:bg-slate-800 rounded-md self-start"
          role="tablist"
          aria-label="Scanner input mode"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'snippet'}
            onClick={() => {
              setMode('snippet');
              setSeverityFilter('All');
            }}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
              mode === 'snippet'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Single Snippet
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'folder'}
            onClick={() => {
              setMode('folder');
              setSeverityFilter('All');
            }}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
              mode === 'folder'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Project Folder / Multi-File
          </button>
        </div>

        {mode === 'snippet' && (
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md">
            {SAMPLE_FIXTURES.map((fixture) => (
              <button
                key={fixture.id}
                type="button"
                onClick={() => handleLoadFixture(fixture.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  selectedFixtureId === fixture.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {fixture.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Multi-file auto-detected Domain & Brand Profile banner */}
      {mode === 'folder' && multiFileReport && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span>{multiFileReport.scannedFiles} files scanned</span>
              <span aria-hidden="true">·</span>
              <span>{multiFileReport.totalLines.toLocaleString()} lines</span>
              {multiFileReport.skippedFiles > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{multiFileReport.skippedFiles} skipped (deps/binaries)</span>
                </>
              )}
            </div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {multiFileReport.domainDetection.blueprint
                ? `Detected Industry: ${multiFileReport.domainDetection.blueprint.name}`
                : 'Industry Domain: Undetermined (include README.md for auto-detection)'}
            </div>
            {multiFileReport.domainDetection.matchedKeywords.length > 0 && (
              <div className="text-xs text-slate-600 dark:text-slate-400">
                Matched cues: {multiFileReport.domainDetection.matchedKeywords.join(', ')}
              </div>
            )}
            {multiFileReport.brandColors.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400">Extracted CSS brand colors:</span>
                {multiFileReport.brandColors.map((hex) => (
                  <span
                    key={hex}
                    className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-700 dark:text-slate-300"
                  >
                    <span
                      className="w-3 h-3 rounded-xs border border-slate-300 dark:border-slate-700 inline-block"
                      style={{ backgroundColor: hex }}
                      aria-hidden="true"
                    />
                    {hex}
                  </span>
                ))}
              </div>
            )}
          </div>

          {multiFileReport.domainDetection.blueprint && (
            <button
              type="button"
              onClick={() => onApplyDetectedDomain(multiFileReport.domainDetection.blueprint!.id)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <span>Open Matched Blueprint</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </section>
      )}

      {/* Main Split: Input (Snippet or Folder Dropzone) + Findings */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left input column */}
        <div className="xl:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          {mode === 'snippet' ? (
            <>
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-between gap-3">
                <label
                  htmlFor="scanner-filename"
                  className="text-xs font-medium text-slate-600 dark:text-slate-400 shrink-0"
                >
                  File path
                </label>
                <input
                  id="scanner-filename"
                  type="text"
                  value={filename}
                  onChange={(e) => {
                    setSelectedFixtureId('');
                    setFilename(e.target.value);
                  }}
                  className="flex-1 min-w-0 px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
                />
              </div>
              <div className="p-4">
                <label htmlFor="scanner-code" className="sr-only">
                  Source code to scan
                </label>
                <textarea
                  id="scanner-code"
                  value={code}
                  onChange={(e) => {
                    setSelectedFixtureId('');
                    setCode(e.target.value);
                  }}
                  rows={18}
                  spellCheck={false}
                  placeholder="Paste TypeScript, React, Python, HTML, Go, or CSS code here..."
                  className="w-full p-3.5 font-mono text-xs leading-6 text-slate-100 bg-slate-950 rounded-md border border-slate-800 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100 resize-y"
                />
                <div className="mt-2.5 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  <span>{code ? code.split('\n').length : 0} lines</span>
                  <span>Instant deterministic scan</span>
                </div>
              </div>
            </>
          ) : (
            <div className="p-5 space-y-4">
              <input
                ref={folderInputRef}
                type="file"
                multiple
                webkitdirectory=""
                onChange={handleFileChange}
                className="hidden"
                aria-label="Select a local project folder to scan"
              />
              <input
                ref={filesInputRef}
                type="file"
                multiple
                onChange={handleFileChange}
                className="hidden"
                aria-label="Select multiple source files to scan"
              />

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={`p-6 rounded-lg border border-dashed text-center transition-colors ${
                  isDragging
                    ? 'border-slate-900 dark:border-slate-100 bg-slate-100/70 dark:bg-slate-800/60'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-950/40'
                }`}
              >
                <FolderUp
                  className="w-7 h-7 mx-auto text-slate-400 dark:text-slate-500"
                  aria-hidden="true"
                />
                <p className="mt-2.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                  {isScanningFiles ? 'Scanning local files...' : 'Drop project files or choose a folder'}
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-xs mx-auto">
                  100% local in-browser scan. Automatically skips <code className="font-mono">node_modules</code>,{' '}
                  <code className="font-mono">.git</code>, build artifacts, and binaries.
                </p>
                <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => folderInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
                  >
                    <FolderUp className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Select Folder</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => filesInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
                  >
                    <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Select Files</span>
                  </button>
                </div>
              </div>

              {uploadedFiles.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Loaded Source Files ({uploadedFiles.length})
                  </div>
                  <ul className="max-h-64 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md text-xs font-mono">
                    {uploadedFiles.slice(0, 80).map((f) => (
                      <li
                        key={f.path}
                        className="px-3 py-1.5 flex items-center justify-between gap-2 text-slate-700 dark:text-slate-300"
                      >
                        <span className="truncate">{f.path}</span>
                        <span className="text-slate-400 tabular-nums shrink-0">
                          {f.content.split('\n').length}L
                        </span>
                      </li>
                    ))}
                    {uploadedFiles.length > 80 && (
                      <li className="px-3 py-1.5 text-slate-500 dark:text-slate-400">
                        + {uploadedFiles.length - 80} more files scanned
                      </li>
                    )}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right findings column */}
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
                  onClick={() => setSeverityFilter(tab.id)}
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

          {(mode === 'snippet' && !code.trim()) || (mode === 'folder' && uploadedFiles.length === 0) ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {mode === 'snippet'
                  ? 'Paste code or pick a sample fixture.'
                  : 'Select a project folder or drop source files on the left.'}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Checks secrets, SQL/command injection, wildcard CORS, unsafe HTML/token storage,
                stale AI models, missing timeouts/token caps, Performance/SEO gaps, and
                accessibility regressions.
              </p>
              {mode === 'snippet' ? (
                <button
                  type="button"
                  onClick={() => handleLoadFixture(SAMPLE_FIXTURES[0].id)}
                  className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
                >
                  Load Insecure API Sample
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => folderInputRef.current?.click()}
                  className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
                >
                  Choose Local Project Folder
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
                      {mode === 'folder' && finding.file ? `${finding.file}:${finding.line}` : `Line ${finding.line}`}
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
      </div>
    </div>
  );
}
