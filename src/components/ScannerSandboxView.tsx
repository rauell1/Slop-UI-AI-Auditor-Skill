import {
  type ChangeEvent,
  type DragEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { ArrowRight, Check, Copy, Download, Trash2, X } from 'lucide-react';
import {
  diffSignatures,
  pickLocalDirectoryHandle,
  readDirectoryTree,
  supportsLiveFolderWatch,
  type DirectoryHandleLike,
} from '../lib/folderWatch';
import {
  fetchPublicGitHubRepo,
  type GitHubFetchProgress,
  type GitHubFetchResult,
} from '../lib/githubScanner';
import {
  formatMultiFileMarkdownReport,
  SAMPLE_FIXTURES,
  shouldScanUploadedPath,
  type InlineSuppression,
  type MultiFileScanReport,
  type ScanFinding,
  type Severity,
  type UploadedSourceFile,
} from '../lib/slopScanner';
import { fingerprintFindings } from '../lib/exportFormats';
import { useProjectScan, useSnippetScan } from '../lib/useScanWorker';
import { triggerDownload } from '../lib/zip';
import { GitHubRepoInputPanel } from './GitHubRepoPanel';
import { LocalFolderWatchPanel } from './LocalFolderWatchPanel';
import { ScanToolbar } from './ScanToolbar';
import { buildJsonReport } from '../lib/exportFormats';
import {
  ScanFindingsPanel,
  type ScannerViewMode,
  type SeverityFilter,
} from './ScanFindingsPanel';

interface ScannerSandboxViewProps {
  onApplyDetectedDomain: (blueprintId: string) => void;
}

function formatClockTime(date: Date): string {
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function ScannerSandboxView({ onApplyDetectedDomain }: ScannerSandboxViewProps) {
  const [mode, setMode] = useState<ScannerViewMode>('snippet');
  const [selectedFixtureId, setSelectedFixtureId] = useState<string>(SAMPLE_FIXTURES[0].id);
  const [filename, setFilename] = useState<string>(SAMPLE_FIXTURES[0].filename);
  const [code, setCode] = useState<string>(SAMPLE_FIXTURES[0].code);
  const [copiedReport, setCopiedReport] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');

  // Local folder upload + Live Folder Watch state
  const [uploadedFiles, setUploadedFiles] = useState<UploadedSourceFile[]>([]);
  const [skippedCount, setSkippedCount] = useState(0);
  const [isScanningFiles, setIsScanningFiles] = useState(false);
  const [isDragging, setIsDragging] = useState(false);

  const [watchHandle, setWatchHandle] = useState<DirectoryHandleLike | null>(null);
  const [isWatching, setIsWatching] = useState(false);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [lastChangedFiles, setLastChangedFiles] = useState<number>(0);
  const [watchNotice, setWatchNotice] = useState<string | null>(null);

  const watchSignatureRef = useRef<Map<string, number>>(new Map());
  const watchPollingRef = useRef(false);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const filesInputRef = useRef<HTMLInputElement>(null);
  const snippetTextareaRef = useRef<HTMLTextAreaElement>(null);
  const [inspectedLocation, setInspectedLocation] = useState<{ file: string; line: number } | null>(
    null,
  );

  // Live public GitHub Repo Scanner state
  const [githubInput, setGithubInput] = useState('');
  const [githubLoading, setGithubLoading] = useState(false);
  const [githubProgress, setGithubProgress] = useState<GitHubFetchProgress | null>(null);
  const [githubError, setGithubError] = useState<string | null>(null);
  const [githubResult, setGithubResult] = useState<GitHubFetchResult | null>(null);
  const githubAbortRef = useRef<AbortController | null>(null);

  const liveWatchAvailable = useMemo(() => supportsLiveFolderWatch(), []);

  useEffect(() => {
    return () => {
      githubAbortRef.current?.abort();
    };
  }, []);

  const syncWatchedFolder = useCallback(
    async (handle: DirectoryHandleLike, forceUpdate: boolean) => {
      if (watchPollingRef.current) return;
      watchPollingRef.current = true;
      try {
        const result = await readDirectoryTree(handle);
        const changed = diffSignatures(watchSignatureRef.current, result.signature);
        if (forceUpdate || changed > 0) {
          watchSignatureRef.current = result.signature;
          setUploadedFiles(result.files);
          setSkippedCount(result.skipped);
          setLastSyncedAt(formatClockTime(new Date()));
          setLastChangedFiles(forceUpdate ? 0 : changed);
        }
      } catch (_err) {
        setIsWatching(false);
        setWatchNotice(
          'Lost read permission to the connected folder. Click "Connect Live Folder" to re-authorize.',
        );
      } finally {
        watchPollingRef.current = false;
      }
    },
    [],
  );

  useEffect(() => {
    if (!watchHandle || !isWatching) return;
    const intervalId = window.setInterval(() => {
      void syncWatchedFolder(watchHandle, false);
    }, 2000);
    return () => {
      window.clearInterval(intervalId);
    };
  }, [watchHandle, isWatching, syncWatchedFolder]);

  // All scanning runs in Web Workers so large folders never block the UI.
  const { findings: snippetFindings, suppressions: snippetSuppressions } = useSnippetScan(filename, code);
  const folderScan = useProjectScan(uploadedFiles, skippedCount);
  const githubScan = useProjectScan(githubResult?.files ?? null, githubResult?.repo.skippedFiles ?? 0);
  const multiFileReport: MultiFileScanReport | null = folderScan.report;
  const githubReport: MultiFileScanReport | null = githubScan.report;
  const activeScan = mode === 'folder' ? folderScan : mode === 'github' ? githubScan : null;

  const activeMultiReport =
    mode === 'folder' ? multiFileReport : mode === 'github' ? githubReport : null;

  const activeFindings =
    mode === 'snippet' ? snippetFindings : (activeMultiReport?.findings ?? []);

  const activeSuppressions =
    mode === 'snippet' ? snippetSuppressions : (activeMultiReport?.suppressions ?? []);

  const activeSourceFiles = useMemo(() => {
    if (mode === 'folder') return uploadedFiles;
    if (mode === 'github') return githubResult?.files ?? [];
    return [];
  }, [mode, uploadedFiles, githubResult]);

  // Go, PHP, Ruby, Java and Kotlin get same-function taint only (no cross-file flows), so say so when they dominate.
  const otherLanguageShare = useMemo(() => {
    const code = activeSourceFiles.filter((f) => /\.(?:go|php|rb|java|kt|ts|tsx|js|jsx|mjs|cjs|py|vue|svelte)$/i.test(f.path));
    if (!code.length) return 0;
    return code.filter((f) => /\.(?:go|php|rb|java|kt)$/i.test(f.path)).length / code.length;
  }, [activeSourceFiles]);

  const inspectedSource = useMemo(() => {
    if (!inspectedLocation || mode === 'snippet') return null;
    const normTarget = inspectedLocation.file.replace(/\\/g, '/').replace(/^\.\//, '');
    const match = activeSourceFiles.find((f) => {
      const norm = f.path.replace(/\\/g, '/').replace(/^\.\//, '');
      return norm === normTarget || norm.endsWith(`/${normTarget}`);
    });
    if (!match) return null;
    const allLines = match.content.split('\n');
    const startLine = Math.max(1, inspectedLocation.line - 8);
    const endLine = Math.min(allLines.length, inspectedLocation.line + 8);
    const slice = allLines.slice(startLine - 1, endLine).map((text, idx) => ({
      lineNumber: startLine + idx,
      text,
    }));
    return { path: match.path, targetLine: inspectedLocation.line, lines: slice };
  }, [inspectedLocation, mode, activeSourceFiles]);

  const handleSelectLocation = useCallback(
    (file: string, line: number) => {
      setInspectedLocation({ file, line });
      if (mode === 'snippet' && snippetTextareaRef.current) {
        const lines = code.split('\n');
        const clamped = Math.max(1, Math.min(line, lines.length));
        let startOffset = 0;
        for (let k = 0; k < clamped - 1; k += 1) startOffset += lines[k].length + 1;
        const endOffset = startOffset + (lines[clamped - 1]?.length ?? 0);
        const ta = snippetTextareaRef.current;
        ta.focus();
        ta.setSelectionRange(startOffset, endOffset);
        const lineHeight = 24;
        ta.scrollTop = Math.max(0, (clamped - 4) * lineHeight);
      }
    },
    [mode, code],
  );

  // A loaded baseline (from the CLI's --write-baseline or "Download baseline") hides known findings.
  const [baseline, setBaseline] = useState<{ fps: Set<string>; name: string } | null>(null);
  const [fingerprints, setFingerprints] = useState<Map<string, string> | null>(null);
  useEffect(() => {
    if (!baseline) {
      setFingerprints(null);
      return undefined;
    }
    let live = true;
    void fingerprintFindings(activeFindings).then((fps) => {
      if (live) setFingerprints(fps);
    });
    return () => {
      live = false;
    };
  }, [baseline, activeFindings]);

  const baselineFiltered = useMemo(() => {
    if (!baseline || !fingerprints) return activeFindings;
    return activeFindings.filter((f) => !baseline.fps.has(fingerprints.get(f.id) ?? ''));
  }, [activeFindings, baseline, fingerprints]);

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'All') return baselineFiltered;
    return baselineFiltered.filter((f) => f.severity === severityFilter);
  }, [baselineFiltered, severityFilter]);

  const counts = useMemo(() => {
    const acc: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const f of baselineFiltered) acc[f.severity] += 1;
    return acc;
  }, [baselineFiltered]);

  const handleLoadFixture = (fixtureId: string) => {
    const fixture = SAMPLE_FIXTURES.find((f) => f.id === fixtureId);
    if (!fixture) return;
    setMode('snippet');
    setSelectedFixtureId(fixture.id);
    setFilename(fixture.filename);
    setCode(fixture.code);
    setSeverityFilter('All');
  };

  const handleDisconnectWatch = () => {
    setWatchHandle(null);
    setIsWatching(false);
    setLastSyncedAt(null);
    setLastChangedFiles(0);
    watchSignatureRef.current = new Map();
  };

  const handleClear = () => {
    if (mode === 'snippet') {
      setSelectedFixtureId('');
      setFilename('src/example.ts');
      setCode('');
    } else if (mode === 'folder') {
      handleDisconnectWatch();
      setUploadedFiles([]);
      setSkippedCount(0);
      setWatchNotice(null);
    } else {
      githubAbortRef.current?.abort();
      setGithubLoading(false);
      setGithubProgress(null);
      setGithubError(null);
      setGithubResult(null);
    }
    setSeverityFilter('All');
    setInspectedLocation(null);
  };

  const handleConnectLiveFolder = async () => {
    setWatchNotice(null);
    try {
      const handle = await pickLocalDirectoryHandle();
      setIsScanningFiles(true);
      setMode('folder');
      setSeverityFilter('All');
      setWatchHandle(handle);
      setIsWatching(true);
      watchSignatureRef.current = new Map();
      await syncWatchedFolder(handle, true);
    } catch (err) {
      const errorName = err instanceof Error ? err.name : '';
      if (errorName === 'AbortError') {
        return;
      }
      if (errorName === 'SecurityError') {
        setWatchNotice(
          'Live Folder Watch is blocked inside cross-origin preview frames. Open the app in its own tab to watch live, use "Select Folder" below, or run `python3 scripts/scan_slop.py . --watch`.',
        );
      } else {
        setWatchNotice(
          err instanceof Error
            ? err.message
            : 'Could not open local folder picker. Use "Select Folder" below instead.',
        );
      }
    } finally {
      setIsScanningFiles(false);
    }
  };

  const ingestFileList = async (fileList: FileList | File[]) => {
    const rawFiles = Array.from(fileList);
    if (rawFiles.length === 0) return;
    handleDisconnectWatch();
    setWatchNotice(null);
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
        if (text.includes('\u0000')) {
          skipped += 1;
          continue;
        }
        accepted.push({ path: relPath, content: text, bytes: file.size });
      } catch (_err) {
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

  const handleScanGitHub = async (overrideTarget?: string) => {
    const target = (overrideTarget ?? githubInput).trim();
    if (!target) return;

    githubAbortRef.current?.abort();
    const controller = new AbortController();
    githubAbortRef.current = controller;

    setMode('github');
    setSeverityFilter('All');
    setGithubError(null);
    setGithubLoading(true);
    setGithubProgress({
      stage: 'metadata',
      completed: 0,
      total: 1,
      message: `Connecting to GitHub for ${target}...`,
    });

    try {
      const result = await fetchPublicGitHubRepo(target, {
        signal: controller.signal,
        onProgress: setGithubProgress,
      });
      if (!controller.signal.aborted) {
        setGithubResult(result);
      }
    } catch (err) {
      if (controller.signal.aborted) {
        return;
      }
      setGithubError(
        err instanceof Error ? err.message : 'Failed to fetch repository from GitHub.',
      );
    } finally {
      if (githubAbortRef.current === controller) {
        setGithubLoading(false);
        setGithubProgress(null);
      }
    }
  };

  const handleCancelGitHub = () => {
    githubAbortRef.current?.abort();
    setGithubLoading(false);
    setGithubProgress(null);
  };

  const buildMarkdownReport = (): string => {
    if (mode !== 'snippet' && activeMultiReport) {
      const base = formatMultiFileMarkdownReport(activeMultiReport);
      if (mode === 'github' && githubResult) {
        const repoMeta = [
          `> **GitHub Repository:** ${githubResult.repo.fullName} (branch \`${githubResult.repo.branch}\`)`,
          `> **About Description:** ${githubResult.repo.description || 'Missing'}`,
          `> **Topics:** ${githubResult.repo.topics.length > 0 ? githubResult.repo.topics.join(', ') : 'None configured'}`,
          '',
        ].join('\n');
        return `${repoMeta}${base}`;
      }
      return base;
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
    } catch (err) {
      console.warn('Clipboard copy unavailable:', err);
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
    // Same shape as `scan_slop.py --format json` (and the toolbar JSON export), so every JSON download matches the CLI.
    const payload = buildJsonReport(
      baselineFiltered,
      activeSuppressions,
      mode === 'snippet' ? 1 : (activeMultiReport?.scannedFiles ?? 0),
      mode === 'github' && githubResult ? githubResult.repo.fullName : 'browser-upload',
    );
    triggerDownload(
      new Blob([`${JSON.stringify(payload, null, 2)}\n`], { type: 'application/json' }),
      'slop-audit-report.json',
    );
  };

  const isEmptyInput =
    (mode === 'snippet' && !code.trim()) ||
    (mode === 'folder' && uploadedFiles.length === 0) ||
    (mode === 'github' && !githubResult);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Real-Time Security, SEO &amp; Slop Scanner
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Run deterministic rules from{' '}
            <code className="font-mono text-xs text-slate-800 dark:text-slate-200">
              scripts/scan_slop.py
            </code>{' '}
            against a snippet, a live-watched local project folder, or any public GitHub repository.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            disabled={activeFindings.length === 0 && !activeMultiReport}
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
            disabled={activeFindings.length === 0 && !activeMultiReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>.md</span>
          </button>

          <button
            type="button"
            onClick={() => handleDownloadReport('json')}
            disabled={activeFindings.length === 0 && !activeMultiReport}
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
          className="inline-flex flex-wrap items-center p-1 bg-slate-100 dark:bg-slate-800 rounded-md self-start"
          role="tablist"
          aria-label="Scanner input mode"
        >
          {(
            [
              { id: 'snippet', label: 'Single Snippet' },
              { id: 'folder', label: 'Local Folder / Watch' },
              { id: 'github', label: 'GitHub Repo URL' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={mode === tab.id}
              onClick={() => {
                setMode(tab.id);
                setSeverityFilter('All');
                setInspectedLocation(null);
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                mode === tab.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {tab.label}
            </button>
          ))}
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

      {/* Auto-detected Domain & Brand Profile banner */}
      {mode !== 'snippet' && activeMultiReport && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span>{activeMultiReport.scannedFiles} files scanned</span>
              <span aria-hidden="true">·</span>
              <span>{activeMultiReport.totalLines.toLocaleString()} lines</span>
              {activeMultiReport.skippedFiles > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{activeMultiReport.skippedFiles} skipped</span>
                </>
              )}
            </div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {activeMultiReport.domainDetection.blueprint
                ? `Detected Industry: ${activeMultiReport.domainDetection.blueprint.name}`
                : 'Industry Domain: Undetermined (include README.md for auto-detection)'}
            </div>
            {activeMultiReport.domainDetection.matchedKeywords.length > 0 && (
              <div className="text-xs text-slate-600 dark:text-slate-400">
                Matched cues: {activeMultiReport.domainDetection.matchedKeywords.join(', ')}
              </div>
            )}
            {activeMultiReport.brandColors.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400">Extracted CSS brand colors:</span>
                {activeMultiReport.brandColors.map((hex) => (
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

          {activeMultiReport.domainDetection.blueprint && (
            <button
              type="button"
              onClick={() => onApplyDetectedDomain(activeMultiReport.domainDetection.blueprint!.id)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <span>Open Matched Blueprint</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </section>
      )}

      {/* Main Split: Input + Findings */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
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
                  ref={snippetTextareaRef}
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
          ) : mode === 'github' ? (
            <GitHubRepoInputPanel
              repoInput={githubInput}
              onRepoInputChange={setGithubInput}
              onScanSubmit={handleScanGitHub}
              onCancel={handleCancelGitHub}
              isLoading={githubLoading}
              progress={githubProgress}
              error={githubError}
              result={githubResult}
            />
          ) : (
            <LocalFolderWatchPanel
              folderInputRef={folderInputRef}
              filesInputRef={filesInputRef}
              isDragging={isDragging}
              isScanningFiles={isScanningFiles}
              liveWatchAvailable={liveWatchAvailable}
              watchHandle={watchHandle}
              isWatching={isWatching}
              lastSyncedAt={lastSyncedAt}
              lastChangedFiles={lastChangedFiles}
              watchNotice={watchNotice}
              uploadedFiles={uploadedFiles}
              onDragStateChange={setIsDragging}
              onDrop={handleDrop}
              onFileChange={handleFileChange}
              onConnectLiveFolder={handleConnectLiveFolder}
              onToggleWatch={() => setIsWatching((prev) => !prev)}
              onManualRescan={() => {
                if (watchHandle) void syncWatchedFolder(watchHandle, true);
              }}
              onDisconnectWatch={handleDisconnectWatch}
            />
          )}

          {inspectedSource && (
            <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100">
              <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2 text-xs font-mono">
                <span className="truncate text-slate-200">
                  {inspectedSource.path}:{inspectedSource.targetLine}
                </span>
                <button
                  type="button"
                  onClick={() => setInspectedLocation(null)}
                  aria-label="Close source inspector"
                  className="p-1 text-slate-400 hover:text-white rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-100"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
              <div className="overflow-x-auto py-2 text-xs font-mono leading-5">
                {inspectedSource.lines.map((row) => (
                  <div
                    key={row.lineNumber}
                    className={`flex px-3 ${
                      row.lineNumber === inspectedSource.targetLine
                        ? 'bg-amber-500/20 text-amber-100'
                        : 'text-slate-300'
                    }`}
                  >
                    <span className="w-10 shrink-0 select-none text-right pr-3 text-slate-500 tabular-nums">
                      {row.lineNumber}
                    </span>
                    <span className="whitespace-pre">{row.text || ' '}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <ScanFindingsPanel
          mode={mode}
          isEmptyInput={isEmptyInput}
          isGitHubLoading={githubLoading}
          activeFindings={baselineFiltered}
          filteredFindings={filteredFindings}
          suppressions={activeSuppressions}
          counts={counts}
          severityFilter={severityFilter}
          activeLocation={inspectedLocation}
          onSelectLocation={handleSelectLocation}
          onChangeSeverityFilter={setSeverityFilter}
          onLoadSampleSnippet={() => handleLoadFixture(SAMPLE_FIXTURES[0].id)}
          onTriggerFolderPicker={() => folderInputRef.current?.click()}
          onScanSampleGitHub={() => {
            setGithubInput('pmndrs/zustand');
            void handleScanGitHub('pmndrs/zustand');
          }}
          toolbar={
            <>
              {otherLanguageShare >= 0.5 && (
                <p className="px-5 py-2 border-b border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
                  Most of this code is Go, PHP, Ruby, Java or Kotlin. For these languages the scanner follows request
                  input within one function only, not across files, so review helpers and services by hand.
                </p>
              )}
              <ScanToolbar
                findings={baselineFiltered}
                allFindings={activeFindings}
                suppressions={activeSuppressions}
                filesScanned={mode === 'snippet' ? 1 : (activeMultiReport?.scannedFiles ?? 0)}
                scanning={activeScan?.scanning ?? false}
                progress={activeScan?.progress ?? null}
                cancelled={activeScan?.cancelled ?? false}
                onCancel={activeScan?.cancel}
                baselineName={baseline?.name ?? null}
                baselineHidden={activeFindings.length - baselineFiltered.length}
                onLoadBaseline={(fps, name) => setBaseline({ fps, name })}
                onClearBaseline={() => setBaseline(null)}
              />
            </>
          }
        />
      </div>
    </div>
  );
}
