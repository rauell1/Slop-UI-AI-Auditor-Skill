import { type FormEvent } from 'react';
import {
  AlertCircle,
  ExternalLink,
  GitBranch,
  Globe,
  Loader2,
  RotateCcw,
  Star,
  X,
} from 'lucide-react';
import {
  type GitHubFetchProgress,
  type GitHubFetchResult,
} from '../lib/githubScanner';

interface GitHubRepoInputPanelProps {
  repoInput: string;
  onRepoInputChange: (value: string) => void;
  onScanSubmit: (target?: string) => void;
  onCancel: () => void;
  isLoading: boolean;
  progress: GitHubFetchProgress | null;
  error: string | null;
  result: GitHubFetchResult | null;
}

const SAMPLE_REPOS = ['pmndrs/zustand', 'honojs/hono'] as const;

export function GitHubRepoInputPanel({
  repoInput,
  onRepoInputChange,
  onScanSubmit,
  onCancel,
  isLoading,
  progress,
  error,
  result,
}: GitHubRepoInputPanelProps) {
  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!isLoading && repoInput.trim()) {
      onScanSubmit();
    }
  };

  const progressPercent =
    progress && progress.stage === 'files' && progress.total > 0
      ? Math.round((progress.completed / progress.total) * 100)
      : progress?.stage === 'tree'
        ? 15
        : progress?.stage === 'metadata'
          ? 5
          : 0;

  return (
    <div className="p-5 space-y-4">
      <form onSubmit={handleSubmit} className="space-y-3">
        <div>
          <label
            htmlFor="github-repo-input"
            className="block text-xs font-medium text-slate-700 dark:text-slate-300"
          >
            Public GitHub Repository URL or <code className="font-mono">owner/repo</code>
          </label>
          <div className="mt-1.5 flex items-center gap-2">
            <input
              id="github-repo-input"
              type="text"
              value={repoInput}
              onChange={(e) => onRepoInputChange(e.target.value)}
              placeholder="https://github.com/owner/repo"
              spellCheck={false}
              className="flex-1 min-w-0 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
            />
            {isLoading ? (
              <button
                type="button"
                onClick={onCancel}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Cancel</span>
              </button>
            ) : (
              <button
                type="submit"
                disabled={!repoInput.trim()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
              >
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Scan Repo</span>
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-1.5">
            <span>Try sample:</span>
            {SAMPLE_REPOS.map((sample) => (
              <button
                key={sample}
                type="button"
                disabled={isLoading}
                onClick={() => {
                  onRepoInputChange(sample);
                  onScanSubmit(sample);
                }}
                className="font-mono text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 hover:text-slate-950 dark:hover:text-white disabled:opacity-45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 rounded-xs"
              >
                {sample}
              </button>
            ))}
          </div>
          <span>Up to 40 prioritized files</span>
        </div>
      </form>

      {isLoading && progress && (
        <div
          className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 space-y-2"
          role="status"
          aria-live="polite"
        >
          <div className="flex items-center justify-between gap-2 text-xs text-slate-700 dark:text-slate-300">
            <span className="inline-flex items-center gap-2 min-w-0 truncate">
              <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
              <span className="truncate">{progress.message}</span>
            </span>
            <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
              {progressPercent}%
            </span>
          </div>
          <div className="h-1.5 w-full bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-slate-900 dark:bg-slate-100 transition-all duration-150"
              style={{ width: `${Math.max(progressPercent, 8)}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div
          className="p-3.5 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-800 dark:text-red-300 space-y-2"
          role="alert"
        >
          <div className="flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <p className="leading-5">{error}</p>
          </div>
          <button
            type="button"
            onClick={() => onScanSubmit()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-red-900 dark:text-red-200 bg-white dark:bg-slate-900 border border-red-200 dark:border-red-900 rounded hover:bg-red-50 dark:hover:bg-red-950/50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {result && (
        <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between gap-2">
              <a
                href={result.repo.htmlUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-mono font-semibold text-slate-900 dark:text-slate-100 hover:underline min-w-0 truncate"
              >
                <span className="truncate">{result.repo.fullName}</span>
                <ExternalLink className="w-3 h-3 shrink-0 text-slate-400" aria-hidden="true" />
              </a>
              <span className="inline-flex items-center gap-2 font-mono text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                <span className="inline-flex items-center gap-1">
                  <GitBranch className="w-3 h-3" aria-hidden="true" />
                  {result.repo.branch}
                </span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1">
                  <Star className="w-3 h-3" aria-hidden="true" />
                  {result.repo.stars.toLocaleString()}
                </span>
              </span>
            </div>

            <div className="space-y-1">
              <div>
                <span className="font-medium text-slate-700 dark:text-slate-300">About: </span>
                {result.repo.description ? (
                  <span className="text-slate-600 dark:text-slate-400">
                    {result.repo.description}
                  </span>
                ) : (
                  <span className="text-amber-700 dark:text-amber-400 font-medium">
                    Missing GitHub description (set via About gear or gh repo edit)
                  </span>
                )}
              </div>
              <div>
                <span className="font-medium text-slate-700 dark:text-slate-300">Topics: </span>
                {result.repo.topics.length > 0 ? (
                  <span className="font-mono text-slate-600 dark:text-slate-400">
                    {result.repo.topics.join(', ')}
                  </span>
                ) : (
                  <span className="text-amber-700 dark:text-amber-400 font-medium">
                    None configured (add topics for discoverability)
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300 tabular-nums">
              Scanned Remote Files ({result.files.length} of {result.repo.totalTreeFiles})
            </div>
            <ul className="max-h-56 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md text-xs font-mono">
              {result.files.map((file) => (
                <li
                  key={file.path}
                  className="px-3 py-1.5 flex items-center justify-between gap-2 text-slate-700 dark:text-slate-300"
                >
                  <span className="truncate">{file.path}</span>
                  <span className="text-slate-400 tabular-nums shrink-0">
                    {file.content.split('\n').length}L
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
