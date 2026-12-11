/**
 * Public GitHub repository fetcher for client-side live auditing.
 * Strictly pinned to api.github.com and raw.githubusercontent.com with
 * input validation, AbortController timeouts, and bounded concurrency.
 */

import { shouldScanUploadedPath, type UploadedSourceFile } from './slopScanner';

export interface ParsedGitHubTarget {
  owner: string;
  repo: string;
  branch?: string;
}

export interface GitHubRepoSummary {
  fullName: string;
  branch: string;
  description: string | null;
  topics: string[];
  language: string | null;
  stars: number;
  htmlUrl: string;
  totalTreeFiles: number;
  fetchedFiles: number;
  skippedFiles: number;
}

export interface GitHubFetchResult {
  repo: GitHubRepoSummary;
  files: UploadedSourceFile[];
}

export interface GitHubFetchProgress {
  stage: 'metadata' | 'tree' | 'files';
  completed: number;
  total: number;
  message: string;
}

const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const SAFE_BRANCH_RE = /^[A-Za-z0-9._/-]+$/;
const MAX_FETCH_FILES = 40;
const REQUEST_TIMEOUT_MS = 12000;

export function parseGitHubRepoInput(raw: string): ParsedGitHubTarget | null {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return null;

  // Support shorthand "owner/repo"
  if (!trimmed.includes('://') && !trimmed.startsWith('github.com/')) {
    const parts = trimmed.split('/').filter(Boolean);
    if (parts.length === 2 && SAFE_SEGMENT_RE.test(parts[0]) && SAFE_SEGMENT_RE.test(parts[1])) {
      return {
        owner: parts[0],
        repo: parts[1].replace(/\.git$/i, ''),
      };
    }
    return null;
  }

  const normalizedUrl = trimmed.startsWith('github.com/') ? `https://${trimmed}` : trimmed;
  let parsed: URL;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
  if (parsed.hostname !== 'github.com' && parsed.hostname !== 'www.github.com') return null;

  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.length < 2) return null;

  const owner = segments[0];
  const repo = segments[1].replace(/\.git$/i, '');
  if (!SAFE_SEGMENT_RE.test(owner) || !SAFE_SEGMENT_RE.test(repo)) return null;

  let branch: string | undefined;
  if (segments[2] === 'tree' && segments.length >= 4) {
    const candidate = segments.slice(3).join('/');
    if (SAFE_BRANCH_RE.test(candidate) && !candidate.includes('..')) {
      branch = candidate;
    }
  }

  return { owner, repo, branch };
}

async function fetchWithTimeout(
  url: string,
  externalSignal?: AbortSignal,
  headers?: Record<string, string>,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  try {
    return await fetch(url, {
      signal: controller.signal,
      headers,
    });
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

function filePriority(path: string): number {
  const lower = path.toLowerCase();
  if (lower === 'readme.md') return 0;
  if (lower === 'index.html' || lower === 'package.json' || lower === 'metadata.json') return 1;
  if (lower.endsWith('.css') || lower.endsWith('.scss')) return 2;
  if (/(?:api|server|route|auth|middleware|worker|proxy)/.test(lower)) return 3;
  if (/(?:app\.tsx|main\.tsx|layout\.tsx|page\.tsx|index\.ts)/.test(lower)) return 4;
  return 5;
}

export async function fetchPublicGitHubRepo(
  rawInput: string,
  options: {
    signal?: AbortSignal;
    onProgress?: (progress: GitHubFetchProgress) => void;
  } = {},
): Promise<GitHubFetchResult> {
  const target = parseGitHubRepoInput(rawInput);
  if (!target) {
    throw new Error('Enter a valid public GitHub URL (e.g. https://github.com/owner/repo) or owner/repo shorthand.');
  }

  const { owner, repo } = target;
  const apiHeaders = { Accept: 'application/vnd.github+json' };

  options.onProgress?.({
    stage: 'metadata',
    completed: 0,
    total: 1,
    message: `Fetching repository metadata for ${owner}/${repo}...`,
  });

  const metaRes = await fetchWithTimeout(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    options.signal,
    apiHeaders,
  );

  if (metaRes.status === 404) {
    throw new Error(`Repository "${owner}/${repo}" was not found or is private.`);
  }
  if (metaRes.status === 403 || metaRes.status === 429) {
    throw new Error('GitHub public API rate limit reached (60 req/hr unauthenticated). Wait a few minutes or scan a local folder instead.');
  }
  if (!metaRes.ok) {
    throw new Error(`GitHub API error (${metaRes.status}) while loading repository metadata.`);
  }

  const metaJson = (await metaRes.json()) as {
    full_name?: string;
    default_branch?: string;
    description?: string | null;
    topics?: string[];
    language?: string | null;
    stargazers_count?: number;
    html_url?: string;
  };

  const branch = target.branch || metaJson.default_branch || 'main';

  options.onProgress?.({
    stage: 'tree',
    completed: 0,
    total: 1,
    message: `Reading file tree on branch "${branch}"...`,
  });

  const treeRes = await fetchWithTimeout(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
    options.signal,
    apiHeaders,
  );

  if (!treeRes.ok) {
    throw new Error(`Could not read repository tree on branch "${branch}" (HTTP ${treeRes.status}).`);
  }

  const treeJson = (await treeRes.json()) as {
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const blobs = (treeJson.tree ?? []).filter(
    (entry): entry is { path: string; type: 'blob'; size?: number } =>
      entry.type === 'blob' && typeof entry.path === 'string',
  );

  const candidates = blobs.filter((entry) =>
    shouldScanUploadedPath(entry.path, entry.size ?? 0),
  );

  candidates.sort((a, b) => {
    const pDiff = filePriority(a.path) - filePriority(b.path);
    return pDiff !== 0 ? pDiff : a.path.localeCompare(b.path);
  });

  const selected = candidates.slice(0, MAX_FETCH_FILES);
  const skippedFiles = blobs.length - selected.length;

  const files: UploadedSourceFile[] = [];
  let completed = 0;

  // Bounded concurrency pool (5 parallel raw fetches)
  const concurrency = 5;
  let cursor = 0;

  async function worker() {
    while (cursor < selected.length) {
      if (options.signal?.aborted) return;
      const idx = cursor;
      cursor += 1;
      const item = selected[idx];
      const encodedPath = item.path
        .split('/')
        .map((seg) => encodeURIComponent(seg))
        .join('/');
      const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${encodedPath}`;

      try {
        const res = await fetchWithTimeout(rawUrl, options.signal);
        if (res.ok) {
          const text = await res.text();
          if (!text.includes('\u0000')) {
            files.push({
              path: item.path,
              content: text,
              bytes: item.size ?? text.length,
            });
          }
        }
      } catch (err) {
        if (options.signal?.aborted) throw err;
        // Skip single-file transient fetch failure without aborting the batch
      } finally {
        completed += 1;
        options.onProgress?.({
          stage: 'files',
          completed,
          total: selected.length,
          message: `Scanning ${completed} of ${selected.length} prioritized files...`,
        });
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, selected.length) }, () => worker()));

  return {
    repo: {
      fullName: metaJson.full_name ?? `${owner}/${repo}`,
      branch,
      description: metaJson.description ?? null,
      topics: Array.isArray(metaJson.topics) ? metaJson.topics : [],
      language: metaJson.language ?? null,
      stars: typeof metaJson.stargazers_count === 'number' ? metaJson.stargazers_count : 0,
      htmlUrl: metaJson.html_url ?? `https://github.com/${owner}/${repo}`,
      totalTreeFiles: blobs.length,
      fetchedFiles: files.length,
      skippedFiles,
    },
    files,
  };
}
