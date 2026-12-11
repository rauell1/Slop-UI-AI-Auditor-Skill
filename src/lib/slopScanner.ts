/**
 * Client-side deterministic scanner mirroring `scripts/scan_slop.py`
 * covering security/API vulnerabilities, AI slop, AI integration safety,
 * Performance/SEO, and 21st-century UI/UX & accessibility regressions.
 */

import {
  detectDomainFromText,
  extractBrandColorsFromText,
  type DomainDetectionResult,
} from './domainBlueprints';
import {
  analyzeRepositoryTaint,
  analyzeRequestTaintFull,
  blankNonCode,
  posixNorm,
  type TaintAnalysis,
  type TaintTraceStep,
} from './requestTaint';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface InlineSuppression {
  file: string;
  line: number;
  ruleId: string;
  reason: string;
}

export interface ScanFinding {
  id: string;
  file?: string;
  severity: Severity;
  category: string;
  ruleId: string;
  line: number;
  message: string;
  remediation: string;
  snippet: string;
  trace?: TaintTraceStep[];
}

export interface UploadedSourceFile {
  path: string;
  content: string;
  bytes: number;
}

export interface MultiFileScanReport {
  scannedFiles: number;
  skippedFiles: number;
  totalLines: number;
  findings: ScanFinding[];
  suppressions?: InlineSuppression[];
  bySeverity: Record<Severity, number>;
  domainDetection: DomainDetectionResult;
  brandColors: string[];
}

interface RuleDefinition {
  ruleId: string;
  severity: Severity;
  category: string;
  message: string;
  remediation: string;
  pattern: RegExp;
  extensions?: string[];
}

const IGNORED_PATH_SEGMENTS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.wrangler',
  '.turbo',
  '.vercel',
  '.cache',
  'coverage',
  'venv',
  '.venv',
  '__pycache__',
  'target',
  'vendor',
  'Pods',
  '.gradle',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.rb',
  '.php',
  '.java',
  '.kt',
  '.swift',
  '.dart',
  '.vue',
  '.svelte',
  '.astro',
  '.css',
  '.scss',
  '.sass',
  '.less',
  '.html',
  '.json',
  '.md',
  '.toml',
  '.yaml',
  '.yml',
  '.sql',
]);

const MAX_UPLOAD_FILE_BYTES = 512 * 1024;

const DUPLICATE_NAME_RE =
  /(?:^|[._-])(v2|v3|old|bak|backup|copy|legacy|temp|tmp|new|unused)(?:[._-]|$)/i;

// Structural SQL statement start: requires a column list or table name so English
// prose such as "Select a file from the list" does not match.
const SQL_STATEMENT = String.raw`(?:SELECT\s+(?:DISTINCT\s+)?(?:\*|[\w.*()]+(?:\s+AS\s+\w+)?(?:\s*,\s*[\w.*()]+(?:\s+AS\s+\w+)?)*)\s+FROM\s|INSERT\s+INTO\s|UPDATE\s+[\w.]+\s+SET\s|DELETE\s+FROM\s)`;

const LINE_RULES: RuleDefinition[] = [
  // --- Security & API Vulnerabilities ---
  {
    ruleId: 'secret-literal',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Possible hardcoded API key or provider secret literal',
    remediation: 'Move credentials to server-side environment variables and rotate any exposed key immediately.',
    pattern: /(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16})/,
  },
  {
    ruleId: 'client-secret-env',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Secret-like environment variable exposed with a client-public prefix',
    remediation: 'Route privileged API calls through a backend or edge proxy using server-only environment variables.',
    pattern: /\b(?:VITE|NEXT_PUBLIC|PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|SERVICE_ROLE)\b/,
  },
  {
    ruleId: 'sql-string-interpolation',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Possible SQL query string interpolation or concatenation',
    remediation: 'Use parameterized queries or prepared statements (`$1`, `?`, or typed ORM query builders) exclusively.',
    pattern: new RegExp(
      String.raw`(?:\.(?:query|execute|raw)\s*\(\s*\x60[^\x60]*\$\{` +
        String.raw`|(["'])\s*${SQL_STATEMENT}(?:(?!\1).)*\1\s*\+(?!\s*["'\x60])` +
        String.raw`|\x60[^\x60]*\b${SQL_STATEMENT}[^\x60]*\$\{` +
        String.raw`|\bf(["'])(?:(?!\2).)*\b${SQL_STATEMENT}(?:(?!\2).)*\{` +
        String.raw`|(["'])\s*${SQL_STATEMENT}(?:(?!\3).)*\3\s*(?:%|\.format\s*\())`,
      'i',
    ),
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'shell-command-interpolation',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Shell command built from interpolated or concatenated input',
    remediation: 'Use `execFile`/`spawn` with an argv array (no shell) and validate each argument against an allowlist.',
    pattern:
      /(?:(?<![.\w$])|\b(?:child_process|childProcess|cp)\.)exec\s*\(\s*(?:`[^`]*\$\{|(["'])(?:(?!\1).)*\1\s*\+|[A-Za-z_$][\w$.]*\s*\+)/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    ruleId: 'path-traversal-user-input',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Filesystem path built from request input (path traversal)',
    remediation: 'Resolve the path, confirm it stays inside an allowed base directory, and reject `..` segments and absolute paths.',
    pattern:
      /\b(?:sendFile|download|readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|open|send_file|FileResponse|path\.join|path\.resolve|os\.path\.join)\s*\((?![^\n]*\b(?:root\s*:|basename\s*\(|secure_filename\s*\())[^\n]*\b(?:req|request)\.(?:query|params|body|args|form|values|files)\b/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'ssrf-user-controlled-url',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Outbound request URL taken directly from request input (SSRF)',
    remediation: 'Parse the URL, allow only `https:`, check the host against an allowlist, and block private/link-local IP ranges.',
    pattern:
      /\b(?:fetch|(?:got|needle|request|axios|superagent)(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request)|requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|urlopen)\s*\(\s*(?:`\$\{\s*)?(?:req|request)\.(?:query|params|body|args|form|values|json)\b/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'reflected-cors-origin',
    severity: 'High',
    category: 'Security & API',
    message: 'CORS reflects any request Origin (often with credentials)',
    remediation: 'Compare the Origin against an explicit allowlist before echoing it, and never combine reflection with credentials.',
    pattern:
      /(?:Access-Control-Allow-Origin["'`]\]?\s*[,:=]\s*(?:req|request)\.(?:headers|header|get)\b[^\n]*origin|\borigin\s*:\s*\(?\s*\w+\s*,\s*(\w+)\s*\)?\s*=>\s*\1\s*\(\s*null\s*,\s*(?:true|\w+)\s*\)|\bCORS\s*\(\s*\w+\s*,(?![^\n]*\b(?:origins|resources)\s*=)[^\n]*supports_credentials\s*=\s*True)/i,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'debug-mode-enabled',
    severity: 'High',
    category: 'Security & API',
    message: 'Debug mode hard-enabled (exposes stack traces and debug consoles in production)',
    remediation: 'Drive debug mode from an environment variable that defaults to off in production.',
    pattern: /(?:\.run\s*\([^\n]*\bdebug\s*=\s*True\b|^\s*DEBUG\s*=\s*True\b)/,
    extensions: ['.py'],
  },
  {
    ruleId: 'command-eval-sink',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Dynamic eval or shell execution sink detected',
    remediation: 'Avoid `eval`/`new Function` and shell execution; if invoking binaries, pass argument arrays with strict allowlists.',
    pattern:
      /(?:\beval\s*\(|\bnew\s+Function\s*\(|\bexecSync\s*\(|\bchild_process\b[^\n]*\bexec\s*\(|\bos\.system\s*\(|shell\s*=\s*True\b)/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'hardcoded-auth-secret-fallback',
    severity: 'Critical',
    category: 'Security & API',
    message: 'Weak hardcoded fallback for JWT or session signing secret',
    remediation: 'Require a high-entropy server environment variable (or secure runtime random key in dev) with zero hardcoded literal fallbacks.',
    pattern:
      /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|COOKIE_SECRET)\s*(?:\|\||\?\?)\s*["'`][^"'`]+["'`]/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
  },
  {
    ruleId: 'wildcard-cors',
    severity: 'High',
    category: 'Security & API',
    message: 'Wildcard CORS policy detected on API surface',
    remediation: 'Restrict CORS to an explicit allowlist of trusted origins; never use `*` on authenticated or credentialed endpoints.',
    pattern:
      /(?:Access-Control-Allow-Origin["'`]?\s*[,:]\s*["'`]\*["'`]|\bcors\s*\(\s*\)|\borigin\s*:\s*(?:["'`]\*["'`]|true\b))/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.toml', '.json'],
  },
  {
    ruleId: 'dangerous-html',
    severity: 'High',
    category: 'Security & API',
    message: 'Raw HTML injection sink found; verify strict sanitization (especially for AI or user output)',
    remediation: 'Render safe native components or sanitize untrusted HTML/Markdown with a vetted sanitizer before injection.',
    pattern: /(?:dangerouslySetInnerHTML|v-html\s*=|\{@html\b|innerHTML\s*=|document\.write\s*\()/,
  },
  {
    ruleId: 'unsafe-js-url',
    severity: 'High',
    category: 'Security & API',
    message: 'Possible `javascript:` URI scheme detected in link or media attribute',
    remediation: 'Validate dynamic URLs and restrict schemes strictly to `https:` and `http:`.',
    pattern: /(?:href|src)\s*=\s*["'`]\s*javascript:/i,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte', '.html'],
  },
  {
    ruleId: 'localstorage-token',
    severity: 'High',
    category: 'Security & API',
    message: 'Auth/session token stored in browser storage (`localStorage`/`sessionStorage`)',
    remediation: 'Keep bearer tokens in memory or use `HttpOnly; Secure` session cookies with CSRF/Origin protection.',
    pattern:
      /\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`][^"'`]*(?:token|jwt|auth|session)[^"'`]*["'`]/i,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte'],
  },
  {
    ruleId: 'tls-verification-disabled',
    severity: 'High',
    category: 'Security & API',
    message: 'TLS certificate verification explicitly disabled',
    remediation: 'Re-enable TLS verification so outbound API and database traffic cannot be intercepted.',
    pattern:
      /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["'`]?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/,
  },
  // --- AI Slop & Broken Fixes ---
  {
    ruleId: 'empty-catch',
    severity: 'High',
    category: 'Broken Fix',
    message: 'Empty catch/except block silently swallows runtime or API failures',
    remediation: 'Handle the failure explicitly: surface actionable user feedback, log structured context, or return an accurate error status.',
    pattern: /(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b)/,
  },
  {
    ruleId: 'noop-handler',
    severity: 'High',
    category: 'AI Slop',
    message: 'No-op UI event handler detected (dead click or half-wired fix)',
    remediation: 'Wire the handler to real state/mutation logic or remove the dead control from the UI.',
    pattern:
      /\bon[A-Z][A-Za-z]+\s*=\s*\{\s*(?:\(\s*[^)]*\s*\)\s*=>\s*(?:\{\s*\}|null|undefined)|function\s*\([^)]*\)\s*\{\s*\})\s*\}/,
    extensions: ['.tsx', '.jsx', '.ts', '.js', '.vue', '.svelte'],
  },
  {
    ruleId: 'focus-outline-removed',
    severity: 'High',
    category: 'UI/UX & A11y',
    message: 'Focus outline removed without a visible `:focus-visible` or `focus:ring` replacement',
    remediation: 'Pair `outline-none` with an accessible focus ring such as `focus-visible:ring-2 focus-visible:ring-slate-900`.',
    pattern: /\boutline-none\b(?![^\n]*(?:focus-visible|focus:ring))/,
    extensions: ['.tsx', '.jsx', '.vue', '.svelte', '.html', '.css', '.scss'],
  },
  {
    ruleId: 'stale-model-id',
    severity: 'Medium',
    category: 'AI Integration',
    message: 'Potentially stale or deprecated LLM model identifier',
    remediation: 'Update to a current supported model ID stored in a single centralized config constant.',
    pattern:
      /["'`](?:gpt-3\.5-turbo[^"'`]*|text-davinci-[^"'`]*|gemini-1\.0-[^"'`]*|gemini-pro|claude-2(?:\.\d)?|claude-instant-[^"'`]*)["'`]/,
  },
  {
    ruleId: 'type-escape-hatch',
    severity: 'Medium',
    category: 'Broken Fix',
    message: 'Type safety escape hatch (`as any`, `@ts-ignore`, `# type: ignore`) may hide contract drift',
    remediation: 'Replace the escape hatch with explicit interfaces and runtime schema validation (e.g. Zod or Pydantic).',
    pattern: /(?:\bas\s+any\b|@ts-ignore\b|@ts-nocheck\b|#\s*type:\s*ignore\b)/,
    extensions: ['.ts', '.tsx', '.py'],
  },
  {
    ruleId: 'todo-stub',
    severity: 'Medium',
    category: 'AI Slop',
    message: 'Leftover TODO/FIXME/HACK or unimplemented stub marker',
    remediation: 'Finish the missing implementation or remove obsolete scaffolding before shipping.',
    pattern: /(?:\b(?:TODO|FIXME|HACK|XXX)\b|NotImplementedError|not\s+implemented\s+yet)/i,
  },
  {
    ruleId: 'placeholder-copy',
    severity: 'Medium',
    category: 'AI Slop',
    message: 'Placeholder copy or mock constant detected in source',
    remediation: 'Replace mock fixtures with real data wiring and explicit empty/error states.',
    pattern:
      /(?:\blorem\s+ipsum\b|\bcoming\s+soon\b|\b(?:MOCK|DUMMY|FAKE)_[A-Z0-9_]+\b|placeholder\.com|via\.placeholder\.com)/i,
  },
  {
    ruleId: 'browser-alert-dialog',
    severity: 'Medium',
    category: 'UI/UX & A11y',
    message: 'Blocking browser alert/confirm/prompt call detected',
    remediation: 'Replace with an accessible in-app confirmation dialog or inline feedback banner.',
    pattern: /\bwindow\.(?:alert|confirm|prompt)\s*\(/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte'],
  },
  // --- Performance & SEO ---
  {
    ruleId: 'img-missing-alt',
    severity: 'Medium',
    category: 'Performance & SEO',
    message: '`<img>` element appears to be missing an `alt` attribute',
    remediation: 'Add a descriptive `alt` attribute (or `alt=""` for purely decorative imagery) to improve SEO and screen readers.',
    pattern: /<img\b(?![^>]*\balt\s*=)[^>]*>/i,
    extensions: ['.tsx', '.jsx', '.vue', '.svelte', '.html', '.astro'],
  },
  {
    ruleId: 'render-blocking-script',
    severity: 'Medium',
    category: 'Performance & SEO',
    message: 'External `<script src=...>` lacks `defer`, `async`, or `type="module"` (may hurt LCP)',
    remediation: 'Add `defer`, `async`, or `type="module"` so external scripts do not block initial page paint.',
    pattern:
      /<script\b(?=[^>]*\bsrc\s*=)(?![^>]*(?:\bdefer\b|\basync\b|type\s*=\s*["']module["']))[^>]*>/i,
    extensions: ['.html', '.astro'],
  },
];

const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

function getExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx >= 0 ? filename.slice(idx).toLowerCase() : '';
}

function getStem(filename: string): string {
  const base = filename.split('/').pop() ?? filename;
  const idx = base.lastIndexOf('.');
  return idx >= 0 ? base.slice(0, idx) : base;
}

export function shouldScanUploadedPath(path: string, sizeBytes: number): boolean {
  if (sizeBytes > MAX_UPLOAD_FILE_BYTES) return false;
  const normalized = path.replace(/\\/g, '/');
  const segments = normalized.split('/');
  if (segments.some((seg) => IGNORED_PATH_SEGMENTS.has(seg))) return false;
  const basename = segments[segments.length - 1] ?? '';
  if (
    [
      'package-lock.json',
      'pnpm-lock.yaml',
      'yarn.lock',
      'scan_slop.py',
      'benchmark_scanner.py',
      'verify_runtime.mjs',
    ].includes(basename)
  ) {
    return false;
  }
  if (basename === '.env' || (basename.startsWith('.env.') && !basename.endsWith('.example'))) {
    return true;
  }
  return SCANNABLE_EXTENSIONS.has(getExtension(basename));
}

const SLOP_IGNORE_RE = /(?:\/\/|#)\s*slop-ignore:\s*([a-z0-9-]+)[ \t]+(\S.*)$/i;

export function extractInlineIgnores(lines: string[], content = ''): Map<number, Map<string, string>> {
  const ignores = new Map<number, Map<string, string>>();
  if (content && !content.toLowerCase().includes('slop-ignore:')) return ignores;
  lines.forEach((raw, idx) => {
    if (!raw.toLowerCase().includes('slop-ignore:')) return;
    const m = SLOP_IGNORE_RE.exec(raw);
    if (!m) return;
    const reason = m[2].trim();
    if (!reason) return;
    const lineNo = idx + 1;
    const ruleId = m[1].toLowerCase();
    if (!ignores.has(lineNo)) ignores.set(lineNo, new Map());
    ignores.get(lineNo)!.set(ruleId, reason);
  });
  return ignores;
}

/**
 * Scan one file. `precomputedTaint` carries this file's share of a multi-file request-input
 * analysis (see `scanProjectFiles`); without it the file is analyzed on its own.
 */
export function scanCodeSnippet(
  filename: string,
  code: string,
  precomputedTaint?: TaintAnalysis,
  outSuppressions?: InlineSuppression[],
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const ext = getExtension(filename);
  const stem = getStem(filename);
  const base = filename.split('/').pop() ?? filename;
  const lines = code.split('\n');

  if (base === '.env' || (base.startsWith('.env.') && !base.endsWith('.example'))) {
    findings.push({
      id: `${filename}-committed-env-1`,
      file: filename,
      severity: 'Critical',
      category: 'Security & API',
      ruleId: 'committed-env-file',
      line: 1,
      message: 'Environment secret file found; confirm it is gitignored and never committed',
      remediation: 'Add `.env*` (except `.env.example`) to `.gitignore` and rotate any leaked keys.',
      snippet: base,
    });
  }

  // Skip scanning Markdown docs for code/slop patterns; Markdown is used for README domain detection
  if (ext === '.md') {
    return findings;
  }

  if (DUPLICATE_NAME_RE.test(stem)) {
    findings.push({
      id: `${filename}-duplicate-filename-1`,
      file: filename,
      severity: 'Medium',
      category: 'AI Slop',
      ruleId: 'duplicate-filename',
      line: 1,
      message: 'Suspicious versioned/backup filename; check for orphaned duplicate module',
      remediation: 'Verify live imports across the repository and consolidate or delete the duplicate file.',
      snippet: filename,
    });
  }

  const isCss = ['.css', '.scss', '.sass', '.less'].includes(ext);
  if (isCss) {
    if (lines.length > 450) {
      findings.push({
        id: `${filename}-oversized-stylesheet-1`,
        file: filename,
        severity: 'Medium',
        category: 'UI/UX & CSS',
        ruleId: 'oversized-stylesheet',
        line: 1,
        message: `Stylesheet is ${lines.length} lines; inspect for dead or duplicated CSS rules`,
        remediation: 'Consolidate shared tokens and prune unused legacy selectors.',
        snippet: `${lines.length} lines`,
      });
    }
    const importantMatches = code.match(/!important\b/g);
    if (importantMatches && importantMatches.length >= 5) {
      findings.push({
        id: `${filename}-css-important-overuse-1`,
        file: filename,
        severity: 'Medium',
        category: 'UI/UX & CSS',
        ruleId: 'css-important-overuse',
        line: 1,
        message: `Found ${importantMatches.length} \`!important\` declarations; possible CSS specificity war`,
        remediation: 'Refactor conflicting selector specificity and remove cascading `!important` overrides.',
        snippet: `${importantMatches.length}x !important`,
      });
    }
  }

  if (ext === '.html' && /<head\b/i.test(code)) {
    if (!/<meta[^>]+name=["']description["']/i.test(code)) {
      findings.push({
        id: `${filename}-html-missing-meta-description-1`,
        file: filename,
        severity: 'Medium',
        category: 'Performance & SEO',
        ruleId: 'html-missing-meta-description',
        line: 1,
        message: 'HTML entry document is missing `<meta name="description">` for SEO and link previews',
        remediation: 'Add a concise page-specific `<meta name="description" content="...">` inside `<head>`.',
        snippet: '<head>',
      });
    }
    if (!/<meta[^>]+name=["']viewport["']/i.test(code)) {
      findings.push({
        id: `${filename}-html-missing-viewport-1`,
        file: filename,
        severity: 'High',
        category: 'Performance & SEO',
        ruleId: 'html-missing-viewport',
        line: 1,
        message: 'HTML entry document is missing `<meta name="viewport">`; mobile layout will not scale properly',
        remediation: 'Add `<meta name="viewport" content="width=device-width, initial-scale=1.0" />` inside `<head>`.',
        snippet: '<head>',
      });
    }
  }

  // Comments and string text are blanked first so mentions of fetch() don't count.
  const fetchCode =
    ['.ts', '.tsx', '.js', '.jsx'].includes(ext) && code.includes('fetch') ? blankNonCode(code, false) : '';
  if (fetchCode && /\bfetch\s*\(/.test(fetchCode)) {
    if (!/(?:AbortController|AbortSignal|signal\s*:|timeout)/.test(code)) {
      const firstFetchLine = fetchCode.split('\n').findIndex((ln) => /\bfetch\s*\(/.test(ln)) + 1;
      findings.push({
        id: `${filename}-fetch-without-timeout-${firstFetchLine}`,
        file: filename,
        severity: 'Medium',
        category: 'AI Integration',
        ruleId: 'fetch-without-timeout',
        line: Math.max(1, firstFetchLine),
        message: 'File calls `fetch()` without a visible timeout or AbortSignal',
        remediation: 'Attach `AbortSignal.timeout(...)` or an `AbortController` cleaned up on unmount/cancellation.',
        snippet: (lines[Math.max(0, firstFetchLine - 1)] ?? '').trim().slice(0, 120),
      });
    }
  }

  if (
    ['.ts', '.tsx', '.js', '.jsx', '.py'].includes(ext) &&
    /(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(/.test(
      code,
    ) &&
    !/(?:maxOutputTokens|max_tokens|maxTokens)/.test(code)
  ) {
    const firstAiLine =
      lines.findIndex((ln) =>
        /(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(/.test(
          ln,
        ),
      ) + 1;
    findings.push({
      id: `${filename}-ai-missing-token-cap-${firstAiLine}`,
      file: filename,
      severity: 'Medium',
      category: 'AI Integration',
      ruleId: 'ai-missing-token-cap',
      line: Math.max(1, firstAiLine),
      message: 'AI model call has no visible output token cap (`maxOutputTokens`/`max_tokens`)',
      remediation: 'Set explicit output token limits, input length caps, and per-user rate limits to prevent cost abuse.',
      snippet: (lines[Math.max(0, firstAiLine - 1)] ?? '').trim().slice(0, 120),
    });
  }

  // Comment-stripped multi-line structural checks for JS/TS files
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) {
    const strippedComments = code.replace(
      /\/\*[\s\S]*?\*\/|(?<![:\\])\/\/[^\n]*/g,
      (match) => match.replace(/[^\n]/g, ' '),
    );
    const multilineCatchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\n\s*\}/g;
    for (const match of strippedComments.matchAll(multilineCatchRe)) {
      const idx = match.index ?? 0;
      const lineNo = strippedComments.slice(0, idx).split('\n').length;
      findings.push({
        id: `${filename}-multiline-silent-catch-${lineNo}-${findings.length}`,
        file: filename,
        severity: 'High',
        category: 'AI Slop',
        ruleId: 'multiline-silent-catch',
        line: lineNo,
        message: 'Multi-line empty `catch` block silently swallows failures',
        remediation: 'Log structured diagnostics, surface user-facing recovery, or rethrow the error.',
        snippet: (lines[lineNo - 1] ?? 'catch { }').trim().slice(0, 120),
      });
    }
    const multilineNoopRe = /\bon[A-Z][A-Za-z]+\s*=\s*\{\s*\([^)]*\)\s*=>\s*\{\s*\n\s*\}\s*\}/g;
    for (const match of strippedComments.matchAll(multilineNoopRe)) {
      const idx = match.index ?? 0;
      const lineNo = strippedComments.slice(0, idx).split('\n').length;
      findings.push({
        id: `${filename}-multiline-noop-handler-${lineNo}-${findings.length}`,
        file: filename,
        severity: 'Medium',
        category: 'AI Slop',
        ruleId: 'multiline-noop-handler',
        line: lineNo,
        message: 'Multi-line no-op JSX event handler detected',
        remediation: 'Wire real application behavior or remove the non-functional control.',
        snippet: (lines[lineNo - 1] ?? 'onClick={() => {}}').trim().slice(0, 120),
      });
    }
  }

  lines.forEach((rawLine, index) => {
    const lineNumber = index + 1;
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    const isCommentLine =
      (ext === '.py' && trimmed.startsWith('#')) ||
      (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.go', '.rs', '.java', '.kt', '.swift'].includes(
        ext,
      ) &&
        (trimmed.startsWith('//') || trimmed.startsWith('*')));

    for (const rule of LINE_RULES) {
      if (rule.extensions && ext && !rule.extensions.includes(ext)) {
        continue;
      }
      if (
        isCommentLine &&
        rule.ruleId !== 'todo-stub' &&
        rule.ruleId !== 'type-escape-hatch' &&
        rule.ruleId !== 'secret-literal'
      ) {
        continue;
      }
      if (rule.pattern.test(rawLine)) {
        findings.push({
          id: `${filename}-${rule.ruleId}-${lineNumber}-${findings.length}`,
          file: filename,
          severity: rule.severity,
          category: rule.category,
          ruleId: rule.ruleId,
          line: lineNumber,
          message: rule.message,
          remediation: rule.remediation,
          snippet: trimmed.slice(0, 120),
        });
      }
    }
  });

  // Request-input variable tracking; skip lines a line rule already reported.
  const taint = precomputedTaint ?? analyzeRequestTaintFull(code, ext);
  if (taint.cleared.size) {
    // The tracker proved these lines clean (sanitizer or helper), so drop pattern-rule hits there.
    for (let k = findings.length - 1; k >= 0; k -= 1) {
      const f = findings[k];
      if (
        taint.cleared.has(`${f.line}:${f.ruleId}`) ||
        (f.ruleId === 'dangerous-html' && taint.cleared.has(`${f.line}:xss-user-input`))
      ) {
        findings.splice(k, 1);
      }
    }
  }
  const already = new Set(findings.map((f) => `${f.line}:${f.ruleId}`));
  const shellLines = new Set(findings.filter((f) => f.ruleId === 'command-eval-sink').map((f) => f.line));
  for (const hit of taint.hits) {
    if (already.has(`${hit.line}:${hit.ruleId}`)) continue;
    if (hit.ruleId === 'shell-command-interpolation' && shellLines.has(hit.line)) continue;
    findings.push({
      id: `${filename}-${hit.ruleId}-${hit.line}-${findings.length}`,
      file: filename,
      severity: hit.severity,
      category: hit.category,
      ruleId: hit.ruleId,
      line: hit.line,
      message: hit.message,
      remediation: hit.remediation,
      snippet: (lines[hit.line - 1] ?? '').trim().slice(0, 120),
      trace: hit.trace && hit.trace.length ? hit.trace : undefined,
    });
  }

  // Apply inline `// slop-ignore: <rule-id> <reason>` / `# slop-ignore: <rule-id> <reason>` suppressions
  const inlineIgnores = extractInlineIgnores(lines, code);
  if (inlineIgnores.size) {
    for (let k = findings.length - 1; k >= 0; k -= 1) {
      const f = findings[k];
      const reason =
        inlineIgnores.get(f.line)?.get(f.ruleId) ?? inlineIgnores.get(f.line - 1)?.get(f.ruleId);
      if (reason) {
        outSuppressions?.push({ file: filename, line: f.line, ruleId: f.ruleId, reason });
        findings.splice(k, 1);
      }
    }
  }

  return findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    return sevDiff !== 0 ? sevDiff : a.line - b.line;
  });
}

export function scanProjectFiles(
  files: UploadedSourceFile[],
  skippedFiles = 0,
): MultiFileScanReport {
  const allFindings: ScanFinding[] = [];
  const suppressions: InlineSuppression[] = [];
  const domainCorpusParts: string[] = [];
  const cssParts: string[] = [];
  let totalLines = 0;

  // Request input is tracked across the whole upload, so a helper in one file can be reported
  // for request input passed to it from another.
  const repoTaint = analyzeRepositoryTaint(files.map((f) => ({ path: f.path, content: f.content })));
  const taintByFile = new Map<string, TaintAnalysis>();
  for (const file of files) {
    const norm = posixNorm(file.path);
    taintByFile.set(file.path, {
      hits: repoTaint.hits.filter((h) => h.file === norm),
      cleared: repoTaint.cleared.get(norm) ?? new Set(),
    });
  }

  for (const file of files) {
    totalLines += file.content.split('\n').length;
    const lowerPath = file.path.toLowerCase();
    const ext = getExtension(file.path);

    if (
      lowerPath.endsWith('readme.md') ||
      lowerPath.endsWith('index.html') ||
      lowerPath.endsWith('metadata.json') ||
      lowerPath.endsWith('package.json')
    ) {
      domainCorpusParts.push(file.content.slice(0, 24000));
    }
    domainCorpusParts.push(file.path);

    if (['.css', '.scss', '.sass', '.less'].includes(ext)) {
      cssParts.push(file.content);
    }

    const fileFindings = scanCodeSnippet(file.path, file.content, taintByFile.get(file.path), suppressions);
    allFindings.push(...fileFindings);
  }

  allFindings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = (a.file ?? '').localeCompare(b.file ?? '');
    return fileDiff !== 0 ? fileDiff : a.line - b.line;
  });

  const bySeverity: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const item of allFindings) {
    bySeverity[item.severity] += 1;
  }

  const domainDetection = detectDomainFromText(domainCorpusParts.join('\n'));
  const cssColors = extractBrandColorsFromText(cssParts.join('\n'));
  const brandColors = cssColors.length > 0 ? cssColors : domainDetection.extractedColors;

  return {
    scannedFiles: files.length,
    skippedFiles,
    totalLines,
    findings: allFindings,
    suppressions,
    bySeverity,
    domainDetection,
    brandColors,
  };
}

export function formatMultiFileMarkdownReport(report: MultiFileScanReport): string {
  const domainLabel = report.domainDetection.blueprint
    ? `${report.domainDetection.blueprint.name} (matched cues: ${report.domainDetection.matchedKeywords.join(', ')})`
    : 'Undetermined (add README.md for domain auto-detection)';

  const lines = [
    '# slop-ui-ai-auditor Local Multi-File Scan Report',
    '',
    '## 1. Discovery Summary',
    `- **Files Scanned:** ${report.scannedFiles} (${report.totalLines} lines, ${report.skippedFiles} skipped)`,
    `- **Detected Industry Domain:** ${domainLabel}`,
    `- **Detected CSS Brand Colors:** ${report.brandColors.join(', ') || 'None detected (synthesize domain palette)'}`,
    `- **Lead Summary:** ${report.findings.length} total (Critical: ${report.bySeverity.Critical}, High: ${report.bySeverity.High}, Medium: ${report.bySeverity.Medium}, Low: ${report.bySeverity.Low})`,
    '',
    '## 2. Prioritized Findings',
  ];

  if (report.findings.length === 0) {
    lines.push('No deterministic leads matched. Proceed with manual architecture, security, and 21st-century UI/UX review.');
  } else {
    lines.push('| Severity | Category | Location | Rule | Detail | Fix Direction |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      const loc = `\`${f.file ?? 'snippet'}:${f.line}\``;
      lines.push(
        `| **${f.severity}** | ${f.category} | ${loc} | \`${f.ruleId}\` | ${f.message.replace(/\|/g, '\\|')} | ${f.remediation.replace(/\|/g, '\\|')} |`,
      );
    }
  }

  return lines.join('\n');
}

export interface SampleFixture {
  id: string;
  label: string;
  filename: string;
  description: string;
  code: string;
}

export const SAMPLE_FIXTURES: SampleFixture[] = [
  {
    id: 'insecure-api',
    label: 'Insecure API Route (TS)',
    filename: 'server/routes/orders.ts',
    description:
      'Express endpoint with wildcard CORS, hardcoded JWT fallback, SQL string interpolation, and shell exec sink.',
    code: `import express from "express";
import cors from "cors";
import { execSync } from "child_process";

const app = express();
app.use(cors());

const SIGNING_KEY = process.env.JWT_SECRET || "dev-secret-123";

app.get("/api/orders", async (req, res) => {
  const userId = req.query.userId as any;
  const rows = await db.query(\`SELECT * FROM orders WHERE user_id = '\${userId}'\`);
  res.json({ rows, signer: Boolean(SIGNING_KEY) });
});

app.post("/api/export", (req, res) => {
  const out = execSync(\`tar -czf /tmp/out.tgz \${req.body.folder}\`);
  res.send(out);
});
`,
  },
  {
    id: 'ai-route',
    label: 'AI Summary Route (TS)',
    filename: 'src/api/summarizeV2.ts',
    description:
      'Half-wired LLM proxy with public secret env, stale model ID, missing timeout/token cap, swallowed catch, and unvalidated JSON.',
    code: `const API_KEY = import.meta.env.VITE_OPENAI_API_KEY;
const MODEL = "gpt-3.5-turbo";

export async function summarizeTicket(prompt: string) {
  try {
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: { Authorization: \`Bearer \${API_KEY}\` },
      body: JSON.stringify({ model: MODEL, messages: [{ role: "user", content: prompt }] }),
    });
    const data = (await res.json()) as any;
    // TODO: validate response schema before returning
    return data.choices[0].message.content;
  } catch (err) {}
}
`,
  },
  {
    id: 'react-ui',
    label: 'Weak React UI & SEO (TSX)',
    filename: 'src/components/BillingPanel.tsx',
    description:
      'Frontend component with localStorage token storage, raw HTML injection, missing img alt, no-op click, stripped focus outline, mock data, and alert().',
    code: `const MOCK_INVOICES = [{ id: "inv_1", total: "$49.00" }];

export function BillingPanel({ aiHtmlSummary, token }: { aiHtmlSummary: string; token: string }) {
  localStorage.setItem("auth_token", token);
  return (
    <section className="p-6">
      <img src="/banner.png" />
      <div dangerouslySetInnerHTML={{ __html: aiHtmlSummary }} />
      <p>Annual plan analytics coming soon.</p>
      <div className="mt-4 flex gap-3">
        <button
          className="px-4 py-2 outline-none bg-slate-900 text-white"
          onClick={() => {}}
        >
          Sync Invoices
        </button>
        <button
          className="px-4 py-2 border"
          onClick={() => window.alert("Cancelled")}
        >
          Cancel Plan
        </button>
      </div>
    </section>
  );
}
`,
  },
  {
    id: 'css-bloat',
    label: 'Legacy Stylesheet (CSS)',
    filename: 'src/styles/overrides_old.css',
    description: 'Duplicate stylesheet with specificity wars and stripped focus styling.',
    code: `.modal-card {
  width: 680px !important;
  padding: 13px !important;
  background: #ffffff !important;
}

.modal-card button {
  outline-none: true;
  color: #111827 !important;
  border-radius: 999px !important;
}

/* FIXME: remove after dashboard migration */
.legacy-banner {
  display: block !important;
}
`,
  },
];
