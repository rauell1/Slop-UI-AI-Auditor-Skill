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
import rulesJson from '../../skills/slop-ui-ai-auditor/rules/rules.json';
import { analyzeLangTaint, langTaintSupports } from './langTaint';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface InlineSuppression {
  file: string;
  line: number;
  ruleId: string;
  severity?: Severity;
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
  '.open-next',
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

// Class lists split over several lines (`cn("... outline-none ...", "focus-visible:ring-2 ...")`)
// often put the focus ring on a neighbouring line of the same expression (scan_slop.py _focus_ring_nearby).
const FOCUS_RING_RE = /focus-visible:|focus:ring|focus-within:ring/;
const FOCUS_RING_WINDOW = 3;

function focusRingNearby(lines: string[], lineNumber: number): boolean {
  const lo = Math.max(0, lineNumber - 1 - FOCUS_RING_WINDOW);
  const hi = Math.min(lines.length, lineNumber + FOCUS_RING_WINDOW);
  for (let i = lo; i < hi; i += 1) {
    if (i !== lineNumber - 1 && FOCUS_RING_RE.test(lines[i])) return true;
  }
  return false;
}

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
const DUPLICATE_MARKER_RE = /(?:^|[._-])(?:v2|v3|old|bak|backup|copy|legacy|temp|tmp|new|unused)(?=[._-]|$)/gi;

/** `Button-old` -> `button`, `app-v2.controller` -> `app.controller`: the name the copy shadows. */
export function duplicateOriginalStem(stem: string): string {
  return stem.replace(DUPLICATE_MARKER_RE, '').replace(/^[._-]+|[._-]+$/g, '').toLowerCase();
}

const splitStem = (path: string): [string, string] => {
  const norm = path.replace(/\\/g, '/');
  const slash = norm.lastIndexOf('/');
  const folder = slash >= 0 ? norm.slice(0, slash) : '';
  const name = slash >= 0 ? norm.slice(slash + 1) : norm;
  const dot = name.lastIndexOf('.');
  return [folder, dot > 0 ? name.slice(0, dot) : name];
};

/** Keep a duplicate-filename finding only when the file it seems to copy sits next to it. */
export function filterDuplicateFindings(findings: ScanFinding[], paths: string[]): ScanFinding[] {
  const stems = new Set(paths.map((p) => {
    const [folder, stem] = splitStem(p);
    return `${folder}\u0000${stem.toLowerCase()}`;
  }));
  return findings.filter((f) => {
    if (f.ruleId !== 'duplicate-filename') return true;
    const [folder, stem] = splitStem(f.file ?? '');
    const original = duplicateOriginalStem(stem);
    return original !== '' && stems.has(`${folder}\u0000${original}`);
  });
}

interface JsonLineRule {
  rule_id: string;
  severity: Severity;
  category: string;
  message: string;
  remediation: string;
  pattern: string;
  ts_pattern?: string;
  flags?: string;
  extensions?: string[];
  ts_extensions?: string[];
  engine?: string;
}

const LINE_RULES: RuleDefinition[] = (rulesJson.line_rules as JsonLineRule[])
  .filter((entry) => entry.engine !== 'py')
  .map((entry) => ({
    ruleId: entry.rule_id,
    severity: entry.severity,
    category: entry.category,
    message: entry.message,
    remediation: entry.remediation,
    pattern: new RegExp(entry.ts_pattern ?? entry.pattern, entry.flags ?? ''),
    extensions: entry.ts_extensions ?? entry.extensions,
  }));

export const LOADED_LINE_RULE_IDS: string[] = LINE_RULES.map((rule) => rule.ruleId);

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
    normalized === 'rules/rules.json' ||
    normalized.endsWith('/rules/rules.json') ||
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
/** Mirror of TEST_PATH_RE in scan_slop.py. */
const TEST_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|specs?|docs_src|examples?|fixtures?|testdata)\/|\.(?:spec|test)\.[A-Za-z0-9]+$|(?:^|\/)test_[^/]*\.py$|_test\.(?:py|go)$/i;
const TEST_CODE_NOTE = ' [test or example code]';

export function isTestPath(path: string): boolean {
  return TEST_PATH_RE.test(path.replace(/\\/g, '/'));
}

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
      snippet: base,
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
        message: 'HTML document is missing `<meta name="description">` for search/social previews',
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
        message: 'File uses `fetch()` with no visible timeout or AbortSignal; verify request cancellation',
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
      message: 'AI model call has no visible output token cap (`maxOutputTokens`/`max_tokens`); add cost guardrails',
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
      // A comment in the block explains why the error is ignored.
      if (code.slice(idx, idx + match[0].length) !== match[0]) continue;
      const lineNo = strippedComments.slice(0, idx).split('\n').length;
      findings.push({
        id: `${filename}-multiline-silent-catch-${lineNo}-${findings.length}`,
        file: filename,
        severity: 'High',
        category: 'AI Slop',
        ruleId: 'multiline-silent-catch',
        line: lineNo,
        message: 'Multi-line empty `catch` block silently swallows failures; log, recover, or rethrow',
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
        message: 'Multi-line no-op JSX event handler; wire real behavior or remove dead control',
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
        if (rule.ruleId === 'focus-outline-removed' && focusRingNearby(lines, lineNumber)) continue;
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

  // Go, PHP, Ruby, Java and Kotlin: same-function request-input taint (scan_slop.py analyze_lang_taint).
  if (langTaintSupports(ext)) {
    const have = new Set(findings.map((f) => `${f.line}:${f.ruleId}`));
    for (const hit of analyzeLangTaint(filename, code, ext)) {
      if (have.has(`${hit.line}:${hit.ruleId}`)) continue;
      findings.push({
        id: `${filename}-${hit.ruleId}-${hit.line}-${findings.length}`,
        file: filename,
        severity: hit.severity,
        category: hit.category,
        ruleId: hit.ruleId,
        line: hit.line,
        message: hit.message,
        remediation: hit.remediation,
        snippet: hit.snippet,
        trace: hit.trace,
      });
    }
  }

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

  // Test, example and fixture code: lowered to Low, as `scan_slop.py` does without --include-tests.
  if (isTestPath(filename)) {
    for (const f of findings) {
      if (f.message.endsWith(TEST_CODE_NOTE)) continue;
      f.severity = 'Low';
      f.message += TEST_CODE_NOTE;
    }
  }

  // Apply inline `// slop-ignore: <rule-id> <reason>` / `# slop-ignore: <rule-id> <reason>` suppressions
  const inlineIgnores = extractInlineIgnores(lines, code);
  if (inlineIgnores.size) {
    for (let k = findings.length - 1; k >= 0; k -= 1) {
      const f = findings[k];
      const reason =
        inlineIgnores.get(f.line)?.get(f.ruleId) ?? inlineIgnores.get(f.line - 1)?.get(f.ruleId);
      if (reason) {
        outSuppressions?.push({ file: filename, line: f.line, ruleId: f.ruleId, severity: f.severity, reason });
        findings.splice(k, 1);
      }
    }
  }

  return findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    return sevDiff !== 0 ? sevDiff : a.line - b.line;
  });
}

export interface ScanProgress {
  phase: 'taint' | 'files';
  done: number;
  total: number;
}

export function scanProjectFiles(
  files: UploadedSourceFile[],
  skippedFiles = 0,
  onProgress?: (progress: ScanProgress) => void,
): MultiFileScanReport {
  const allFindings: ScanFinding[] = [];
  const suppressions: InlineSuppression[] = [];
  const domainCorpusParts: string[] = [];
  const cssParts: string[] = [];
  let totalLines = 0;

  // Request input is tracked across the whole upload, so a helper in one file can be reported
  // for request input passed to it from another.
  onProgress?.({ phase: 'taint', done: 0, total: files.length });
  const repoTaint = analyzeRepositoryTaint(files.map((f) => ({ path: f.path, content: f.content })));
  const taintByFile = new Map<string, TaintAnalysis>();
  for (const file of files) {
    const norm = posixNorm(file.path);
    taintByFile.set(file.path, {
      hits: repoTaint.hits.filter((h) => h.file === norm),
      cleared: repoTaint.cleared.get(norm) ?? new Set(),
    });
  }

  let done = 0;
  for (const file of files) {
    done += 1;
    if (onProgress && (done % 100 === 0 || done === files.length)) onProgress({ phase: 'files', done, total: files.length });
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

  const keptFindings = filterDuplicateFindings(allFindings, files.map((f) => f.path));
  allFindings.length = 0;
  allFindings.push(...keptFindings);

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
