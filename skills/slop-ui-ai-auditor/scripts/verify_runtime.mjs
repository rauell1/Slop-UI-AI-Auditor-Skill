#!/usr/bin/env node
/**
 * Runtime HTTP security header, HTML SEO/a11y, TTFB latency, and optional
 * Playwright multi-viewport overflow & console-error verifier for
 * `slop-ui-ai-auditor`.
 *
 * Zero required third-party dependencies (Node.js 18+ built-in fetch).
 * Automatically upgrades to headless browser checks if `playwright` is installed.
 *
 * Usage:
 *   node verify_runtime.mjs <http(s)://url> [--format markdown|json] [--fail-on high]
 */

import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

const SEVERITY_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const TIMEOUT_MS = 10000;

function parseArgs(argv) {
  const opts = { url: '', format: 'markdown', failOn: 'none' };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--format' && argv[i + 1]) {
      opts.format = argv[i + 1];
      i += 1;
    } else if (arg === '--fail-on' && argv[i + 1]) {
      opts.failOn = argv[i + 1].toLowerCase();
      i += 1;
    } else if (!arg.startsWith('--') && !opts.url) {
      opts.url = arg;
    }
  }
  return opts;
}

function validateUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid URL: "${raw}". Provide a full http:// or https:// URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`);
  }
  return parsed;
}

async function fetchPageWithTimeout(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  const t0 = performance.now();
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: { Accept: 'text/html,application/xhtml+xml' },
    });
    const ttfbMs = Math.round(performance.now() - t0);
    const html = await response.text();
    const totalMs = Math.round(performance.now() - t0);
    return { response, html, ttfbMs, totalMs };
  } finally {
    clearTimeout(timer);
  }
}

function auditHeadersAndHtml(parsedUrl, response, html, ttfbMs) {
  const findings = [];
  const headers = response.headers;

  if (response.status >= 400) {
    findings.push({
      severity: 'Critical',
      category: 'Runtime Availability',
      ruleId: 'http-error-status',
      message: `Target URL returned HTTP ${response.status}`,
    });
  }

  if (ttfbMs > 800) {
    findings.push({
      severity: 'Medium',
      category: 'Performance & SEO',
      ruleId: 'slow-ttfb',
      message: `High TTFB (${ttfbMs}ms > 800ms budget); check server latency, DB queries, or caching`,
    });
  }

  if (!headers.get('x-content-type-options')) {
    findings.push({
      severity: 'Medium',
      category: 'Security Headers',
      ruleId: 'missing-x-content-type-options',
      message: 'Missing `X-Content-Type-Options: nosniff` header',
    });
  }

  const csp = headers.get('content-security-policy');
  if (!csp) {
    findings.push({
      severity: 'Medium',
      category: 'Security Headers',
      ruleId: 'missing-csp',
      message: 'Missing `Content-Security-Policy` header (verify in production deployment)',
    });
  }

  if (!headers.get('x-frame-options') && !(csp && /frame-ancestors/i.test(csp))) {
    findings.push({
      severity: 'Low',
      category: 'Security Headers',
      ruleId: 'missing-clickjacking-protection',
      message: 'Missing `X-Frame-Options` or CSP `frame-ancestors` directive',
    });
  }

  if (!headers.get('referrer-policy')) {
    findings.push({
      severity: 'Low',
      category: 'Security Headers',
      ruleId: 'missing-referrer-policy',
      message: 'Missing `Referrer-Policy` header (recommend `strict-origin-when-cross-origin`)',
    });
  }

  if (parsedUrl.protocol === 'https:' && !headers.get('strict-transport-security')) {
    findings.push({
      severity: 'Medium',
      category: 'Security Headers',
      ruleId: 'missing-hsts',
      message: 'HTTPS response missing `Strict-Transport-Security` header',
    });
  }

  // HTML SEO & A11y checks
  if (!/<html[^>]+lang\s*=\s*["'][^"']+["']/i.test(html)) {
    findings.push({
      severity: 'Medium',
      category: 'Performance & SEO',
      ruleId: 'html-missing-lang',
      message: '`<html>` element missing `lang` attribute for screen readers and search indexing',
    });
  }

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!titleMatch || !titleMatch[1].trim()) {
    findings.push({
      severity: 'High',
      category: 'Performance & SEO',
      ruleId: 'html-missing-title',
      message: 'Document is missing a non-empty `<title>` element',
    });
  }

  if (!/<meta[^>]+name\s*=\s*["']description["'][^>]+content\s*=\s*["'][^"']+["']/i.test(html)) {
    findings.push({
      severity: 'Medium',
      category: 'Performance & SEO',
      ruleId: 'html-missing-meta-description',
      message: 'Document is missing `<meta name="description" content="...">`',
    });
  }

  if (!/<meta[^>]+name\s*=\s*["']viewport["']/i.test(html)) {
    findings.push({
      severity: 'High',
      category: 'Performance & SEO',
      ruleId: 'html-missing-viewport',
      message: 'Document is missing `<meta name="viewport">` for responsive scaling',
    });
  }

  const imgTags = html.match(/<img\b[^>]*>/gi) || [];
  const missingAltCount = imgTags.filter((tag) => !/\balt\s*=/i.test(tag)).length;
  if (missingAltCount > 0) {
    findings.push({
      severity: 'Medium',
      category: 'Performance & SEO',
      ruleId: 'runtime-img-missing-alt',
      message: `Found ${missingAltCount} <img> element(s) missing an alt attribute in initial HTML`,
    });
  }

  return findings;
}

/**
 * Locate Playwright. A bare ESM `import()` only searches node_modules next to this
 * script, so also try the audited project (cwd), NODE_PATH entries, and the global
 * npm root, where agent sandboxes and CI images usually install it.
 */
async function loadPlaywright() {
  const attempts = [];
  try {
    return await import('playwright');
  } catch (err) {
    attempts.push(`import: ${err.code ?? err.message}`);
  }

  const projectRequire = createRequire(path.join(process.cwd(), 'noop.js'));
  try {
    return projectRequire('playwright');
  } catch (err) {
    attempts.push(`cwd: ${err.code ?? err.message}`);
  }

  const moduleDirs = (process.env.NODE_PATH ?? '').split(path.delimiter).filter(Boolean);
  try {
    const globalRoot = execFileSync('npm', ['root', '-g'], {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'],
      shell: process.platform === 'win32',
    }).trim();
    if (globalRoot) moduleDirs.push(globalRoot);
  } catch (err) {
    attempts.push(`npm root -g: ${err.code ?? err.message}`);
  }

  for (const dir of moduleDirs) {
    try {
      return projectRequire(path.join(dir, 'playwright'));
    } catch (err) {
      attempts.push(`${dir}: ${err.code ?? err.message}`);
    }
  }

  if (process.env.SLOP_VERIFY_DEBUG) {
    console.error(`[verify_runtime] Playwright not found (${attempts.join('; ')})`);
  }
  return null;
}

async function runOptionalPlaywrightAudit(url) {
  const playwright = await loadPlaywright();
  if (!playwright) {
    return {
      status: 'unverified',
      reason:
        'Optional `playwright` package not found (checked local, project, NODE_PATH, and global npm installs); ran zero-dependency HTTP/HTML audit only.',
      viewports: [],
      consoleErrors: [],
      findings: [],
    };
  }

  let browser;
  try {
    browser = await playwright.chromium.launch({ headless: true });
  } catch (err) {
    return {
      status: 'unverified',
      reason: `Playwright is installed but Chromium failed to launch (${String(err.message ?? err).split('\n')[0]}); run \`npx playwright install chromium\`.`,
      viewports: [],
      consoleErrors: [],
      findings: [],
    };
  }
  const findings = [];
  const viewports = [];
  const consoleErrors = [];

  try {
    for (const width of [360, 768, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.on('pageerror', (err) => consoleErrors.push(`[${width}px] ${err.message}`));
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(`[${width}px] ${msg.text()}`);
      });

      await page.goto(url, { waitUntil: 'networkidle', timeout: TIMEOUT_MS });
      const metrics = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        h1Count: document.querySelectorAll('h1').length,
      }));

      const overflowPx = Math.max(0, metrics.scrollWidth - metrics.innerWidth);
      viewports.push({ width, overflowPx, h1Count: metrics.h1Count });

      if (overflowPx > 2) {
        findings.push({
          severity: 'High',
          category: 'Responsive Layout',
          ruleId: 'viewport-horizontal-overflow',
          message: `Horizontal overflow of ${overflowPx}px detected at ${width}px viewport width`,
        });
      }
      await page.close();
    }

    if (consoleErrors.length > 0) {
      findings.push({
        severity: 'High',
        category: 'Runtime Errors',
        ruleId: 'browser-console-errors',
        message: `Observed ${consoleErrors.length} runtime console/page error(s) during load`,
      });
    }
  } finally {
    await browser.close();
  }

  return { status: 'verified', viewports, consoleErrors, findings };
}

function formatMarkdown(report) {
  const lines = [
    '# slop-ui-ai-auditor Runtime Verification Report',
    '',
    '## 1. Live Probe Summary',
    `- **Target URL:** \`${report.url}\``,
    `- **HTTP Status:** ${report.status}`,
    `- **TTFB / Total Fetch:** ${report.ttfbMs} ms / ${report.totalMs} ms`,
    `- **Headless Browser Check:** ${report.browser.status === 'verified' ? 'Verified (Playwright 360px / 768px / 1440px)' : `Unverified (${report.browser.reason})`}`,
    `- **Total Findings:** ${report.findings.length}`,
    '',
    '## 2. Findings',
  ];

  if (report.findings.length === 0) {
    lines.push('No runtime header, SEO, or layout issues detected.');
  } else {
    lines.push('| Severity | Category | Rule | Detail |');
    lines.push('| :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      lines.push(`| **${f.severity}** | ${f.category} | \`${f.ruleId}\` | ${f.message} |`);
    }
  }
  return lines.join('\n');
}

function exceedsFailOn(findings, failOn) {
  if (failOn === 'none') return false;
  const key = failOn.charAt(0).toUpperCase() + failOn.slice(1);
  const threshold = SEVERITY_RANK[key];
  if (threshold === undefined) return false;
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 9) <= threshold);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.url) {
    console.error('Usage: node verify_runtime.mjs <http(s)://url> [--format markdown|json] [--fail-on high]');
    process.exit(2);
  }

  const parsedUrl = validateUrl(opts.url);
  const { response, html, ttfbMs, totalMs } = await fetchPageWithTimeout(parsedUrl.toString());
  const staticFindings = auditHeadersAndHtml(parsedUrl, response, html, ttfbMs);
  const browser = await runOptionalPlaywrightAudit(parsedUrl.toString());
  const findings = [...staticFindings, ...browser.findings].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9),
  );

  const report = {
    url: parsedUrl.toString(),
    status: response.status,
    ttfbMs,
    totalMs,
    browser,
    findings,
  };

  if (opts.format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatMarkdown(report));
  }

  process.exit(exceedsFailOn(findings, opts.failOn) ? 1 : 0);
}

main().catch((err) => {
  console.error(`Runtime verification error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
