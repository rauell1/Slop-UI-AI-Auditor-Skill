/**
 * Report exports that match the CLI byte for byte where the data overlaps:
 * `scan_slop.py --format json` (findings, suppressions, summary counts),
 * `--format sarif` (SARIF 2.1.0 with codeFlows) and `--write-baseline`.
 */
import type { TaintTraceStep } from './requestTaint';
import type { InlineSuppression, ScanFinding, Severity } from './slopScanner';

const SEVERITY_RANK: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };

export interface CliFinding {
  severity: Severity;
  category: string;
  rule_id: string;
  file: string;
  line: number;
  message: string;
  snippet: string;
  trace?: TaintTraceStep[];
}

export interface CliJsonReport {
  metadata: { root: string; generator: string };
  summary: {
    files_scanned: number;
    total_findings: number;
    suppressed_count: number;
    by_severity: Record<Severity, number>;
    truncated: boolean;
    total_before_truncation: number;
    by_rule: Record<string, number>;
  };
  findings: CliFinding[];
  suppressions: { file: string; line: number; rule_id: string; severity: Severity; reason: string }[];
}

export interface BaselineFile {
  version: 1;
  entries: { rule_id: string; file: string; snippet_hash: string }[];
}

/** Code point order, like Python's string comparison (not locale order). */
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function toCliFinding(f: ScanFinding): CliFinding {
  const out: CliFinding = {
    severity: f.severity,
    category: f.category,
    rule_id: f.ruleId,
    file: f.file ?? '',
    line: f.line,
    message: f.message,
    snippet: f.snippet,
  };
  if (f.trace && f.trace.length) out.trace = f.trace.map((s) => ({ file: s.file, line: s.line, role: s.role, label: s.label }));
  return out;
}

/** The CLI order: severity, then file, then line, then rule id. */
export function sortCliFindings(findings: CliFinding[]): CliFinding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      cmp(a.file, b.file) ||
      a.line - b.line ||
      cmp(a.rule_id, b.rule_id),
  );
}

export function buildJsonReport(
  findings: ScanFinding[],
  suppressions: InlineSuppression[],
  filesScanned: number,
  root = 'browser-upload',
): CliJsonReport {
  const cli = sortCliFindings(findings.map(toCliFinding));
  const bySeverity: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of cli) bySeverity[f.severity] += 1;
  const ruleCounts = new Map<string, number>();
  for (const f of cli) ruleCounts.set(f.rule_id, (ruleCounts.get(f.rule_id) ?? 0) + 1);
  const byRule: Record<string, number> = {};
  for (const [rid, n] of [...ruleCounts].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]))) byRule[rid] = n;
  return {
    metadata: { root, generator: 'slop-ui-ai-auditor workbench' },
    summary: {
      files_scanned: filesScanned,
      total_findings: cli.length,
      suppressed_count: suppressions.length,
      by_severity: bySeverity,
      truncated: false,
      total_before_truncation: cli.length,
      by_rule: byRule,
    },
    findings: cli,
    suppressions: suppressions.map((s) => ({
      file: s.file,
      line: s.line,
      rule_id: s.ruleId,
      severity: s.severity ?? 'Low',
      reason: s.reason,
    })),
  };
}

const sarifLevel = (severity: Severity): string =>
  severity === 'Critical' || severity === 'High' ? 'error' : severity === 'Medium' ? 'warning' : 'note';

/** Port of `format_sarif` in scan_slop.py (same keys, order and indentation). */
export function formatSarif(findings: CliFinding[]): string {
  const rules = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];
  for (const item of findings) {
    const level = sarifLevel(item.severity);
    if (!rules.has(item.rule_id)) {
      rules.set(item.rule_id, {
        id: item.rule_id,
        name: item.rule_id,
        shortDescription: { text: `${item.category}: ${item.rule_id}` },
        defaultConfiguration: { level },
        properties: { category: item.category, severity: item.severity },
      });
    }
    const entry: Record<string, unknown> = {
      ruleId: item.rule_id,
      level,
      message: { text: item.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: item.file },
            region: { startLine: Math.max(1, item.line) },
          },
        },
      ],
    };
    if (item.trace && item.trace.length) {
      entry.codeFlows = [
        {
          threadFlows: [
            {
              locations: item.trace.map((step) => ({
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: step.file },
                    region: { startLine: Math.max(1, step.line) },
                  },
                  message: { text: `[${step.role}] ${step.label}` },
                },
              })),
            },
          ],
        },
      ];
    }
    results.push(entry);
  }
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'slop-ui-ai-auditor',
              informationUri: 'https://github.com/rauell1/Slop-UI-AI-Auditor-Skill',
              rules: [...rules.values()],
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** `(rule_id, file, sha256(snippet.strip())[:16])`, the CLI baseline fingerprint. */
export async function baselineFingerprint(f: { rule_id: string; file: string; snippet: string }): Promise<string> {
  const hash = (await sha256Hex(f.snippet.trim())).slice(0, 16);
  return `${f.rule_id}\u0000${f.file}\u0000${hash}`;
}

export async function buildBaseline(findings: CliFinding[]): Promise<BaselineFile> {
  const seen = new Set<string>();
  const entries: BaselineFile['entries'] = [];
  for (const f of findings) {
    const fp = await baselineFingerprint(f);
    if (seen.has(fp)) continue;
    seen.add(fp);
    const [rule_id, file, snippet_hash] = fp.split('\u0000');
    entries.push({ rule_id, file, snippet_hash });
  }
  entries.sort((a, b) => cmp(a.file, b.file) || cmp(a.rule_id, b.rule_id) || cmp(a.snippet_hash, b.snippet_hash));
  return { version: 1, entries };
}

/** Same text as `write_baseline` writes (two-space JSON plus a trailing newline). */
export const formatBaseline = (b: BaselineFile): string => `${JSON.stringify(b, null, 2)}\n`;

export function parseBaseline(text: string): Set<string> {
  const data = JSON.parse(text) as { entries?: unknown };
  const fps = new Set<string>();
  if (!data || !Array.isArray(data.entries)) throw new Error('Not a baseline file: missing "entries" array');
  for (const e of data.entries as Record<string, unknown>[]) {
    if (e && typeof e === 'object') fps.add(`${String(e.rule_id ?? '')}\u0000${String(e.file ?? '')}\u0000${String(e.snippet_hash ?? '')}`);
  }
  return fps;
}

/** Fingerprints of each finding, keyed by finding id, for filtering against a loaded baseline. */
export async function fingerprintFindings(findings: ScanFinding[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  for (const f of findings) out.set(f.id, await baselineFingerprint(toCliFinding(f)));
  return out;
}
