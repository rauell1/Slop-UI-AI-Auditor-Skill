/**
 * Same-function request-input taint for Go, PHP, Ruby, Java and Kotlin.
 * Driven by `lang_taint` in rules.json; a line-for-line port of `analyze_lang_taint` in scan_slop.py.
 */
import rulesJson from '../../skills/slop-ui-ai-auditor/rules/rules.json';
import type { TaintTraceStep } from './requestTaint';

type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface LangTaintHit {
  ruleId: string;
  severity: Severity;
  category: string;
  message: string;
  remediation: string;
  line: number;
  snippet: string;
  trace: TaintTraceStep[];
}

interface JsonLangSink {
  rule_id: string;
  pattern: string;
  args?: string | number;
  require_raw?: string;
  severity?: Severity;
}

interface JsonLangTaint {
  extensions: string[];
  comment: string;
  scope: string;
  assign: string[];
  param_sources?: string[];
  sources: string;
  sanitizers: string;
  blank?: string[];
  sinks: JsonLangSink[];
}

interface LangSink {
  ruleId: string;
  severity: Severity;
  category: string;
  message: string;
  remediation: string;
  pattern: RegExp;
  args: string | number;
  requireRaw?: RegExp;
}

interface LangTaint {
  comment: RegExp;
  scope: RegExp;
  assign: RegExp[];
  paramSources: RegExp[];
  sources: RegExp;
  sanitizers: RegExp;
  blank: RegExp[];
  sinks: LangSink[];
}

interface JsonSinkRef {
  rule_id: string;
  severity: Severity;
  category: string;
  message: string;
  remediation: string;
}

function buildLangTaint(): Map<string, LangTaint> {
  const base = new Map<string, JsonSinkRef>();
  for (const entry of rulesJson.taint_sinks.js as JsonSinkRef[]) if (!base.has(entry.rule_id)) base.set(entry.rule_id, entry);
  const out = new Map<string, LangTaint>();
  const all = (rulesJson as unknown as { lang_taint?: Record<string, JsonLangTaint> }).lang_taint ?? {};
  for (const cfg of Object.values(all)) {
    const lt: LangTaint = {
      comment: new RegExp(cfg.comment),
      scope: new RegExp(cfg.scope),
      assign: cfg.assign.map((p) => new RegExp(p)),
      paramSources: (cfg.param_sources ?? []).map((p) => new RegExp(p, 'g')),
      sources: new RegExp(cfg.sources),
      sanitizers: new RegExp(cfg.sanitizers),
      blank: (cfg.blank ?? []).map((p) => new RegExp(p, 'g')),
      sinks: cfg.sinks.map((s) => {
        const ref = base.get(s.rule_id);
        if (!ref) throw new Error(`lang_taint sink ${s.rule_id} has no JS taint sink to take its message from`);
        return {
          ruleId: s.rule_id,
          severity: s.severity ?? ref.severity,
          category: ref.category,
          message: ref.message,
          remediation: ref.remediation,
          pattern: new RegExp(s.pattern),
          args: s.args ?? 'all',
          requireRaw: s.require_raw ? new RegExp(s.require_raw) : undefined,
        };
      }),
    };
    for (const ext of cfg.extensions) out.set(ext, lt);
  }
  return out;
}

const LANG_TAINT_BY_EXT = buildLangTaint();
const INTERP_RE = /#\{[^}]*\}|\$\{[^}]*\}|\$[A-Za-z_]\w*/g;

export function langTaintSupports(ext: string): boolean {
  return LANG_TAINT_BY_EXT.has(ext);
}

/** Blank string literal contents (keeping `#{...}`, `${...}` and `$name` interpolations). */
function blankStrings(text: string): string {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      let j = i + 1;
      while (j < n && text[j] !== ch) j += text[j] === '\\' ? 2 : 1;
      const inner = text.slice(i + 1, Math.min(j, n));
      const kept = Array.from({ length: inner.length }, () => ' ');
      for (const m of inner.matchAll(INTERP_RE)) {
        for (let k = 0; k < m[0].length; k += 1) kept[(m.index ?? 0) + k] = m[0][k];
      }
      out += ch + kept.join('') + (j < n ? ch : '');
      i = j + 1;
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

/** Top-level comma-separated arguments of the call whose `(` is just before `start`, on one line. */
function splitArgs(text: string, start: number): [string[], number] {
  const args: string[] = [];
  let depth = 0;
  let cur = start;
  let i = start;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      let j = i + 1;
      while (j < n && text[j] !== ch) j += text[j] === '\\' ? 2 : 1;
      i = j + 1;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth += 1;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) {
        args.push(text.slice(cur, i));
        return [args, i];
      }
      depth -= 1;
    } else if (ch === ',' && depth === 0) {
      args.push(text.slice(cur, i));
      cur = i + 1;
    }
    i += 1;
  }
  args.push(text.slice(cur));
  return [args, n];
}

function stripSanitized(expr: string, lt: LangTaint): string {
  let cur = expr;
  for (const pat of lt.blank) cur = cur.replace(pat, (m) => ' '.repeat(m.length));
  for (let round = 0; round < 4; round += 1) {
    const m = lt.sanitizers.exec(cur);
    if (!m) break;
    const [, endIdx] = splitArgs(cur, m.index + m[0].length);
    const end = Math.min(cur.length, endIdx + 1);
    cur = cur.slice(0, m.index) + ' '.repeat(end - m.index) + cur.slice(end);
  }
  return cur;
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function taintOf(expr: string, lt: LangTaint, tainted: Map<string, [number, number]>): [string | null, number] | null {
  const clean = blankStrings(stripSanitized(expr, lt));
  if (lt.sources.test(clean)) return [null, 0];
  for (const [name, [lineNo]] of tainted) {
    if (new RegExp(`(?<![\\w$@])${escapeRe(name)}(?!\\w)`).test(clean)) return [name, lineNo];
  }
  return null;
}

export function analyzeLangTaint(filename: string, content: string, ext: string): LangTaintHit[] {
  const lt = LANG_TAINT_BY_EXT.get(ext);
  if (!lt) return [];
  const hits: LangTaintHit[] = [];
  // name -> [line it was tainted on, indentation of that line]
  let tainted = new Map<string, [number, number]>();
  const rawLines = content.split('\n');
  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const line = rawLines[idx].replace(/\r+$/, '');
    const indent = line.length - line.replace(/^[ \t]+/, '').length;
    if (lt.comment.test(line)) continue;
    if (lt.scope.test(line)) tainted = new Map();
    for (const ps of lt.paramSources) {
      for (const m of line.matchAll(ps)) tainted.set(m[1], [idx + 1, indent]);
    }
    for (const sink of lt.sinks) {
      const m = sink.pattern.exec(line);
      if (!m) continue;
      const mEnd = m.index + m[0].length;
      let argText: string;
      if (sink.args === 'line') {
        argText = line;
      } else if (mEnd > 0 && line[mEnd - 1] === '(') {
        const [parts] = splitArgs(line, mEnd);
        if (sink.args === 'first') argText = parts[0];
        else if (typeof sink.args === 'number') argText = sink.args < parts.length ? parts[sink.args] : '';
        else argText = parts.join(',');
      } else {
        const rest = line.slice(mEnd);
        argText = sink.args !== 'first' ? rest.split(';')[0] : rest.split(',')[0].split(';')[0];
      }
      if (sink.requireRaw && !sink.requireRaw.test(argText)) continue;
      const found = taintOf(argText, lt, tainted);
      if (!found) continue;
      const [variable] = found;
      let srcLine = found[1];
      let via: string;
      if (variable === null) {
        via = '';
        srcLine = idx + 1;
      } else {
        via = ` via \`${variable}\` (assigned from request input on line ${srcLine})`;
      }
      hits.push({
        ruleId: sink.ruleId,
        severity: sink.severity,
        category: sink.category,
        message: sink.message.replace('{via}', via),
        remediation: sink.remediation,
        line: idx + 1,
        snippet: line.trim().slice(0, 120),
        trace: [
          { file: filename, line: srcLine, role: 'source', label: 'request input' },
          { file: filename, line: idx + 1, role: 'sink', label: sink.ruleId },
        ],
      });
    }
    for (const pat of lt.assign) {
      const am = pat.exec(line);
      if (!am) continue;
      const found = taintOf(am[2], lt, tainted);
      for (const raw of am[1].split(',')) {
        const name = raw.trim();
        if (!name || name === '_') continue;
        if (found) {
          const prev = tainted.get(name);
          tainted.set(name, [idx + 1, prev === undefined ? indent : Math.min(prev[1], indent)]);
        }
        // A clean value inside a deeper branch (`if x == "a" { x = "b" }`) does not clear the taint.
        else if (tainted.has(name) && indent <= (tainted.get(name) as [number, number])[1]) tainted.delete(name);
      }
      break;
    }
  }
  const seen = new Set<string>();
  return hits.filter((h) => {
    const key = `${h.line}:${h.ruleId}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
