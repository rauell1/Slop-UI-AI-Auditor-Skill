/**
 * Request-input variable tracking (browser mirror of `analyze_repository_taint` in
 * skills/slop-ui-ai-auditor/scripts/scan_slop.py; keep the two in sync).
 *
 * Finds variables assigned from request input (`req.query`, `request.args`, framework
 * route parameters, Lambda events, `res.locals`), follows them through assignments,
 * single-line arrows, callbacks, class instances, function parameters, return values,
 * and cross-file imports (ES, CommonJS, Python, tsconfig paths, workspace packages)
 * into 12 sink classes.
 */

import rulesJson from '../../skills/slop-ui-ai-auditor/rules/rules.json';

export interface TaintTraceStep {
  file: string;
  line: number;
  role: 'source' | 'call' | 'return' | 'sink';
  label: string;
}

export interface TaintHit {
  ruleId: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  category: string;
  line: number;
  message: string;
  remediation: string;
  trace?: TaintTraceStep[];
}

interface TaintSink {
  ruleId: string;
  severity: TaintHit['severity'];
  message: string;
  remediation: string;
  pattern: RegExp;
  firstArgOnly?: boolean;
  untilEol?: boolean;
  require?: RegExp;
  requireRaw?: RegExp;
  skipIf?: RegExp;
  skipIfRaw?: RegExp;
  extraSanitizer?: RegExp;
  /** The sink is ignored in a file whose text matches this (for example an ORM import for `session.get`). */
  skipIfFile?: RegExp;
}

export const TAINT_JS_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

// Vue / Svelte single-file components: only `<script>` blocks are code; route values are request input,
// and template HTML bindings (`v-html="x"`, `{@html x}`) are XSS sinks checked once the script has run.
export const SFC_EXTS = ['.vue', '.svelte'];
const SFC_SCRIPT_RE = /(<script\b[^>]*>)([\s\S]*?)(<\/script\s*>)/gi;
const SFC_ROUTE_SOURCE_RE =
  /(?<![\w$.])(?:useRoute\s*\(\s*\)|\$route|route)(?=\s*\.\s*(?:query|params)\b)|(?<![\w$.])\$?page(?=\s*\.\s*url\s*\.\s*searchParams\b)/g;
const SFC_REACTIVE_LABEL_RE = /^[ \t]*\$:[ \t]*/gm;
const SFC_HTML_SINK_RE = /\bv-html\s*=\s*(?:"([^"]*)"|'([^']*)')|\{@html\s+([^}]*)\}/g;

function sfcPrepare(content: string): { code: string; sinks: [number, string][] } {
  const keep = new Uint8Array(content.length);
  for (const m of content.matchAll(SFC_SCRIPT_RE)) {
    const bodyStart = m.index! + m[1].length;
    keep.fill(1, bodyStart, bodyStart + m[2].length);
  }
  let code = '';
  for (let i = 0; i < content.length; i += 1) code += keep[i] || content[i] === '\n' ? content[i] : ' ';
  code = code.replace(SFC_ROUTE_SOURCE_RE, (t) => 'req'.padEnd(t.length, ' '));
  code = code.replace(SFC_REACTIVE_LABEL_RE, (t) => ' '.repeat(t.length));
  const sinks: [number, string][] = [];
  for (const m of content.matchAll(SFC_HTML_SINK_RE)) {
    if (keep[m.index!]) continue;
    const expr = m[1] ?? m[2] ?? m[3];
    sinks.push([(content.slice(0, m.index!).match(/\n/g) ?? []).length, expr]);
  }
  return { code, sinks };
}

export const REQUEST_SOURCE_RE = new RegExp(
  String.raw`(?<![\w$.])(?:self\s*\.\s*request|req|request|ctx(?:\.request)?)\s*\.\s*` +
    String.raw`(?:query|params|body|headers|header|cookies|args|form|formData|values|json|files|data|GET|POST|FILES|COOKIES|META|` +
    String.raw`get_json|query_params|path_params|view_args|get|ip|originalUrl|url|nextUrl)\b` +
    String.raw`|(?<![\w$.])self\s*\.\s*kwargs\b` +
    String.raw`|(?<![\w$.])event\s*(?:\.(?:body|queryStringParameters|pathParameters|headers)\b` +
    String.raw`|\[\s*["'](?:body|queryStringParameters|pathParameters|headers)["']\s*\]` +
    String.raw`|\.get\s*\(\s*["'](?:body|queryStringParameters|pathParameters|headers)["'])` +
    String.raw`|\bsearchParams\.get\s*\(`,
);

const PARAM_SOURCE_HINT_RE = new RegExp(
  String.raw`@(?:Query|Param|Body|Headers|Req)\s*\(` +
    String.raw`|@\w*(?:app|router)\.(?:get|post|put|patch|delete|head|options|api_route)\s*\(` +
    String.raw`|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b` +
    String.raw`|\bexport\s+default\s+(?:async\s+)?function\b[\s\S]{0,160}\b(?:params|searchParams)\b` +
    String.raw`|\bdef\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b`,
);

const LAMBDA_EVENT_KEYS = new Set(['body', 'queryStringParameters', 'pathParameters', 'headers']);
const LAMBDA_KEY_PREFIX_RE = /(?<![\w$.])event\s*(?:\[\s*|\.get\s*\(\s*)$/;
const NEST_PARAM_DECORATOR_RE = /@(?:Query|Param|Body|Headers|Req)\s*\(/;
const NEXT_ROUTE_HANDLER_RE = /^\s*export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/;
const NEXT_PAGE_COMPONENT_RE = /^\s*export\s+default\s+(?:async\s+)?function\b/;
const FASTAPI_ROUTE_RE = /@\w*(?:app|router)\.(?:get|post|put|patch|delete|head|options|api_route)\s*\(/i;
const DJANGO_HINT_RE = /\b(?:django|HttpResponse|HttpResponseRedirect|JsonResponse|render|request\.(?:GET|POST|META|body))\b/;
const FASTAPI_SKIP_PARAMS = new Set(['self', 'cls', 'request', 'response', 'background_tasks']);
const FASTAPI_SKIP_TYPES = new Set(['Request', 'Response', 'BackgroundTasks', 'Session', 'AsyncSession', 'WebSocket']);
const REQ_IP_RE = /(?<![\w$.])(?:req|request)\.ip\b/;
const NON_IP_SOURCE_RE = new RegExp(
  String.raw`(?<![\w$.])(?:self\s*\.\s*request|req|request|ctx(?:\.request)?)\s*\.\s*` +
    String.raw`(?:query|params|body|headers|header|cookies|args|form|formData|values|json|files|data|GET|POST|FILES|COOKIES|META|` +
    String.raw`get_json|query_params|path_params|view_args|get|originalUrl|url|nextUrl)\b` +
    String.raw`|(?<![\w$.])self\s*\.\s*kwargs\b` +
    String.raw`|(?<![\w$.])event\s*(?:\.(?:body|queryStringParameters|pathParameters|headers)\b` +
    String.raw`|\[\s*["'](?:body|queryStringParameters|pathParameters|headers)["']\s*\]` +
    String.raw`|\.get\s*\(\s*["'](?:body|queryStringParameters|pathParameters|headers)["'])` +
    String.raw`|\bsearchParams\.get\s*\(`,
);

function lowerSeverity(sev: TaintHit['severity']): TaintHit['severity'] {
  if (sev === 'Critical') return 'High';
  if (sev === 'High') return 'Medium';
  return 'Low';
}

const SANITIZER_RE = new RegExp(
  String.raw`(?<![\w$])(?:path\.basename|os\.path\.basename|secure_filename|parseInt|parseFloat|Number|int|float|bool|` +
    String.raw`encodeURIComponent|quote|shlex\.quote|uuid\.UUID|DOMPurify\.sanitize|bleach\.clean|html\.escape|markupsafe\.escape|` +
    String.raw`(?:[\w$.]+\.)?escape(?:Html|HTML|Attr|Xml|String)?|is[A-Z_]\w*|validate\w*|sanitize\w*|allow\w*|ALLOW\w*|` +
    String.raw`\w*[sS]chema\.(?:safe)?[pP]arse|[\w$.]+\.(?:has|includes))\s*\(`,
);

const JS_DECL_RE = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])(.*)$/;
const JS_DESTRUCT_RE = /^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+?)?=(?![=>])(.*)$/;
const JS_REASSIGN_RE = /^\s*([A-Za-z_$][\w$]*)\s*\+?=(?![=>])(.*)$/;
const PY_ASSIGN_RE = /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::[^=]+)?\+?=(?!=)(.*)$/;
const PY_DEF_RE = /^\s*(?:async\s+)?def\s+\w+/;
// Validation guards: an `if` whose condition rejects a value and whose body exits makes
// that value safe for the rest of the block. Checks that do not exit (only log) change nothing.
const JS_IF_HEAD_RE = /^\s*(?:\}\s*else\s+)?if\s*\(/;
const PY_IF_HEAD_RE = /^\s*(?:el)?if\s+(.+?):\s*(.*)$/;
const JS_EXIT_START_RE = /^\s*(?:return|throw|continue|break)\b/;
const JS_EXIT_IN_BODY_RE = /(?:^|[;{}\n])\s*(?:return|throw|continue|break)\b/;
const PY_EXIT_RE = /^\s*(?:return|raise|continue|break|abort\s*\(|flask\.abort\s*\(|sys\.exit\s*\()/;
// Values assigned from these calls are resolved paths (safe to confine with startsWith).
const RESOLVED_PATH_RE =
  /\b(?:path\.resolve|fs\.realpathSync(?:\.native)?|os\.path\.realpath|os\.path\.abspath|realpath)\s*\(|\)\s*\.\s*resolve\s*\(\s*\)/;
// Pattern rules that flag the line building a value; a later exiting guard on it withdraws them.
const GUARD_CLEARS_RULES = ['path-traversal-user-input', 'ssrf-user-controlled-url', 'open-redirect-user-input'];
// `u = new URL(v)` / `p = urlparse(v)`: validating the parsed value also validates `v`.
const URL_WRAPPER_RE =
  /^\s*(?:await\s+)?(?:new\s+URL|urlparse|urlsplit|urllib\.parse\.urlparse|URL)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]/;

// `Promise.resolve(x).then((v) => ...)` / `p.then(function (v) {...})`: the callback parameter carries the value.
const JS_THEN_BIND_RE =
  /\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*[A-Za-z_$]?[\w$]*\s*\(\s*([A-Za-z_$][\w$]*)[^)]*\)|\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*=>|([A-Za-z_$][\w$]*)\s*=>)/g;
// Receivers a `.then` callback binds from: `Promise.resolve(<expr>)` or a plain identifier / property chain.
const JS_THEN_RECEIVER_RE = /(?:Promise\s*\.\s*resolve\s*\(([\s\S]*)\)|([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*))\s*$/;
// Express `router.param('id', (req, res, next, id) => ...)`: the fourth parameter is the route value.
const JS_ROUTER_PARAM_RE =
  /\b(?:router|app|[A-Za-z_$][\w$]*[Rr]outer)\s*\.\s*param\s*\(\s*['"`][^'"`]*['"`]\s*,\s*(?:async\s+)?(?:function\s*[A-Za-z_$]?[\w$]*\s*)?\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*,\s*([A-Za-z_$][\w$]*)/;
// Instance fields written from request input (`this.url = req.query.u`, `self.url = request.args['u']`).
const FIELD_WRITE_RE = /^\s*(?:this|self)\s*\.\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])([\s\S]*)$/;
const FIELD_READ_RE = /(?<![\w$.])(?:this|self)\s*\.\s*([A-Za-z_$][\w$]*)/g;
const CLASS_DECL_JS_RE = /(?<![\w$.])class\s+[A-Za-z_$][\w$]*[^{]*\{/g;
const CLASS_DECL_PY_RE = /^(\s*)class\s+\w+/;

/** (first, last) line index of every class body, so `this.x` / `self.x` taint stays inside its class. */
function classSpans(codeLines: string[], python: boolean): [number, number][] {
  const spans: [number, number][] = [];
  if (python) {
    codeLines.forEach((ln, i) => {
      const m = CLASS_DECL_PY_RE.exec(ln);
      if (!m) return;
      const ind = m[1].length;
      let end = i;
      for (let j = i + 1; j < codeLines.length; j += 1) {
        const t = codeLines[j];
        if (!t.trim()) continue;
        if (t.length - t.trimStart().length <= ind) break;
        end = j;
      }
      spans.push([i, end]);
    });
    return spans;
  }
  codeLines.forEach((ln, i) => {
    for (const m of ln.matchAll(CLASS_DECL_JS_RE)) {
      let depth = 0;
      let end = -1;
      let j = i;
      let k = (m.index ?? 0) + m[0].length - 1;
      while (j < codeLines.length && end < 0) {
        const row = codeLines[j];
        while (k < row.length) {
          if (row[k] === '{') depth += 1;
          else if (row[k] === '}') {
            depth -= 1;
            if (depth === 0) {
              end = j;
              break;
            }
          }
          k += 1;
        }
        j += 1;
        k = 0;
      }
      spans.push([i, end >= 0 ? end : codeLines.length - 1]);
    }
  });
  return spans;
}

/** Index of the innermost class span containing line `idx`, or -1 outside any class. */
function classAt(spans: [number, number][], idx: number): number {
  let best = -1;
  let bestStart = -1;
  spans.forEach(([start, end], n) => {
    if (start <= idx && idx <= end && start >= bestStart) {
      best = n;
      bestStart = start;
    }
  });
  return best;
}
const SPREAD_RE = /\.\.\.(?=[A-Za-z_$])/g;

const isIdentChar = (c: string): boolean => /[A-Za-z0-9_$.]/.test(c);

/** The expression a `.then` at the end of `text` is called on (balanced parentheses, identifiers, dots). */
function thenReceiver(text: string): string {
  let k = text.length;
  while (k > 0 && /\s/.test(text[k - 1])) k -= 1;
  const end = k;
  while (k > 0) {
    const ch = text[k - 1];
    if (ch === ')') {
      let depth = 0;
      while (k > 0) {
        const c = text[k - 1];
        if (c === ')') depth += 1;
        if (c === '(') depth -= 1;
        k -= 1;
        if (depth === 0) break;
      }
    } else if (isIdentChar(ch) || /\s/.test(ch)) {
      if (/\s/.test(ch) && k - 1 > 0 && !(isIdentChar(text[k - 2]) || text[k - 2] === ')')) break;
      k -= 1;
    } else {
      break;
    }
  }
  return text.slice(k, end).trim();
}

const reEscape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function guardConditionValidates(cond: string, variable: string, python: boolean, resolved: Set<string>): boolean {
  const v = reEscape(variable);
  const attr = String.raw`(?:\s*\.\s*(?:hostname|host|origin|protocol|netloc|scheme))?`;
  if (python) {
    if (new RegExp(String.raw`\b${v}\b[^:]*?\bnot\s+in\s+[A-Za-z_][\w.]*\s*$`).test(cond.trim())) return true;
    if (
      new RegExp(
        String.raw`^\s*not\s+(?:re\.(?:match|fullmatch)|[A-Za-z_][\w.]*\.(?:match|fullmatch))\s*\([^)]*,\s*${v}\s*\)`,
      ).test(cond)
    ) {
      return true;
    }
    if (new RegExp(String.raw`\bnot\s+(?:os\.path\.(?:realpath|abspath)\s*\(\s*${v}\s*\)|${v})\s*\.\s*startswith\s*\(`).test(cond)) {
      if (resolved.has(variable) || new RegExp(String.raw`os\.path\.(?:realpath|abspath)\s*\(\s*${v}\s*\)`).test(cond)) {
        return true;
      }
      if (
        /startswith\s*\(\s*['"]\/['"]\s*\)/.test(cond) &&
        new RegExp(String.raw`${v}\s*\.\s*startswith\s*\(\s*['"]//['"]`).test(cond)
      ) {
        return true;
      }
    }
    if (new RegExp(String.raw`\bnot\s+${v}\s*\.\s*is_relative_to\s*\(`).test(cond) && resolved.has(variable)) return true;
    return false;
  }
  if (new RegExp(String.raw`!\s*[\w$.\[\]'"]+\s*\.\s*(?:has|includes)\s*\(\s*${v}${attr}\s*\)`).test(cond)) return true;
  if (new RegExp(String.raw`!\s*(?:/(?:\\.|[^/\n])+/[a-z]*|[\w$.]+)\s*\.\s*test\s*\(\s*${v}${attr}\s*\)`).test(cond)) {
    return true;
  }
  if (new RegExp(String.raw`!\s*${v}\s*\.\s*match\s*\(`).test(cond)) return true;
  if (new RegExp(String.raw`!\s*${v}\s*\.\s*startsWith\s*\(`).test(cond)) {
    if (resolved.has(variable)) return true;
    if (
      /startsWith\s*\(\s*['"`]\/['"`]\s*\)/.test(cond) &&
      new RegExp(String.raw`${v}\s*\.\s*startsWith\s*\(\s*['"\x60]//['"\x60]`).test(cond)
    ) {
      return true;
    }
  }
  const eq = String.raw`${v}${attr}\s*!==?\s*['"\x60][^'"\x60]*['"\x60]`;
  if (new RegExp(String.raw`^\s*${eq}(?:\s*&&\s*${eq})*\s*$`).test(cond)) return true;
  return false;
}

function guardValidatedVars(
  code: string,
  content: string,
  codeLines: string[],
  lineStarts: number[],
  idx: number,
  python: boolean,
  candidates: string[],
  resolved: Set<string>,
): string[] {
  const ln = codeLines[idx];
  let cond: string;
  if (python) {
    const m = PY_IF_HEAD_RE.exec(ln);
    if (!m) return [];
    const tail = m[2];
    let exits = tail.trim() ? PY_EXIT_RE.test(tail) : false;
    if (!tail.trim()) {
      const indent = ln.length - ln.trimStart().length;
      for (let k = idx + 1; k < Math.min(idx + 4, codeLines.length); k += 1) {
        const nxt = codeLines[k];
        if (!nxt.trim()) continue;
        exits = nxt.length - nxt.trimStart().length > indent && PY_EXIT_RE.test(nxt);
        break;
      }
    }
    if (!exits) return [];
    const ifPos = ln.indexOf('if');
    let g1 = ifPos + 2;
    while (g1 < ln.length && /\s/.test(ln[g1])) g1 += 1;
    // Group 1 is lazy, so it ends at the first `:` after its first character.
    const colon = ln.indexOf(':', g1 + 1);
    cond = content.slice(lineStarts[idx] + ifPos + 2, lineStarts[idx] + colon);
  } else {
    const m = JS_IF_HEAD_RE.exec(ln);
    if (!m) return [];
    const start = lineStarts[idx] + m[0].length;
    const condCode = extractArgs(code, start, false, false);
    const after = start + condCode.length + 1;
    const rest = code.slice(after, after + 600);
    let exits: boolean;
    if (rest.trimStart().startsWith('{')) {
      const brace = after + rest.indexOf('{');
      exits = JS_EXIT_IN_BODY_RE.test(extractArgs(code, brace + 1, false, false));
    } else {
      exits = JS_EXIT_START_RE.test(rest);
    }
    if (!exits) return [];
    cond = content.slice(start, start + condCode.length);
  }
  return candidates.filter((v) => nameRe(v).test(cond) && guardConditionValidates(cond, v, python, resolved));
}
const JS_CALLBACK_BIND_RE =
  /([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\.\s*(?:map|forEach|flatMap|filter|some|every)\s*\(\s*(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)[^)]*\)|([A-Za-z_$][\w$]*))\s*=>/;
const PY_FOR_LOOP_RE = /^\s*(?:async\s+)?for\s+([A-Za-z_]\w*)\s+in\s+(.+?)\s*:/;
const PY_COMP_FOR_RE = /\bfor\s+([A-Za-z_]\w*)\s+in\s+([^\]\)\}]+)/;
const LOCALS_WRITE_RE = /^\s*(?:req|res)\.locals\.([A-Za-z_$][\w$]*)\s*=(?!=)(.*)$/;
const LOCALS_READ_RE = /(?<![\w$.])(?:req|res)\.locals\.([A-Za-z_$][\w$]*)\b/g;
const JS_NEW_ASSIGN_RE =
  /^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(this\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/;
const PY_INST_ASSIGN_RE =
  /^\s*(self\.[A-Za-z_]\w*|[A-Za-z_]\w*)\s*(?::[^=]+?)?=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(/;
const NEW_INSTANCE_CALL_RE =
  /new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\([^()]*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g;
const JS_CLASS_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b/;
const JS_DEFAULT_CLASS_RE = /^\s*export\s+default\s+(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b/;
const JS_FIELD_NEW_RE =
  /^\s*(?:(?:public|private|protected|readonly|static)\s+)*([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/;
const JS_FIELD_TYPE_RE = /^\s*(?:public|private|protected|readonly)\s+([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\b/;
const PY_CLASS_HEAD_RE = /^(\s*)class\s+([A-Za-z_]\w*)\b/;

interface JsonTaintSink {
  rule_id: string;
  severity: TaintHit['severity'];
  category: string;
  message: string;
  remediation: string;
  pattern: string;
  flags?: string;
  first_arg_only?: boolean;
  until_eol?: boolean;
  require?: string;
  require_flags?: string;
  require_raw?: string;
  require_raw_flags?: string;
  skip_if?: string;
  skip_if_flags?: string;
  skip_if_raw?: string;
  skip_if_raw_flags?: string;
  extra_sanitizer?: string;
  extra_sanitizer_flags?: string;
  skip_if_file?: string;
  skip_if_file_flags?: string;
}

const NOSQL_COERCE_RE = new RegExp(rulesJson.shared_patterns.nosql_coerce_js);
const PY_NOSQL_COERCE_RE = new RegExp(rulesJson.shared_patterns.nosql_coerce_py);

function buildTaintSinks(entries: JsonTaintSink[]): TaintSink[] {
  return entries.map((entry) => {
    const rawFlags = entry.flags ?? '';
    const patternFlags = rawFlags.includes('g') ? rawFlags : `${rawFlags}g`;
    return {
      ruleId: entry.rule_id,
      severity: entry.severity,
      message: entry.message,
      remediation: entry.remediation,
      pattern: new RegExp(entry.pattern, patternFlags),
      firstArgOnly: entry.first_arg_only ?? true,
      untilEol: entry.until_eol ?? false,
      require: entry.require ? new RegExp(entry.require, entry.require_flags ?? '') : undefined,
      requireRaw: entry.require_raw ? new RegExp(entry.require_raw, entry.require_raw_flags ?? '') : undefined,
      skipIf: entry.skip_if ? new RegExp(entry.skip_if, entry.skip_if_flags ?? '') : undefined,
      skipIfRaw: entry.skip_if_raw ? new RegExp(entry.skip_if_raw, entry.skip_if_raw_flags ?? '') : undefined,
      extraSanitizer: entry.extra_sanitizer
        ? new RegExp(entry.extra_sanitizer, entry.extra_sanitizer_flags ?? '')
        : undefined,
      skipIfFile: entry.skip_if_file ? new RegExp(entry.skip_if_file, entry.skip_if_file_flags ?? '') : undefined,
    };
  });
}

const JS_TAINT_SINKS: TaintSink[] = buildTaintSinks(rulesJson.taint_sinks.js as JsonTaintSink[]);
const SFC_XSS_SINK: TaintSink = {
  ruleId: 'xss-user-input',
  severity: 'High',
  message: 'Template HTML binding renders route input{via} (XSS); sanitize with `DOMPurify.sanitize()` or bind as text',
  remediation:
    JS_TAINT_SINKS.find((x) => x.ruleId === 'xss-user-input')?.remediation ??
    'Escape untrusted text or sanitize HTML with `DOMPurify.sanitize()`.',
  pattern: /(?!x)x/,
};
const PY_TAINT_SINKS: TaintSink[] = buildTaintSinks(rulesJson.taint_sinks.py as JsonTaintSink[]);

export const LOADED_TAINT_RULE_IDS = {
  js: JS_TAINT_SINKS.map((sink) => sink.ruleId),
  py: PY_TAINT_SINKS.map((sink) => sink.ruleId),
};

/**
 * Blank comments and string-literal text (keeping newlines and offsets) while keeping
 * the code inside JS template `${...}` and Python f-string `{...}` interpolations,
 * plus Lambda event dictionary keys like `event["body"]`.
 */
export function blankNonCode(source: string, python: boolean): string {
  const out = source.split('');
  const n = source.length;

  const blank = (a: number, b: number) => {
    for (let k = a; k < Math.min(b, n); k += 1) {
      if (out[k] !== '\n') out[k] = ' ';
    }
  };

  const skipString = (start: number, quote: string, template: boolean): number => {
    const triple = python && source.startsWith(quote.repeat(3), start);
    const closer = triple ? quote.repeat(3) : quote;
    let j = start + closer.length;
    let textStart = j;
    while (j < n) {
      const ch = source[j];
      if (ch === '\\') {
        j += 2;
        continue;
      }
      if (source.startsWith(closer, j)) {
        const inner = source.slice(textStart, j);
        const keepLambdaKey =
          !triple &&
          quote !== '`' &&
          LAMBDA_EVENT_KEYS.has(inner) &&
          LAMBDA_KEY_PREFIX_RE.test(source.slice(Math.max(0, start - 24), start));
        if (!keepLambdaKey) blank(textStart, j);
        return j + closer.length;
      }
      if (!triple && quote !== '`' && ch === '\n') {
        blank(textStart, j);
        return j;
      }
      if (template && quote === '`' && source.startsWith('${', j)) {
        blank(textStart, j);
        j = skipCode(j + 2, true) + 1;
        textStart = j;
        continue;
      }
      if (template && python && ch === '{') {
        if (source.startsWith('{{', j)) {
          j += 2;
          continue;
        }
        blank(textStart, j);
        j = skipCode(j + 1, true) + 1;
        textStart = j;
        continue;
      }
      j += 1;
    }
    blank(textStart, n);
    return n;
  };

  const skipCode = (start: number, stopBrace: boolean): number => {
    let depth = 0;
    let i = start;
    while (i < n) {
      const ch = source[i];
      if (stopBrace) {
        if (ch === '{') depth += 1;
        else if (ch === '}') {
          if (depth === 0) return i;
          depth -= 1;
        }
      }
      if ((python && ch === '#') || (!python && source.startsWith('//', i))) {
        let j = source.indexOf('\n', i);
        if (j === -1) j = n;
        blank(i, j);
        i = j;
        continue;
      }
      if (!python && source.startsWith('/*', i)) {
        let j = source.indexOf('*/', i + 2);
        j = j === -1 ? n : j + 2;
        blank(i, j);
        i = j;
        continue;
      }
      if (!python && ch === '/') {
        let k = i - 1;
        while (k >= 0 && (source[k] === ' ' || source[k] === '\t')) k -= 1;
        if (k < 0 || '(,=:[!&|?{};\n'.includes(source[k])) {
          let j = i + 1;
          let inClass = false;
          while (j < n && source[j] !== '\n') {
            if (source[j] === '\\') {
              j += 2;
              continue;
            }
            if (source[j] === '[') inClass = true;
            else if (source[j] === ']') inClass = false;
            else if (source[j] === '/' && !inClass) break;
            j += 1;
          }
          if (j < n && source[j] === '/') {
            blank(i + 1, j);
            i = j + 1;
            continue;
          }
        }
      }
      if (ch === '`' && !python) {
        i = skipString(i, '`', true);
        continue;
      }
      if (ch === '"' || ch === "'") {
        let fmt = false;
        if (python) {
          let k = i - 1;
          while (k >= 0 && /[A-Za-z]/.test(source[k]) && i - k <= 2) {
            if (source[k] === 'f' || source[k] === 'F') fmt = true;
            k -= 1;
          }
        }
        i = skipString(i, ch, fmt);
        continue;
      }
      i += 1;
    }
    return i;
  };

  skipCode(0, false);
  return out.join('');
}

function extractArgs(code: string, start: number, firstArgOnly: boolean, untilEol: boolean): string {
  let depth = 0;
  let j = start;
  const limit = Math.min(code.length, start + 800);
  while (j < limit) {
    const ch = code[j];
    if (untilEol && ch === '\n' && depth === 0) break;
    if ('([{'.includes(ch)) depth += 1;
    else if (')]}'.includes(ch)) {
      if (depth === 0) break;
      depth -= 1;
    } else if (ch === ',' && depth === 0 && firstArgOnly) break;
    j += 1;
  }
  return code.slice(start, j);
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const NAME_RE_CACHE = new Map<string, RegExp>();
const nameRe = (name: string): RegExp => {
  let re = NAME_RE_CACHE.get(name);
  if (!re) {
    re = new RegExp(`(?<![\\w$.])${escapeRegExp(name)}(?![\\w$])`);
    NAME_RE_CACHE.set(name, re);
  }
  return re;
};

/** Split call or parameter text on top-level commas. */
function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of text) {
    if ('([{'.includes(ch)) depth += 1;
    else if (')]}'.includes(ch)) depth -= 1;
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

/**
 * Split a blanked JS/TS line into `(colOffset, statement)` segments, unwrapping
 * inline single-line arrow/function block bodies `{ stmt1; stmt2; }`.
 */
function splitJsStatements(ln: string): [number, string][] {
  if (!ln.includes(';')) return [[0, ln]];
  const out: [number, string][] = [];

  const splitSemi = (text: string, base: number) => {
    let depthP = 0;
    let depthB = 0;
    let depthC = 0;
    let start = 0;
    let i = 0;
    const n = text.length;
    while (i < n) {
      const ch = text[i];
      if (ch === '(') depthP += 1;
      else if (ch === ')') depthP = Math.max(0, depthP - 1);
      else if (ch === '[') depthB += 1;
      else if (ch === ']') depthB = Math.max(0, depthB - 1);
      else if (ch === '{') {
        if (depthC === 0) {
          const prefix = text.slice(start, i);
          if (/(?:=>|\bfunction\b[^{;]*\))\s*$/.test(prefix)) {
            let k = i + 1;
            let sub = 1;
            while (k < n && sub > 0) {
              if (text[k] === '{') sub += 1;
              else if (text[k] === '}') sub -= 1;
              k += 1;
            }
            if (sub === 0) {
              const inner = text.slice(i + 1, k - 1);
              if (inner.includes(';')) {
                if (prefix.trim()) out.push([base + start, prefix]);
                splitSemi(inner, base + i + 1);
                start = k;
                i = k;
                continue;
              }
            }
          }
        }
        depthC += 1;
      } else if (ch === '}') {
        depthC = Math.max(0, depthC - 1);
      } else if (ch === ';' && depthP === 0 && depthB === 0 && depthC === 0) {
        const seg = text.slice(start, i);
        if (seg.trim()) out.push([base + start, seg]);
        start = i + 1;
      }
      i += 1;
    }
    const tail = text.slice(start);
    if (tail.trim()) out.push([base + start, tail]);
  };

  splitSemi(ln, 0);
  return out.length ? out : [[0, ln]];
}

/** Blank sanitizer calls (and their arguments) so values they wrap do not count as tainted. */
// Unary plus coerces to a number in JS (`findOne(+id)`), so the value can no longer carry an object or a path.
const UNARY_PLUS_RE = /(^|[(,=[:?])(\s*\+(?!\+)\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)/g;

function stripSanitized(expr: string, extra?: RegExp): string {
  const patterns = extra ? [SANITIZER_RE, extra] : [SANITIZER_RE];
  let cur = expr;
  if (cur.includes('+')) cur = cur.replace(UNARY_PLUS_RE, (_m, pre: string, body: string) => pre + ' '.repeat(body.length));
  for (const pat of patterns) {
    const re = new RegExp(pat.source, 'g');
    if (!re.test(cur)) continue;
    re.lastIndex = 0;
    const out = cur.split('');
    let m: RegExpExecArray | null;
    while ((m = re.exec(cur)) !== null) {
      const end = Math.min(cur.length, m.index + m[0].length + extractArgs(cur, m.index + m[0].length, false, false).length + 1);
      for (let k = m.index; k < end; k += 1) if (out[k] !== '\n') out[k] = ' ';
    }
    cur = out.join('');
  }
  return cur;
}

/** Readable call path; long chains keep the first two and the last function. */
function describeChain(chain: string[]): string {
  if (!chain.length) return '';
  let names = chain.map((c) => `\`${c}()\``);
  if (names.length > 4) names = [...names.slice(0, 2), `${chain.length - 3} more`, names[names.length - 1]];
  return `, passed on through ${names.join(', ')}`;
}

interface FuncInfo {
  name: string;
  params: string[][];
  paramLabels: string[];
  start: number;
  end: number;
  exprBody?: string;
  sourceParamNames: Set<string>;
  className?: string;
}

interface ParamSinkEntry {
  sink: TaintSink;
  file: string;
  line: number;
  label: string;
  chain: string[];
  trace: TaintTraceStep[];
}

interface FuncSummary {
  paramSinks: Map<number, ParamSinkEntry[]>;
  paramReturns: Set<number>;
  returnsSource: boolean;
  returnLine: number;
}

const DOTTED_CALL_RE = /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/g;
const JS_FUNC_DECL_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/;
const JS_FUNC_EXPR_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(?:async\s+)?(?:function\b[^(]*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/;
const JS_EXPORTS_FUNC_RE =
  /^\s*(?:module\.exports|(?:module\.)?exports\.([A-Za-z_$][\w$]*)|export\s+default)\s*=?\s*(?:async\s+)?(?:function\b\s*\*?\s*[A-Za-z_$]?[\w$]*\s*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/;
const JS_METHOD_RE = /^\s*(?:(?:public|private|protected|static|async|readonly|override)\s+)*([A-Za-z_$][\w$]*)\s*\(/;
const JS_NOT_METHODS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'with', 'else', 'do', 'typeof', 'await', 'new']);
const PY_DEF_HEAD_RE = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/;

function jsParamNames(raw: string): string[] {
  let param = raw.trim().replace(/^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+/, '').trim();
  if (!param) return [];
  param = param.split(/(?<![=!<>])=(?![=>])/)[0].trim();
  if (param.startsWith('{') || param.startsWith('[')) {
    const openCh = param[0];
    const closeCh = openCh === '{' ? '}' : ']';
    let depth = 0;
    let closeIdx = -1;
    for (let k = 0; k < param.length; k += 1) {
      if (param[k] === openCh) depth += 1;
      else if (param[k] === closeCh) {
        depth -= 1;
        if (depth === 0) {
          closeIdx = k;
          break;
        }
      }
    }
    const inner = closeIdx !== -1 ? param.slice(1, closeIdx) : param.slice(1);
    const names: string[] = [];
    for (let part of splitTopLevel(inner)) {
      part = part.trim().replace(/^\.+/, '').trim();
      let alias = part.includes(':') ? part.slice(part.indexOf(':') + 1) : part;
      alias = alias.split('=')[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(alias)) names.push(alias);
    }
    return names;
  }
  const m = /^(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)/.exec(param.replace(/^\.+/, '').trim());
  return m ? [m[1]] : [];
}

function findJsFunctions(
  code: string,
  codeLines: string[],
  lineStarts: number[],
): { funcs: FuncInfo[]; thisFields: Map<string, string>; classes: Set<string>; defaultClass: string | null } {
  const funcs: FuncInfo[] = [];
  const thisFields = new Map<string, string>();
  const classes = new Set<string>();
  let defaultClass: string | null = null;
  const classRanges: [string, number, number][] = [];

  codeLines.forEach((ln, idx) => {
    const cm = JS_CLASS_RE.exec(ln);
    if (cm) {
      const cname = cm[1];
      classes.add(cname);
      if (JS_DEFAULT_CLASS_RE.test(ln)) defaultClass = cname;
      const brace = code.indexOf('{', lineStarts[idx] + cm.index + cm[0].length);
      if (brace !== -1) {
        const endAbs = brace + 1 + extractArgs(code, brace + 1, false, false).length;
        classRanges.push([cname, idx, (code.slice(0, endAbs).match(/\n/g) ?? []).length]);
      }
      return;
    }
    const fm = JS_FIELD_NEW_RE.exec(ln);
    if (fm) {
      thisFields.set(fm[1], fm[2]);
    } else {
      const ft = JS_FIELD_TYPE_RE.exec(ln);
      if (ft && /^[A-Z]/.test(ft[2])) thisFields.set(ft[1], ft[2]);
    }
  });

  const enclosingClass = (lineIdx: number): string | undefined => {
    for (const [cname, cstart, cend] of classRanges) {
      if (cstart < lineIdx && lineIdx <= cend) return cname;
    }
    return undefined;
  };

  codeLines.forEach((ln, idx) => {
    let name: string | null = null;
    let parenAt = -1;
    let singleParam: string | null = null;
    let singleParamAt = -1;
    let m = JS_FUNC_DECL_RE.exec(ln);
    if (m) {
      name = m[1];
      parenAt = m.index + m[0].length - 1;
    } else if ((m = JS_FUNC_EXPR_RE.exec(ln) ?? JS_EXPORTS_FUNC_RE.exec(ln))) {
      name = m[1] ?? 'default';
      if (m[2]) {
        singleParam = m[2];
        singleParamAt = m.index + m[0].length - m[0].slice(m[0].lastIndexOf(m[2])).length;
      } else parenAt = m.index + m[0].length - 1;
    } else if ((m = JS_METHOD_RE.exec(ln)) && !JS_NOT_METHODS.has(m[1])) {
      const argsStart = lineStarts[idx] + m.index + m[0].length;
      const close = argsStart + extractArgs(code, argsStart, false, false).length;
      if (/^(?::[^{;=]+)?\{/.test(code.slice(close + 1, close + 200).trimStart())) {
        name = m[1];
        parenAt = m.index + m[0].length - 1;
      }
    }
    if (!name) return;
    let paramsText: string;
    let afterParams: number;
    if (singleParam !== null) {
      paramsText = singleParam;
      afterParams = lineStarts[idx] + ln.indexOf('=>', singleParamAt) + 2;
    } else {
      const absParen = lineStarts[idx] + parenAt;
      paramsText = extractArgs(code, absParen + 1, false, false);
      afterParams = absParen + 1 + paramsText.length + 1;
    }
    const arrow = /^\s*(?::[^={]+)?=>\s*/.exec(code.slice(afterParams, afterParams + 400));
    const bodyPos = afterParams + (arrow ? arrow[0].length : 0);
    const lead = arrow ? null : /^\s*(?::[^{]+?)?\s*\{/.exec(code.slice(bodyPos, bodyPos + 300));
    let exprBody: string | undefined;
    let endAbs: number;
    if (arrow && !code.slice(bodyPos).trimStart().startsWith('{')) {
      exprBody = extractArgs(code, bodyPos, false, false).split(/;|\n\s*\n/)[0];
      endAbs = bodyPos + exprBody.length;
    } else {
      const brace = arrow || lead ? code.indexOf('{', bodyPos) : -1;
      if (brace === -1) return;
      endAbs = brace + 1 + extractArgs(code, brace + 1, false, false).length;
    }
    const endLine = (code.slice(0, endAbs).match(/\n/g) ?? []).length;
    const rawParts = splitTopLevel(paramsText);
    const clsName = enclosingClass(idx);
    if (name === 'constructor' && clsName) {
      for (const rawPart of rawParts) {
        const cleaned = rawPart.trim().replace(/^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+/, '').trim();
        const pm = /^(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\b/.exec(cleaned);
        if (pm && /^[A-Z]/.test(pm[2])) thisFields.set(pm[1], pm[2]);
      }
    }
    const params = rawParts.map(jsParamNames);
    const sourceParamNames = new Set<string>();
    rawParts.forEach((rawPart, pIdx) => {
      if (NEST_PARAM_DECORATOR_RE.test(rawPart)) {
        for (const nm of params[pIdx]) sourceParamNames.add(nm);
      }
    });
    if (NEXT_ROUTE_HANDLER_RE.test(ln) && params.length >= 2) {
      for (const nm of params[1]) sourceParamNames.add(nm);
    } else if (NEXT_PAGE_COMPONENT_RE.test(ln) && params.length >= 1) {
      for (const nm of params[0]) {
        if (nm === 'params' || nm === 'searchParams') sourceParamNames.add(nm);
      }
    }
    const labels = rawParts.map(
      (p) =>
        p
          .trim()
          .replace(/^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+/, '')
          .trim()
          .split('=')[0]
          .split(':')[0]
          .trim() || '?',
    );
    funcs.push({
      name,
      params,
      paramLabels: labels,
      start: idx,
      end: endLine,
      exprBody,
      sourceParamNames,
      className: clsName,
    });
  });
  return { funcs, thisFields, classes, defaultClass };
}

/** Python functions and classes by indentation (the Python CLI uses the AST instead). */
function findPyFunctions(
  content: string,
  code: string,
  codeLines: string[],
  lineStarts: number[],
): { funcs: FuncInfo[]; thisFields: Map<string, string>; classes: Set<string> } {
  const funcs: FuncInfo[] = [];
  const thisFields = new Map<string, string>();
  const classes = new Set<string>();
  const isDjango = DJANGO_HINT_RE.test(content);
  const classRanges: [string, number, number, number][] = [];

  codeLines.forEach((ln, idx) => {
    const cm = PY_CLASS_HEAD_RE.exec(ln);
    if (!cm) return;
    const indent = cm[1].length;
    const cname = cm[2];
    classes.add(cname);
    let end = idx;
    for (let k = idx + 1; k < codeLines.length; k += 1) {
      const line = codeLines[k];
      if (!line.trim()) continue;
      const ind = line.length - line.trimStart().length;
      if (ind <= indent) break;
      end = k;
    }
    classRanges.push([cname, indent, idx, end]);
  });

  const enclosingClass = (lineIdx: number, indent: number): string | undefined => {
    for (let k = classRanges.length - 1; k >= 0; k -= 1) {
      const [cname, cind, cstart, cend] = classRanges[k];
      if (cstart < lineIdx && lineIdx <= cend && indent > cind) return cname;
    }
    return undefined;
  };

  codeLines.forEach((ln, idx) => {
    const m = PY_DEF_HEAD_RE.exec(ln);
    if (!m) return;
    const indent = m[1].length;
    const fnName = m[2];
    const clsName = enclosingClass(idx, indent);
    const argsStart = lineStarts[idx] + m[0].length;
    const paramsText = extractArgs(code, argsStart, false, false);
    const headerEndLine = (code.slice(0, argsStart + paramsText.length).match(/\n/g) ?? []).length;
    let bodyStart = -1;
    let end = headerEndLine;
    for (let k = headerEndLine + 1; k < codeLines.length; k += 1) {
      const line = codeLines[k];
      if (!line.trim()) continue;
      const ind = line.length - line.trimStart().length;
      if (ind <= indent) break;
      if (bodyStart === -1) bodyStart = k;
      end = k;
    }
    if (bodyStart === -1) {
      if (!/:\s*\S/.test(code.slice(argsStart + paramsText.length + 1).split('\n')[0])) return;
      bodyStart = headerEndLine;
    }

    if (fnName === '__init__' && clsName) {
      for (let k = bodyStart; k <= end; k += 1) {
        const im = /^\s*self\.([A-Za-z_]\w*)\s*(?::[^=]+?)?=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(/.exec(codeLines[k]);
        if (im) thisFields.set(im[1], im[2]);
      }
    }

    // Check decorators directly above `def`
    let fastapiRoute = false;
    for (let k = idx - 1; k >= Math.max(0, idx - 6); k -= 1) {
      const prev = codeLines[k].trim();
      if (!prev) continue;
      if (!prev.startsWith('@')) break;
      if (FASTAPI_ROUTE_RE.test(prev)) {
        fastapiRoute = true;
        break;
      }
    }

    const rawParts = splitTopLevel(paramsText).filter((p) => {
      const t = p.trim();
      return t && t !== '/' && t !== '*';
    });
    const parsedParams = rawParts.map((rawP) => {
      const cleaned = rawP.trim().replace(/^\*{1,2}/, '');
      const eqIdx = cleaned.indexOf('=');
      const beforeEq = eqIdx === -1 ? cleaned : cleaned.slice(0, eqIdx);
      const defExpr = eqIdx === -1 ? '' : cleaned.slice(eqIdx + 1).trim();
      const colonIdx = beforeEq.indexOf(':');
      const name = (colonIdx === -1 ? beforeEq : beforeEq.slice(0, colonIdx)).trim();
      const ann = colonIdx === -1 ? '' : beforeEq.slice(colonIdx + 1).trim();
      const annShort = ann.split('.').pop()?.split('[')[0].trim() ?? '';
      return { name, annShort, defExpr };
    });

    const trimmedParams =
      parsedParams.length && (parsedParams[0].name === 'self' || parsedParams[0].name === 'cls')
        ? parsedParams.slice(1)
        : parsedParams;

    const djangoView = isDjango && trimmedParams.length > 0 && trimmedParams[0].name === 'request';
    const sourceParamNames = new Set<string>();
    const labels: string[] = [];

    trimmedParams.forEach((p, pIdx) => {
      labels.push(p.name);
      if (fastapiRoute) {
        const isDepends = /(?:^|\.)Depends\s*\(/.test(p.defExpr);
        if (!FASTAPI_SKIP_PARAMS.has(p.name) && !FASTAPI_SKIP_TYPES.has(p.annShort) && !isDepends) {
          sourceParamNames.add(p.name);
        }
      } else if (djangoView && pIdx >= 1) {
        sourceParamNames.add(p.name);
      }
    });

    funcs.push({
      name: fnName,
      params: labels.map((l) => [l]),
      paramLabels: labels,
      start: bodyStart,
      end,
      sourceParamNames,
      className: clsName,
    });
  });

  return { funcs, thisFields, classes };
}

export interface TaintAnalysis {
  hits: TaintHit[];
  cleared: Set<string>;
}

export interface RepoTaintHit extends TaintHit {
  file: string;
}

export interface RepoTaintAnalysis {
  hits: RepoTaintHit[];
  cleared: Map<string, Set<string>>;
}

type Taint = { desc: string; root: number | null; steps: TaintTraceStep[]; ipOnly: boolean };
type RawHit = {
  sink: TaintSink;
  file: string;
  line: number;
  via: string;
  root: number | null;
  chain: string[];
  trace: TaintTraceStep[];
  ipOnly: boolean;
};
type FuncKey = string; // `${module path}\u0000${function name or Class.method}`

const JS_IMPORT_FROM_RE = /^\s*import\s+(?!type\b)([^'"]+?)\s+from\s+['"]([^'"]+)['"]/;
const JS_REQUIRE_RE = /^\s*(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/;
const JS_REEXPORT_RE = /^\s*export\s+(\*|\{[^}]*\})\s+from\s+['"]([^'"]+)['"]/;
const JS_DEFAULT_EXPORT_RE =
  /^\s*(?:export\s+default\s+(?:async\s+)?(?:function\s*\*?\s*)?|module\.exports\s*=\s*)([A-Za-z_$][\w$]*)\s*(?:[;(]|$)/;
const JS_EXPORTS_ALIAS_RE = /^\s*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$/;
const PY_FROM_IMPORT_RE = /^\s*from\s+(\.*[\w.]*)\s+import\s+(.+)$/;
const PY_IMPORT_RE = /^\s*import\s+(.+)$/;
const JS_RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
const IDENT_RE = /^[A-Za-z_$][\w$]*$/;

interface JsResolverConfig {
  baseUrl: string;
  paths: [string, string, string[]][];
  workspaces: Map<string, [string, string]>;
}

interface Module {
  rel: string;
  python: boolean;
  content: string;
  lines: string[];
  code: string;
  codeLines: string[];
  lineStarts: number[];
  funcs: Map<string, FuncInfo>;
  imports: Map<string, [string, string]>;
  namespaces: Map<string, string>;
  starExports: string[];
  exportAlias: Map<string, string>;
  thisFields: Map<string, string>;
  classes: Set<string>;
  hasSource: boolean;
  sfcSinks: [number, string][];
}

export const posixNorm = (path: string): string => {
  const parts: string[] = [];
  for (const part of path.replace(/\\/g, '/').split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return parts.join('/');
};
const dirOf = (path: string): string => {
  const norm = posixNorm(path);
  const cut = norm.lastIndexOf('/');
  return cut === -1 ? '' : norm.slice(0, cut);
};
const joinPath = (...parts: string[]): string => posixNorm(parts.filter(Boolean).join('/'));
const baseNameOf = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

function globMatch(text: string, pattern: string): boolean {
  const re = new RegExp(
    '^' +
      pattern
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*')
        .replace(/\?/g, '.') +
      '$',
  );
  return re.test(text);
}

function parseJsonc(raw: string): Record<string, unknown> | null {
  const out: string[] = [];
  let i = 0;
  const n = raw.length;
  let inStr = false;
  while (i < n) {
    const ch = raw[i];
    if (inStr) {
      out.push(ch);
      if (ch === '\\' && i + 1 < n) {
        out.push(raw[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') inStr = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out.push(ch);
      i += 1;
      continue;
    }
    if (raw.startsWith('//', i)) {
      const j = raw.indexOf('\n', i + 2);
      i = j === -1 ? n : j;
      continue;
    }
    if (raw.startsWith('/*', i)) {
      const j = raw.indexOf('*/', i + 2);
      i = j === -1 ? n : j + 2;
      continue;
    }
    out.push(ch);
    i += 1;
  }
  const cleaned = out.join('').replace(/,(\s*[}\]])/g, '$1');
  try {
    const parsed = JSON.parse(cleaned);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function buildJsResolverConfig(configFiles: Map<string, string>): JsResolverConfig {
  const cfg: JsResolverConfig = { baseUrl: '', paths: [], workspaces: new Map() };
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    const raw = configFiles.get(name);
    if (!raw) continue;
    const data = parseJsonc(raw);
    const comp = data?.compilerOptions;
    if (!comp || typeof comp !== 'object' || Array.isArray(comp)) continue;
    const compObj = comp as Record<string, unknown>;
    if (typeof compObj.baseUrl === 'string') cfg.baseUrl = posixNorm(compObj.baseUrl);
    if (compObj.paths && typeof compObj.paths === 'object' && !Array.isArray(compObj.paths)) {
      for (const [pat, targets] of Object.entries(compObj.paths as Record<string, unknown>)) {
        if (!Array.isArray(targets)) continue;
        const strTargets = targets.filter((t): t is string => typeof t === 'string');
        if (!strTargets.length) continue;
        const star = pat.indexOf('*');
        if (star !== -1) cfg.paths.push([pat.slice(0, star), pat.slice(star + 1), strTargets]);
        else cfg.paths.push([pat, '', strTargets]);
      }
    }
    break;
  }

  const rootPkgRaw = configFiles.get('package.json');
  const rootPkg = rootPkgRaw ? parseJsonc(rootPkgRaw) : null;
  let wsGlobs: string[] = [];
  if (rootPkg) {
    const ws = rootPkg.workspaces;
    if (Array.isArray(ws)) wsGlobs = ws.filter((w): w is string => typeof w === 'string');
    else if (ws && typeof ws === 'object' && Array.isArray((ws as Record<string, unknown>).packages)) {
      wsGlobs = ((ws as Record<string, unknown>).packages as unknown[]).filter((w): w is string => typeof w === 'string');
    }
  }

  for (const [rel, raw] of configFiles) {
    if (rel === 'package.json' || !rel.endsWith('/package.json')) continue;
    const pkgDir = rel.slice(0, -'/package.json'.length);
    if (wsGlobs.length && !wsGlobs.some((g) => globMatch(pkgDir, g.replace(/\/+$/, '')))) continue;
    const pkg = parseJsonc(raw);
    if (!pkg || typeof pkg.name !== 'string' || !pkg.name) continue;
    let entry = '';
    const exp = pkg.exports;
    if (typeof exp === 'string') entry = exp;
    else if (exp && typeof exp === 'object' && !Array.isArray(exp)) {
      const dot = (exp as Record<string, unknown>)['.'];
      if (typeof dot === 'string') entry = dot;
      else if (dot && typeof dot === 'object' && !Array.isArray(dot)) {
        for (const k of ['import', 'default', 'require', 'types']) {
          const v = (dot as Record<string, unknown>)[k];
          if (typeof v === 'string') {
            entry = v;
            break;
          }
        }
      }
    }
    if (!entry) {
      for (const k of ['source', 'module', 'main']) {
        const v = pkg[k];
        if (typeof v === 'string') {
          entry = v;
          break;
        }
      }
    }
    cfg.workspaces.set(pkg.name, [pkgDir, entry]);
  }
  return cfg;
}

function tryJsBases(bases: string[], known: Set<string>): string | null {
  for (const base of bases) {
    const candidates = [base, ...JS_RESOLVE_EXTS.map((e) => base + e), ...JS_RESOLVE_EXTS.map((e) => `${base}/index${e}`)];
    if (/\.(?:js|mjs|cjs)$/.test(base)) {
      const stem = base.slice(0, base.lastIndexOf('.'));
      candidates.push(`${stem}.ts`, `${stem}.tsx`);
    }
    for (const cand of candidates) if (known.has(cand)) return cand;
  }
  return null;
}

function resolveJsSpec(importer: string, spec: string, known: Set<string>, cfg?: JsResolverConfig): string | null {
  const bases: string[] = [];
  if (spec.startsWith('.')) {
    bases.push(joinPath(dirOf(importer), spec));
  } else {
    if (cfg) {
      for (const [pre, suf, targets] of cfg.paths) {
        if (suf === '' && spec === pre) {
          for (const tgt of targets) bases.push(posixNorm(cfg.baseUrl ? `${cfg.baseUrl}/${tgt}` : tgt));
        } else if (spec.startsWith(pre) && (!suf || spec.endsWith(suf))) {
          const mid = spec.slice(pre.length, suf ? spec.length - suf.length : spec.length);
          for (const tgt of targets) {
            const replaced = tgt.replace('*', mid);
            bases.push(posixNorm(cfg.baseUrl ? `${cfg.baseUrl}/${replaced}` : replaced));
          }
        }
      }
      for (const [pkgName, [pkgDir, entry]] of cfg.workspaces) {
        if (spec === pkgName) {
          if (entry) bases.push(posixNorm(`${pkgDir}/${entry}`));
          bases.push(posixNorm(`${pkgDir}/src/index`), posixNorm(`${pkgDir}/index`));
        } else if (spec.startsWith(`${pkgName}/`)) {
          const sub = spec.slice(pkgName.length + 1);
          bases.push(posixNorm(`${pkgDir}/${sub}`), posixNorm(`${pkgDir}/src/${sub}`));
        }
      }
      if (cfg.baseUrl && !spec.startsWith('/')) bases.push(posixNorm(`${cfg.baseUrl}/${spec}`));
    }
    if (spec.startsWith('@/') || spec.startsWith('~/')) bases.push(posixNorm(spec.slice(2)), posixNorm(`src/${spec.slice(2)}`));
    else if (spec.startsWith('/')) bases.push(posixNorm(spec));
  }
  return bases.length ? tryJsBases(bases, known) : null;
}

function resolvePyModule(importer: string, module: string, known: Set<string>): string | null {
  let roots: string[];
  if (module.startsWith('.')) {
    const dots = module.length - module.replace(/^\.+/, '').length;
    let base = dirOf(importer);
    for (let k = 0; k < dots - 1; k += 1) base = dirOf(base);
    const rest = module.replace(/^\.+/, '');
    roots = [rest ? joinPath(base, rest.replace(/\./g, '/')) : base];
  } else {
    const relPath = module.replace(/\./g, '/');
    roots = [relPath];
    let parent = dirOf(importer);
    while (parent) {
      roots.push(joinPath(parent, relPath));
      parent = dirOf(parent);
    }
    roots.push(`src/${relPath}`);
  }
  for (const root of roots) {
    const norm = posixNorm(root);
    for (const cand of [`${norm}.py`, `${norm}/__init__.py`]) if (known.has(cand)) return cand;
  }
  return null;
}

function parseImports(mod: Module, known: Set<string>, cfg: JsResolverConfig): void {
  const { lines } = mod;
  const keys = mod.python ? ['import'] : ['import', 'require', 'export'];
  lines.forEach((raw, idx) => {
    if (!keys.some((k) => raw.includes(k))) return;
    let m: RegExpExecArray | null;
    if (mod.python) {
      if ((m = PY_FROM_IMPORT_RE.exec(raw))) {
        let namesText = m[2];
        let k = idx;
        if (namesText.includes('(')) {
          while (!namesText.includes(')') && k + 1 < lines.length && k - idx < 40) {
            k += 1;
            namesText += ` ${lines[k]}`;
          }
        }
        namesText = namesText.split('#')[0].replace(/[()\\]/g, ' ');
        const module = m[1];
        const target = resolvePyModule(mod.rel, module, known);
        for (const part of namesText.split(',')) {
          const bits = part.trim().split(/\s+/).filter(Boolean);
          if (!bits.length) continue;
          if (bits[0] === '*') {
            if (target) mod.starExports.push(target);
            continue;
          }
          const remote = bits[0];
          const local = bits.length >= 3 && bits[1] === 'as' ? bits[2] : remote;
          const subSpec = module.replace(/\./g, '') ? `${module}.${remote}` : `${module}${remote}`;
          const submodule = resolvePyModule(mod.rel, subSpec, known);
          if (submodule && submodule !== target) mod.namespaces.set(local, submodule);
          else if (target) mod.imports.set(local, [target, remote]);
        }
        return;
      }
      if ((m = PY_IMPORT_RE.exec(raw)) && !raw.trimStart().startsWith('import (')) {
        for (const part of m[1].split('#')[0].split(',')) {
          const bits = part.trim().split(/\s+/).filter(Boolean);
          if (!bits.length) continue;
          const target = resolvePyModule(mod.rel, bits[0], known);
          if (target) mod.namespaces.set(bits.length >= 3 && bits[1] === 'as' ? bits[2] : bits[0], target);
        }
      }
      return;
    }

    if ((m = JS_IMPORT_FROM_RE.exec(raw))) {
      const target = resolveJsSpec(mod.rel, m[2], known, cfg);
      if (!target) return;
      const clause = m[1].trim();
      const ns = /\*\s+as\s+([A-Za-z_$][\w$]*)/.exec(clause);
      if (ns) mod.namespaces.set(ns[1], target);
      const named = /\{([^}]*)\}/.exec(clause);
      if (named) {
        for (const part of named[1].split(',')) {
          const bits = part.replace(/\btype\s/g, ' ').trim().split(/\s+/).filter(Boolean);
          if (!bits.length) continue;
          mod.imports.set(bits.length >= 3 && bits[1] === 'as' ? bits[2] : bits[0], [target, bits[0]]);
        }
      }
      const def = /^([A-Za-z_$][\w$]*)\s*(?:,|$)/.exec(clause);
      if (def && !clause.startsWith('{') && !clause.startsWith('*')) mod.imports.set(def[1], [target, 'default']);
      return;
    }
    if ((m = JS_REQUIRE_RE.exec(raw))) {
      const target = resolveJsSpec(mod.rel, m[2], known, cfg);
      if (!target) return;
      const binding = m[1];
      if (binding.startsWith('{')) {
        for (let part of binding.slice(1, -1).split(',')) {
          part = part.trim();
          if (!part) continue;
          const [remote, local] = part.includes(':') ? part.split(':', 2) : [part, part];
          mod.imports.set(local.trim(), [target, remote.trim()]);
        }
      } else {
        mod.namespaces.set(binding, target);
        mod.imports.set(binding, [target, 'default']);
      }
      return;
    }
    if ((m = JS_REEXPORT_RE.exec(raw))) {
      const target = resolveJsSpec(mod.rel, m[2], known, cfg);
      if (!target) return;
      if (m[1] === '*') mod.starExports.push(target);
      else {
        for (const part of m[1].slice(1, -1).split(',')) {
          const bits = part.trim().split(/\s+/).filter(Boolean);
          if (!bits.length) continue;
          mod.imports.set(bits.length >= 3 && bits[1] === 'as' ? bits[2] : bits[0], [target, bits[0]]);
        }
      }
      return;
    }
    if ((m = JS_DEFAULT_EXPORT_RE.exec(raw)) && !['function', 'class', 'async'].includes(m[1])) {
      mod.exportAlias.set('default', m[1]);
      return;
    }
    if ((m = JS_EXPORTS_ALIAS_RE.exec(raw))) {
      mod.exportAlias.set(m[1], m[2]);
      return;
    }
    if ((m = /^\s*module\.exports\s*=\s*\{([^}]*)\}/.exec(raw))) {
      for (const part of m[1].split(',')) {
        const cut = part.indexOf(':');
        const key = (cut === -1 ? part : part.slice(0, cut)).trim();
        const val = (cut === -1 ? part : part.slice(cut + 1)).trim();
        if (IDENT_RE.test(key) && IDENT_RE.test(val)) mod.exportAlias.set(key, val);
      }
    }
  });
}

const extOf = (path: string): string => {
  const base = path.slice(path.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  return dot === -1 ? '' : base.slice(dot).toLowerCase();
};

export function analyzeRequestTaint(content: string, ext: string): TaintHit[] {
  return analyzeRequestTaintFull(content, ext).hits;
}

/** Single-file entry point (multi-file scans use `analyzeRepositoryTaint`). */
export function analyzeRequestTaintFull(content: string, ext: string): TaintAnalysis {
  const path = `snippet${ext}`;
  const result = analyzeRepositoryTaint([{ path, content }]);
  return { hits: result.hits.filter((h) => h.file === path), cleared: result.cleared.get(path) ?? new Set() };
}

/**
 * Track request input across functions, class instances, callbacks, locals, and files.
 */
export function analyzeRepositoryTaint(files: { path: string; content: string }[]): RepoTaintAnalysis {
  const modules = new Map<string, Module>();
  const configFiles = new Map<string, string>();

  for (const { path, content } of files) {
    const rel = posixNorm(path);
    const base = baseNameOf(rel);
    if (base === 'tsconfig.json' || base === 'jsconfig.json' || base === 'package.json') {
      configFiles.set(rel, content);
      continue;
    }
    const ext = extOf(path);
    if (ext !== '.py' && !TAINT_JS_EXTS.includes(ext) && !SFC_EXTS.includes(ext)) continue;
    const sfc = SFC_EXTS.includes(ext) ? sfcPrepare(content) : null;
    modules.set(rel, {
      rel,
      python: ext === '.py',
      content: sfc ? sfc.code : content,
      lines: content.split('\n'),
      sfcSinks: sfc ? sfc.sinks : [],
      code: '',
      codeLines: [],
      lineStarts: [],
      funcs: new Map(),
      imports: new Map(),
      namespaces: new Map(),
      starExports: [],
      exportAlias: new Map(),
      thisFields: new Map(),
      classes: new Set(),
      hasSource: false,
    });
  }
  const empty: RepoTaintAnalysis = { hits: [], cleared: new Map() };
  if (!modules.size) return empty;
  const known = new Set(modules.keys());
  const resolverCfg = buildJsResolverConfig(configFiles);
  for (const mod of modules.values()) parseImports(mod, known, resolverCfg);

  const anyLocalsWriters = [...modules.values()].some(
    (m) => !m.python && m.content.includes('.locals.') && /(?:req|res)\.locals\.[A-Za-z_$][\w$]*\s*=(?!=)/.test(m.content),
  );

  const targetsOf = (mod: Module) => [...[...mod.imports.values()].map(([t]) => t), ...mod.namespaces.values(), ...mod.starExports];
  const importers = new Map<string, Set<string>>();
  for (const mod of modules.values()) {
    for (const t of targetsOf(mod)) {
      if (!importers.has(t)) importers.set(t, new Set());
      importers.get(t)!.add(mod.rel);
    }
  }
  const seeds = new Set<string>();
  let stack = [...modules.values()]
    .filter(
      (m) =>
        REQUEST_SOURCE_RE.test(m.content) ||
        PARAM_SOURCE_HINT_RE.test(m.content) ||
        (anyLocalsWriters && !m.python && /(?:req|res)\.locals\.[A-Za-z_$][\w$]*/.test(m.content)) ||
        (!m.python && m.content.includes('.param') && JS_ROUTER_PARAM_RE.test(m.content)),
    )
    .map((m) => m.rel);
  while (stack.length) {
    const rel = stack.pop()!;
    if (seeds.has(rel)) continue;
    seeds.add(rel);
    stack.push(...(importers.get(rel) ?? []));
  }
  const relevant = new Set<string>();
  stack = [...seeds];
  while (stack.length) {
    const rel = stack.pop()!;
    if (relevant.has(rel)) continue;
    relevant.add(rel);
    stack.push(...targetsOf(modules.get(rel)!));
  }
  if (!relevant.size) return empty;
  const relevantSorted = [...relevant].sort();

  const isKnownClassToken = (mod: Module, clsToken: string): boolean => {
    const head = clsToken.split('.')[0];
    const tail = clsToken.split('.').pop() ?? '';
    return mod.classes.has(head) || mod.imports.has(head) || mod.namespaces.has(head) || /^[A-Z]/.test(tail);
  };

  for (const rel of relevantSorted) {
    const mod = modules.get(rel)!;
    mod.code = blankNonCode(mod.content, mod.python);
    mod.codeLines = mod.code.split('\n');
    mod.lineStarts = [0];
    for (let k = 0; k < mod.codeLines.length - 1; k += 1) mod.lineStarts.push(mod.lineStarts[k] + mod.codeLines[k].length + 1);
    let found: FuncInfo[];
    if (mod.python) {
      const parsed = findPyFunctions(mod.content, mod.code, mod.codeLines, mod.lineStarts);
      found = parsed.funcs;
      mod.thisFields = parsed.thisFields;
      mod.classes = parsed.classes;
    } else {
      const parsed = findJsFunctions(mod.code, mod.codeLines, mod.lineStarts);
      found = parsed.funcs;
      mod.thisFields = parsed.thisFields;
      mod.classes = parsed.classes;
      if (parsed.defaultClass) mod.exportAlias.set('default', parsed.defaultClass);
    }
    for (const fn of found.slice(0, 2000)) {
      if (fn.className && !mod.funcs.has(`${fn.className}.${fn.name}`)) mod.funcs.set(`${fn.className}.${fn.name}`, fn);
      if (!mod.funcs.has(fn.name)) mod.funcs.set(fn.name, fn);
    }
    mod.hasSource =
      REQUEST_SOURCE_RE.test(mod.code) ||
      found.some((fn) => fn.sourceParamNames.size > 0) ||
      (!mod.python && mod.code.includes('.param') && JS_ROUTER_PARAM_RE.test(mod.code));
  }

  const keyOf = (rel: string, name: string): FuncKey => `${rel}\u0000${name}`;
  const splitKey = (key: FuncKey): [string, string] => key.split('\u0000') as [string, string];

  const resolveExport = (rel: string, name: string, depth = 0): FuncKey | null => {
    const mod = modules.get(rel);
    if (!mod || !relevant.has(rel) || depth > 6) return null;
    const local = mod.exportAlias.get(name) ?? name;
    if (mod.funcs.has(local)) return keyOf(rel, local);
    const imp = mod.imports.get(local);
    if (imp) {
      const hit = resolveExport(imp[0], imp[1], depth + 1);
      if (hit) return hit;
    }
    for (const star of mod.starExports) {
      const hit = resolveExport(star, local, depth + 1);
      if (hit) return hit;
    }
    return null;
  };

  const resolveClassExport = (rel: string, clsName: string, depth = 0): [string, string] | null => {
    const mod = modules.get(rel);
    if (!mod || !relevant.has(rel) || depth > 6) return null;
    const local = mod.exportAlias.get(clsName) ?? clsName;
    if (mod.classes.has(local)) return [rel, local];
    const imp = mod.imports.get(local);
    if (imp) {
      const hit = resolveClassExport(imp[0], imp[1], depth + 1);
      if (hit) return hit;
    }
    for (const star of mod.starExports) {
      const hit = resolveClassExport(star, local, depth + 1);
      if (hit) return hit;
    }
    return null;
  };

  const resolveClassMethod = (mod: Module, clsToken: string, method: string): FuncKey | null => {
    const parts = clsToken.split('.');
    let targetCls: [string, string] | null = null;
    if (parts.length === 1) {
      targetCls = resolveClassExport(mod.rel, parts[0]);
    } else {
      const prefix = parts.slice(0, -1).join('.');
      const nsMod = mod.namespaces.get(prefix);
      if (nsMod) targetCls = resolveClassExport(nsMod, parts[parts.length - 1]);
    }
    if (!targetCls) return null;
    const [tRel, tCls] = targetCls;
    const tMod = modules.get(tRel);
    if (tMod && tMod.funcs.has(`${tCls}.${method}`)) return keyOf(tRel, `${tCls}.${method}`);
    return null;
  };

  const resolveCall = (mod: Module, token: string, instances?: Map<string, string>): FuncKey | null => {
    if (!token.includes('.')) {
      if (mod.funcs.has(token)) return keyOf(mod.rel, token);
      const imp = mod.imports.get(token);
      return imp ? resolveExport(imp[0], imp[1]) : null;
    }
    const parts = token.split('.');
    if ((parts[0] === 'this' || parts[0] === 'self') && parts.length === 2) {
      return mod.funcs.has(parts[1]) ? keyOf(mod.rel, parts[1]) : null;
    }
    if ((parts[0] === 'this' || parts[0] === 'self') && parts.length === 3) {
      const clsTok = instances?.get(`${parts[0]}.${parts[1]}`) ?? mod.thisFields.get(parts[1]);
      if (clsTok) {
        const hit = resolveClassMethod(mod, clsTok, parts[2]);
        if (hit) return hit;
      }
    }
    if (parts.length === 2) {
      const clsTok = instances?.get(parts[0]);
      if (clsTok) {
        const hit = resolveClassMethod(mod, clsTok, parts[1]);
        if (hit) return hit;
      }
      const staticHit = resolveClassMethod(mod, parts[0], parts[1]);
      if (staticHit) return staticHit;
    }
    const prefix = parts.slice(0, -1).join('.');
    const target = mod.namespaces.get(prefix);
    return target ? resolveExport(target, parts[parts.length - 1]) : null;
  };

  type Call = { key: FuncKey; short: string; start: number; end: number };
  const callsIn = (mod: Module, text: string, instances?: Map<string, string>): Call[] => {
    const out: Call[] = [];
    const newRe = new RegExp(NEW_INSTANCE_CALL_RE.source, 'g');
    let nm: RegExpExecArray | null;
    while ((nm = newRe.exec(text)) !== null) {
      const key = resolveClassMethod(mod, nm[1], nm[2]);
      if (key) out.push({ key, short: nm[2], start: nm.index, end: nm.index + nm[0].length });
    }
    const re = new RegExp(DOTTED_CALL_RE.source, 'g');
    let cm: RegExpExecArray | null;
    while ((cm = re.exec(text)) !== null) {
      const key = resolveCall(mod, cm[1], instances);
      if (key) out.push({ key, short: cm[1].split('.').pop()!, start: cm.index, end: cm.index + cm[0].length });
    }
    return out;
  };

  // Collect repository-wide `req.locals.<k>` / `res.locals.<k>` writers receiving request input
  const taintedLocals = new Map<string, [string, number]>();
  if (anyLocalsWriters) {
    for (const rel of relevantSorted) {
      const mod = modules.get(rel)!;
      if (mod.python || !mod.code.includes('.locals.')) continue;
      const localVars = new Set<string>();
      mod.codeLines.forEach((ln, idx) => {
        for (const [, stmt] of splitJsStatements(ln)) {
          const lm = LOCALS_WRITE_RE.exec(stmt);
          if (lm) {
            const rhs = stripSanitized(lm[2]);
            if (REQUEST_SOURCE_RE.test(rhs) || [...localVars].some((v) => nameRe(v).test(rhs))) {
              if (!taintedLocals.has(lm[1])) taintedLocals.set(lm[1], [rel, idx + 1]);
            }
            continue;
          }
          const dm = JS_DECL_RE.exec(stmt) ?? JS_REASSIGN_RE.exec(stmt);
          if (dm) {
            const rhs = stripSanitized(dm[2]);
            if (REQUEST_SOURCE_RE.test(rhs) || [...localVars].some((v) => nameRe(v).test(rhs))) localVars.add(dm[1]);
          } else {
            const dsm = JS_DESTRUCT_RE.exec(stmt);
            if (dsm) {
              const rhs = stripSanitized(dsm[2]);
              if (REQUEST_SOURCE_RE.test(rhs) || [...localVars].some((v) => nameRe(v).test(rhs))) {
                for (let part of dsm[1].split(',')) {
                  part = part.trim().replace(/^\.+/, '').trim();
                  let alias = part.includes(':') ? part.slice(part.indexOf(':') + 1) : part;
                  alias = alias.split('=')[0].trim();
                  if (IDENT_RE.test(alias)) localVars.add(alias);
                }
              }
            }
          }
        }
      });
    }
  }

  const summaries = new Map<FuncKey, FuncSummary>();
  const cleared = new Map<string, Set<string>>();
  // Per module: tainted fields keyed "<class index>:<field>", and the class spans used for the index.
  const fieldsByRel = new Map<string, { fields: Map<string, number>; spans: [number, number][] }>();

  const run = (mod: Module, start: number, end: number, initial: Map<string, Taint>, inFunction: boolean) => {
    const { python, code, codeLines, lineStarts, lines, content } = mod;
    const sinks = (python ? PY_TAINT_SINKS : JS_TAINT_SINKS).filter(
      (sk) => !sk.skipIfFile || !sk.skipIfFile.test(content),
    );
    const tainted = new Map(initial);
    const nosqlSafeVars = new Set<string>();
    const instances = new Map<string, string>();
    const resolvedVars = new Set<string>();
    const wrapperOf = new Map<string, string>();
    const validatedVars = new Set<string>();
    const sourceLineOf = new Map<string, number>();
    // Line of the assignment that last built each tainted value (`resolved = path.resolve(base, f)`).
    const builtLineOf = new Map<string, number>();
    let fieldEntry = fieldsByRel.get(mod.rel);
    if (!fieldEntry) {
      const fields = new Map<string, number>();
      let spans: [number, number][] = [];
      if (mod.code.includes('this') || mod.code.includes('self')) {
        mod.codeLines.forEach((fLn, fIdx) => {
          const stmts: [number, string][] = mod.python ? [[0, fLn]] : splitJsStatements(fLn);
          for (const [, fStmt] of stmts) {
            const fwm = FIELD_WRITE_RE.exec(fStmt);
            if (fwm && REQUEST_SOURCE_RE.test(stripSanitized(fwm[2]))) {
              if (!spans.length && !fields.size) spans = classSpans(mod.codeLines, mod.python);
              const key = `${classAt(spans, fIdx)}:${fwm[1]}`;
              if (!fields.has(key)) fields.set(key, fIdx + 1);
            }
          }
        });
      }
      fieldEntry = { fields, spans };
      fieldsByRel.set(mod.rel, fieldEntry);
    }
    const taintedFields = fieldEntry.fields;
    const fieldClassSpans = fieldEntry.spans;
    const hits: RawHit[] = [];
    const returned = new Set<number | null>();
    let returnLine = 0;

    const rhsFrom = (idx: number, first: string): string => {
      let text = first;
      let k = idx;
      while (k + 1 < codeLines.length && k - idx < 6) {
        const opened = (text.match(/[([{]/g) ?? []).length - (text.match(/[)\]}]/g) ?? []).length;
        const trimmedEnd = text.trimEnd();
        const continues = ['+', '\\', '=', '?', ':', '||', '&&', '??'].some((t) => trimmedEnd.endsWith(t));
        if (text.trim() && opened <= 0 && !continues) break;
        k += 1;
        text += `\n${codeLines[k]}`;
      }
      return text;
    };

    const taintsIn = (
      input: string,
      curLine: number,
      depth = 0,
      extraSan?: RegExp,
    ): { via: string; root: number | null; steps: TaintTraceStep[]; ipOnly: boolean }[] => {
      const found: { via: string; root: number | null; steps: TaintTraceStep[]; ipOnly: boolean }[] = [];
      let expr = stripSanitized(input, extraSan);
      if (expr.includes('...')) expr = expr.replace(SPREAD_RE, '   ');
      if (depth < 3 && summaries.size) {
        const spans: [number, number][] = [];
        for (const call of callsIn(mod, expr, instances)) {
          const summ = summaries.get(call.key);
          if (!summ || spans.some(([a, b]) => a <= call.start && call.start < b)) continue;
          const argsText = extractArgs(expr, call.end, false, false);
          spans.push([call.start, Math.min(expr.length, call.end + argsText.length + 1)]);
          const [cRel, cName] = splitKey(call.key);
          const retLn = summ.returnLine || modules.get(cRel)!.funcs.get(cName)!.start + 1;
          if (summ.returnsSource) {
            found.push({
              via: ` via the return value of \`${call.short}()\``,
              root: null,
              steps: [{ file: cRel, line: retLn, role: 'return', label: `return from ${call.short}()` }],
              ipOnly: false,
            });
          }
          if (summ.paramReturns.size) {
            splitTopLevel(argsText).forEach((arg, i) => {
              if (!summ.paramReturns.has(i)) return;
              for (const t of taintsIn(arg, curLine, depth + 1, extraSan)) {
                found.push({
                  via: ` via \`${call.short}()\`${t.via}`,
                  root: t.root,
                  steps: [...t.steps, { file: cRel, line: retLn, role: 'return', label: `return from ${call.short}()` }],
                  ipOnly: t.ipOnly,
                });
              }
            });
          }
        }
        if (spans.length) {
          const chars = expr.split('');
          for (const [a, b] of spans) for (let k = a; k < b; k += 1) if (chars[k] !== '\n') chars[k] = ' ';
          expr = chars.join('');
        }
      }
      if (REQUEST_SOURCE_RE.test(expr)) {
        const ipOnly = REQ_IP_RE.test(expr) && !NON_IP_SOURCE_RE.test(expr);
        found.unshift({
          via: '',
          root: null,
          steps: [{ file: mod.rel, line: curLine, role: 'source', label: 'request input' }],
          ipOnly,
        });
      }
      if (!python && taintedLocals.size && expr.includes('.locals.')) {
        const locRe = new RegExp(LOCALS_READ_RE.source, 'g');
        let lm: RegExpExecArray | null;
        while ((lm = locRe.exec(expr)) !== null) {
          const entry = taintedLocals.get(lm[1]);
          if (entry) {
            found.push({
              via: ` via \`res.locals.${lm[1]}\` (set in \`${entry[0]}\` on line ${entry[1]})`,
              root: null,
              steps: [{ file: entry[0], line: entry[1], role: 'source', label: `res.locals.${lm[1]}` }],
              ipOnly: false,
            });
          }
        }
      }
      if (taintedFields.size && (expr.includes('this') || expr.includes('self'))) {
        const clsHere = classAt(fieldClassSpans, curLine - 1);
        for (const fm of expr.matchAll(FIELD_READ_RE)) {
          const fLine = taintedFields.get(`${clsHere}:${fm[1]}`);
          if (fLine === undefined) continue;
          found.push({
            via: ` via field \`${fm[1]}\` (set from request input on line ${fLine})`,
            root: null,
            steps: [{ file: mod.rel, line: fLine, role: 'source', label: `field ${fm[1]}` }],
            ipOnly: false,
          });
        }
      }
      for (const [name, t] of tainted) {
        if (extraSan && nosqlSafeVars.has(name)) continue;
        if (nameRe(name).test(expr)) {
          found.push({ via: ` via \`${name}\` (${t.desc})`, root: t.root, steps: t.steps, ipOnly: t.ipOnly });
        }
      }
      return found;
    };

    const fnSourceByStart = new Map<number, FuncInfo>();
    if (!inFunction) {
      for (const fn of mod.funcs.values()) {
        if (fn.sourceParamNames.size) fnSourceByStart.set(fn.start, fn);
      }
    }

    for (let idx = start; idx <= Math.min(end, codeLines.length - 1); idx += 1) {
      const ln = codeLines[idx];
      const curLine = idx + 1;
      if (!inFunction && fnSourceByStart.has(idx)) {
        const fnS = fnSourceByStart.get(idx)!;
        for (const sp of fnS.sourceParamNames) {
          tainted.set(sp, {
            desc: `framework source parameter \`${sp}\` of \`${fnS.name}()\``,
            root: null,
            steps: [{ file: mod.rel, line: curLine, role: 'source', label: `parameter ${sp}` }],
            ipOnly: false,
          });
        }
      }
      if (python && !inFunction && PY_DEF_RE.test(ln)) {
        if (!fnSourceByStart.has(idx)) {
          tainted.clear();
          nosqlSafeVars.clear();
          continue;
        }
      }
      const raw = lines[idx] ?? '';

      // Validation guards (`if (!ALLOWED.has(u.hostname)) return;`, regex, confinement checks)
      if (tainted.size && ln.includes('if')) {
        for (const gv of guardValidatedVars(code, content, codeLines, lineStarts, idx, python, [...tainted.keys()], resolvedVars)) {
          for (const name of [gv, wrapperOf.get(gv)]) {
            if (!name || !tainted.has(name)) continue;
            tainted.delete(name);
            nosqlSafeVars.delete(name);
            validatedVars.add(name);
            // A sink inside the expression that built the value is covered by the check too, also when the
            // value was built from a variable or a parameter holding the input (`p = path.resolve(base, f)`).
            const builtLines = [...new Set([sourceLineOf.get(name), builtLineOf.get(name)].filter((v): v is number => v !== undefined))].sort((a, b) => a - b);
            for (const built of builtLines) {
              for (let h = hits.length - 1; h >= 0; h -= 1) {
                const hit = hits[h];
                if (hit.file === mod.rel && hit.line + 1 === built && GUARD_CLEARS_RULES.includes(hit.sink.ruleId)) {
                  hits.splice(h, 1);
                }
              }
              if (!inFunction) {
                if (!cleared.has(mod.rel)) cleared.set(mod.rel, new Set());
                for (const rid of GUARD_CLEARS_RULES) cleared.get(mod.rel)!.add(`${built}:${rid}`);
              }
            }
          }
        }
      }

      // Track Python `for item in tainted_list:`
      if (python) {
        const flm = PY_FOR_LOOP_RE.exec(ln);
        if (flm) {
          const iterHits = taintsIn(flm[2], curLine);
          if (iterHits.length) {
            const root = iterHits.some((h) => h.root === null) ? null : iterHits[0].root;
            tainted.set(flm[1], {
              desc: root === null ? `iterated from request input on line ${curLine}` : 'derived from a parameter',
              root,
              steps: iterHits[0].steps,
              ipOnly: iterHits.every((h) => h.ipOnly),
            });
          }
        }
      }

      const stmts: [number, string][] = python ? [[0, ln]] : splitJsStatements(ln);
      for (const [colOffset, stmt] of stmts) {
        // Track class instance assignments
        if (python) {
          const im = PY_INST_ASSIGN_RE.exec(stmt);
          if (im && isKnownClassToken(mod, im[2])) instances.set(im[1], im[2]);
        } else {
          const im = JS_NEW_ASSIGN_RE.exec(stmt);
          if (im) instances.set(im[1], im[2]);
        }

        // Track callback/comprehension item bindings
        const tempBound: [string, Taint | undefined][] = [];
        if (!python) {
          if (!inFunction) {
            const rpm = JS_ROUTER_PARAM_RE.exec(stmt);
            if (rpm) {
              tainted.set(rpm[1], {
                desc: `route parameter callback value on line ${curLine}`,
                root: null,
                steps: [{ file: mod.rel, line: curLine, role: 'source', label: `router.param ${rpm[1]}` }],
                ipOnly: false,
              });
            }
          }
          if (stmt.includes('.then')) {
            for (const thm of stmt.matchAll(JS_THEN_BIND_RE)) {
              const thParam = thm[1] || thm[2] || thm[3];
              const rcv = JS_THEN_RECEIVER_RE.exec(thenReceiver(stmt.slice(0, thm.index!)));
              if (!thParam || !rcv) continue;
              const thHits = taintsIn(rcv[1] !== undefined ? rcv[1] : rcv[2], curLine);
              if (thHits.length) {
                const root = thHits.some((h) => h.root === null) ? null : thHits[0].root;
                tempBound.push([thParam, tainted.get(thParam)]);
                tainted.set(thParam, {
                  desc: root === null ? `promise value from request input on line ${curLine}` : 'derived from a parameter',
                  root,
                  steps: thHits[0].steps,
                  ipOnly: thHits.every((h) => h.ipOnly),
                });
              }
            }
          }
          const cbm = JS_CALLBACK_BIND_RE.exec(stmt);
          if (cbm) {
            const cbParam = cbm[2] || cbm[3];
            if (cbParam) {
              const collHits = taintsIn(cbm[1], curLine);
              if (collHits.length) {
                const root = collHits.some((h) => h.root === null) ? null : collHits[0].root;
                tempBound.push([cbParam, tainted.get(cbParam)]);
                tainted.set(cbParam, {
                  desc: root === null ? `callback item from request input on line ${curLine}` : 'derived from a parameter',
                  root,
                  steps: collHits[0].steps,
                  ipOnly: collHits.every((h) => h.ipOnly),
                });
              }
            }
          }
        } else {
          const compM = PY_COMP_FOR_RE.exec(stmt);
          if (compM) {
            const compHits = taintsIn(compM[2], curLine);
            if (compHits.length) {
              const root = compHits.some((h) => h.root === null) ? null : compHits[0].root;
              tempBound.push([compM[1], tainted.get(compM[1])]);
              tainted.set(compM[1], {
                desc: root === null ? `comprehension item from request input on line ${curLine}` : 'derived from a parameter',
                root,
                steps: compHits[0].steps,
                ipOnly: compHits.every((h) => h.ipOnly),
              });
            }
          }
        }

        const stmtRaw = colOffset < raw.length ? raw.slice(colOffset, colOffset + stmt.length) : '';

        // 1) Sinks on this statement
        for (const sink of sinks) {
          const re = new RegExp(sink.pattern.source, sink.pattern.flags.includes('g') ? sink.pattern.flags : `${sink.pattern.flags}g`);
          let m: RegExpExecArray | null;
          let reported = false;
          while (!reported && (m = re.exec(stmtRaw)) !== null) {
            const absStart = lineStarts[idx] + colOffset + m.index;
            if (absStart >= code.length || code[absStart] === ' ') continue;
            const argsStart = absStart + m[0].length;
            let args = extractArgs(code, argsStart, sink.firstArgOnly ?? false, sink.untilEol ?? false);
            if (!python && stmts.length > 1 && args.includes(';')) args = args.split(';', 1)[0];
            const rawArgs = content.slice(argsStart, argsStart + args.length);
            if (sink.require && !sink.require.test(code.slice(absStart, argsStart) + args)) continue;
            if (sink.requireRaw && !sink.requireRaw.test(rawArgs)) continue;
            if (sink.skipIf && sink.skipIf.test(args)) continue;
            if (sink.skipIfRaw && sink.skipIfRaw.test(rawArgs)) continue;
            const found = taintsIn(args, curLine, 0, sink.extraSanitizer);
            if (!found.length) {
              if (
                !inFunction &&
                (REQUEST_SOURCE_RE.test(args) || [...validatedVars].some((v) => nameRe(v).test(args)))
              ) {
                if (!cleared.has(mod.rel)) cleared.set(mod.rel, new Set());
                cleared.get(mod.rel)!.add(`${curLine}:${sink.ruleId}`);
              }
              continue;
            }
            for (const t of found) {
              const sinkStep: TaintTraceStep = { file: mod.rel, line: curLine, role: 'sink', label: sink.ruleId };
              hits.push({
                sink,
                file: mod.rel,
                line: idx,
                via: t.via,
                root: t.root,
                chain: [],
                trace: [...t.steps, sinkStep],
                ipOnly: t.ipOnly,
              });
            }
            reported = true;
          }
        }

        // 2) Calls to summarized functions (local, imported, or class instance methods)
        for (const call of callsIn(mod, stmt, instances)) {
          const summ = summaries.get(call.key);
          if (!summ || !summ.paramSinks.size) continue;
          if (/(?:function|def)\s*\*?\s*$/.test(stmt.slice(0, call.start))) continue;
          const argsText = extractArgs(code, lineStarts[idx] + colOffset + call.end, false, false);
          const afterClose = lineStarts[idx] + colOffset + call.end + argsText.length + 1;
          if (!python && /^\s*(?::[^{;=]+)?\{/.test(code.slice(afterClose, afterClose + 120))) continue;
          const [calleeRel, calleeName] = splitKey(call.key);
          const fn = modules.get(calleeRel)!.funcs.get(calleeName)!;
          const bound = new Map<number, string>();
          splitTopLevel(argsText).forEach((arg, pos) => {
            const kw = python ? /^\s*([A-Za-z_]\w*)\s*=(?!=)([\s\S]*)$/.exec(arg) : null;
            if (kw && fn.paramLabels.includes(kw[1])) bound.set(fn.paramLabels.indexOf(kw[1]), kw[2]);
            else if (!bound.has(pos)) bound.set(pos, arg);
          });
          const where = `on line ${curLine}`;
          for (const [i, arg] of bound) {
            for (const entry of summ.paramSinks.get(i) ?? []) {
              const place = entry.file === mod.rel ? where : `in \`${mod.rel}\` ${where}`;
              for (const t of taintsIn(arg, curLine, 0, entry.sink.extraSanitizer)) {
                const callStep: TaintTraceStep = {
                  file: mod.rel,
                  line: curLine,
                  role: 'call',
                  label: `${call.short}(${entry.label})`,
                };
                hits.push({
                  sink: entry.sink,
                  file: entry.file,
                  line: entry.line,
                  via: ` via \`${call.short}()\` parameter \`${entry.label}\`${describeChain(entry.chain)} (called with request input ${place})${t.via}`,
                  root: t.root,
                  chain: [call.short, ...entry.chain],
                  trace: [...t.steps, callStep, ...entry.trace],
                  ipOnly: t.ipOnly,
                });
              }
            }
          }
        }

        // 3) Returns (for function summaries)
        if (inFunction) {
          const rm = /^\s*return\b(.*)$/.exec(stmt);
          if (rm) {
            const retExpr = stmts.length > 1 ? rm[1] : rhsFrom(idx, rm[1]);
            const retHits = taintsIn(retExpr, curLine);
            if (retHits.length) {
              returnLine = returnLine || curLine;
              for (const t of retHits) returned.add(t.root);
            }
          }
        }

        // 4) Assignments
        let targets: string[] = [];
        let rhs = '';
        let isDecl = false;
        if (python) {
          const m = PY_ASSIGN_RE.exec(stmt);
          if (m && !stmt.trimEnd().endsWith(',')) {
            targets = m[1].split(',').map((t) => t.trim());
            rhs = rhsFrom(idx, m[2]);
          }
        } else {
          let m = JS_DESTRUCT_RE.exec(stmt);
          if (m) {
            for (let part of m[1].split(',')) {
              part = part.trim().replace(/^\.+/, '').trim();
              if (!part) continue;
              let alias = part.includes(':') ? part.slice(part.indexOf(':') + 1) : part;
              alias = alias.split('=')[0].trim();
              if (IDENT_RE.test(alias)) targets.push(alias);
            }
            rhs = stmts.length > 1 ? m[2] : rhsFrom(idx, m[2]);
            isDecl = true;
          } else if ((m = JS_DECL_RE.exec(stmt))) {
            targets = [m[1]];
            rhs = stmts.length > 1 ? m[2] : rhsFrom(idx, m[2]);
            isDecl = true;
          } else if ((m = JS_REASSIGN_RE.exec(stmt)) && !['return', 'yield', 'await', 'typeof'].includes(m[1])) {
            targets = [m[1]];
            rhs = stmts.length > 1 ? m[2] : rhsFrom(idx, m[2]);
          }
        }
        if (targets.length) {
          for (const t of targets) {
            validatedVars.delete(t);
            if (REQUEST_SOURCE_RE.test(rhs)) {
              sourceLineOf.set(t, curLine);
            } else if (sourceLineOf.has(t) && ![...sourceLineOf.keys()].some((o) => o !== t && nameRe(o).test(rhs))) {
              sourceLineOf.delete(t);
            } else {
              for (const o of [...sourceLineOf.keys()]) {
                if (o !== t && nameRe(o).test(rhs)) {
                  sourceLineOf.set(t, sourceLineOf.get(o)!);
                  break;
                }
              }
            }
            if (REQUEST_SOURCE_RE.test(rhs) || [...tainted.keys()].some((o) => o !== t && nameRe(o).test(rhs))) builtLineOf.set(t, curLine);
            else builtLineOf.delete(t);
            if (RESOLVED_PATH_RE.test(rhs)) resolvedVars.add(t);
            else resolvedVars.delete(t);
            const wm = URL_WRAPPER_RE.exec(rhs);
            if (wm && tainted.has(wm[1])) wrapperOf.set(t, wm[1]);
            else wrapperOf.delete(t);
          }
          const foundRhs = taintsIn(rhs, curLine);
          const coercePat = python ? PY_NOSQL_COERCE_RE : NOSQL_COERCE_RE;
          const coercedRhs = foundRhs.length > 0 && taintsIn(rhs, curLine, 0, coercePat).length === 0;
          for (const t of targets) {
            if (foundRhs.length) {
              const root = foundRhs.some((f) => f.root === null) ? null : foundRhs[0].root;
              tainted.set(t, {
                desc: root === null ? `assigned from request input on line ${curLine}` : 'derived from a parameter',
                root,
                steps: foundRhs[0].steps,
                ipOnly: foundRhs.every((f) => f.ipOnly),
              });
              if (coercedRhs) nosqlSafeVars.add(t);
              else nosqlSafeVars.delete(t);
            } else if (isDecl && tainted.has(t)) {
              tainted.delete(t);
              nosqlSafeVars.delete(t);
            }
          }
        }

        const openBraces = (stmt.match(/\{/g) ?? []).length;
        const closeBraces = (stmt.match(/\}/g) ?? []).length;
        if (tempBound.length && (python || openBraces <= closeBraces)) {
          for (const [nm, prev] of tempBound) {
            if (prev === undefined) tainted.delete(nm);
            else tainted.set(nm, prev);
          }
        }
      }
    }
    // Template HTML bindings of a single-file component see the script's final top-level state.
    if (!inFunction && mod.sfcSinks.length) {
      for (const [sIdx, sExpr] of mod.sfcSinks) {
        const t = taintsIn(sExpr, sIdx + 1)[0];
        if (!t) continue;
        hits.push({
          sink: SFC_XSS_SINK,
          file: mod.rel,
          line: sIdx,
          via: t.via,
          root: t.root,
          chain: [],
          trace: [...t.steps, { file: mod.rel, line: sIdx + 1, role: 'sink', label: SFC_XSS_SINK.ruleId }],
          ipOnly: t.ipOnly,
        });
      }
    }
    return { hits, returned, returnLine };
  };

  const summarize = (key: FuncKey): FuncSummary => {
    const [rel, name] = splitKey(key);
    const mod = modules.get(rel)!;
    const fn = mod.funcs.get(name)!;
    const initial = new Map<string, Taint>();
    fn.params.forEach((names, i) => {
      for (const nm of names) {
        if (fn.sourceParamNames.has(nm)) {
          initial.set(nm, {
            desc: `framework source parameter \`${nm}\` of \`${fn.name}()\``,
            root: null,
            steps: [{ file: mod.rel, line: fn.start + 1, role: 'source', label: `parameter ${nm}` }],
            ipOnly: false,
          });
        } else {
          initial.set(nm, { desc: `parameter \`${fn.paramLabels[i]}\` of \`${fn.name}()\``, root: i, steps: [], ipOnly: false });
        }
      }
    });
    const { hits, returned, returnLine: retLine0 } = run(mod, fn.start, fn.end, initial, true);
    let retLine = retLine0;
    if (fn.exprBody !== undefined) {
      fn.params.forEach((names, i) => {
        if (names.some((nm) => nameRe(nm).test(fn.exprBody!))) {
          if (names.some((nm) => fn.sourceParamNames.has(nm))) returned.add(null);
          else returned.add(i);
        }
      });
      if (REQUEST_SOURCE_RE.test(fn.exprBody)) returned.add(null);
      retLine = retLine || fn.start + 1;
    }
    const paramSinks: FuncSummary['paramSinks'] = new Map();
    for (const h of hits) {
      if (h.root === null || h.chain.includes(fn.name)) continue;
      const list = paramSinks.get(h.root) ?? [];
      const label = fn.paramLabels[h.root];
      if (!list.some((e) => e.sink.ruleId === h.sink.ruleId && e.file === h.file && e.line === h.line)) {
        list.push({ sink: h.sink, file: h.file, line: h.line, label, chain: h.chain, trace: h.trace });
      }
      paramSinks.set(h.root, list);
    }
    const paramReturns = new Set<number>();
    for (const r of returned) if (r !== null) paramReturns.add(r);
    return { paramSinks, paramReturns, returnsSource: returned.has(null), returnLine: retLine };
  };

  const summaryKey = (s: FuncSummary) =>
    JSON.stringify([
      [...s.paramSinks.entries()].map(([i, v]) => [i, v.map((e) => [e.sink.ruleId, e.file, e.line])]).sort(),
      [...s.paramReturns].sort(),
      s.returnsSource,
    ]);

  const allKeys: FuncKey[] = [];
  for (const rel of relevantSorted) for (const name of modules.get(rel)!.funcs.keys()) allKeys.push(keyOf(rel, name));
  const callers = new Map<FuncKey, Set<FuncKey>>(allKeys.map((k) => [k, new Set<FuncKey>()]));
  for (const key of allKeys) {
    const [rel, name] = splitKey(key);
    const mod = modules.get(rel)!;
    const fn = mod.funcs.get(name)!;
    const region = mod.codeLines.slice(fn.start, fn.end + 1).join('\n');
    for (const call of callsIn(mod, region)) if (call.key !== key) callers.get(call.key)?.add(key);
  }
  const worklist = [...allKeys].reverse();
  const queued = new Set(worklist);
  let budget = 20 * worklist.length + 50;
  while (worklist.length && budget > 0) {
    budget -= 1;
    const key = worklist.shift()!;
    queued.delete(key);
    const next = summarize(key);
    const prev = summaries.get(key);
    summaries.set(key, next);
    if (!prev || summaryKey(prev) !== summaryKey(next)) {
      for (const caller of callers.get(key) ?? []) {
        if (!queued.has(caller)) {
          worklist.push(caller);
          queued.add(caller);
        }
      }
    }
  }

  const dedupTrace = (steps: TaintTraceStep[]): TaintTraceStep[] => {
    const out: TaintTraceStep[] = [];
    const seenT = new Set<string>();
    for (const s of steps) {
      const k = `${s.file}\u0000${s.line}\u0000${s.role}`;
      if (seenT.has(k)) continue;
      seenT.add(k);
      out.push(s);
    }
    return out;
  };

  const hits: RepoTaintHit[] = [];
  const seen = new Set<string>();
  for (const rel of relevantSorted) {
    const mod = modules.get(rel)!;
    const hasLocalsRead = taintedLocals.size > 0 && !mod.python && mod.code.includes('.locals.');
    if (!mod.hasSource && !hasLocalsRead && !callsIn(mod, mod.code).some((c) => summaries.get(c.key)?.returnsSource)) continue;
    const { hits: allHits } = run(mod, 0, mod.codeLines.length - 1, new Map(), false);
    for (const h of allHits) {
      const key = `${h.file}\u0000${h.line + 1}:${h.sink.ruleId}`;
      if (h.root !== null || seen.has(key)) continue;
      seen.add(key);
      hits.push({
        file: h.file,
        ruleId: h.sink.ruleId,
        severity: h.ipOnly ? lowerSeverity(h.sink.severity) : h.sink.severity,
        category: 'Security & API',
        line: h.line + 1,
        message: h.sink.message.replace('{via}', h.via),
        remediation: h.sink.remediation,
        trace: dedupTrace(h.trace),
      });
    }
  }
  const reported = new Set(hits.map((h) => `${h.file}\u0000${h.line}:${h.ruleId}`));
  const cleanCleared = new Map<string, Set<string>>();
  for (const [rel, keys] of cleared) {
    const kept = new Set([...keys].filter((k) => !reported.has(`${rel}\u0000${k}`)));
    if (kept.size) cleanCleared.set(rel, kept);
  }
  return { hits, cleared: cleanCleared };
}
