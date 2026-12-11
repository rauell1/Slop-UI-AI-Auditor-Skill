/**
 * Request-input variable tracking (browser mirror of `analyze_request_taint` in
 * skills/slop-ui-ai-auditor/scripts/scan_slop.py; keep the two in sync).
 *
 * Finds variables assigned from request input (`req.query`, `request.args`, ...),
 * follows them through further assignments in source order, and reports when one
 * reaches a risky call: outbound URL (SSRF), filesystem path, shell, CORS header or
 * redirect. Direct use of request input in those calls is reported too; the caller
 * drops hits a line rule already reported on the same line.
 */

export interface TaintHit {
  ruleId: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  category: string;
  line: number;
  message: string;
  remediation: string;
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
  skipIf?: RegExp;
  skipIfRaw?: RegExp;
}

export const TAINT_JS_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

export const REQUEST_SOURCE_RE = new RegExp(
  String.raw`(?<![\w$.])(?:req|request|ctx(?:\.request)?)\s*\.\s*` +
    String.raw`(?:query|params|body|headers|cookies|args|form|values|json|files|data|GET|POST|FILES|COOKIES|` +
    String.raw`get_json|query_params|path_params)\b` +
    String.raw`|(?<![\w$.])event\.(?:body|queryStringParameters|pathParameters)\b` +
    String.raw`|\bsearchParams\.get\s*\(`,
);

const SANITIZER_RE = new RegExp(
  String.raw`(?<![\w$])(?:path\.basename|os\.path\.basename|secure_filename|parseInt|parseFloat|Number|int|float|bool|` +
    String.raw`encodeURIComponent|quote|shlex\.quote|uuid\.UUID|is[A-Z_]\w*|validate\w*|sanitize\w*|allow\w*|ALLOW\w*|` +
    String.raw`\w*[sS]chema\.(?:safe)?[pP]arse|[\w$.]+\.(?:has|includes))\s*\(`,
);

const JS_DECL_RE = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])(.*)$/;
const JS_DESTRUCT_RE = /^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+?)?=(?![=>])(.*)$/;
const JS_REASSIGN_RE = /^\s*([A-Za-z_$][\w$]*)\s*\+?=(?![=>])(.*)$/;
const PY_ASSIGN_RE = /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::[^=]+)?\+?=(?!=)(.*)$/;
const PY_DEF_RE = /^\s*(?:async\s+)?def\s+\w+/;

// Redirects to a fixed same-site path ("/user/" + id) or a url_for(...) target are not open redirects.
const SAME_SITE_REDIRECT_RE = /^\s*(?:[fF]?["'`]\/(?![/\\])|url_for\s*\(|reverse\s*\()/;

const SSRF_FIX = 'Parse the URL, allow only `https:`, check the host against an allowlist, and block private/link-local IP ranges.';
const PATH_FIX = 'Resolve the path, confirm it stays inside an allowed base directory, and reject `..` segments and absolute paths.';
const CORS_FIX = 'Compare the Origin against an explicit allowlist before echoing it, and never combine reflection with credentials.';
const REDIRECT_FIX = 'Redirect only to relative paths or to hosts on an explicit allowlist.';

const JS_TAINT_SINKS: TaintSink[] = [
  {
    ruleId: 'ssrf-user-controlled-url',
    severity: 'Critical',
    message: 'Outbound request URL comes from request input{via} (SSRF)',
    remediation: SSRF_FIX,
    pattern:
      /(?<![\w$.])(?:fetch|(?:got|needle|request|axios|superagent)(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request))\s*\(/g,
    firstArgOnly: true,
  },
  {
    ruleId: 'path-traversal-user-input',
    severity: 'Critical',
    message: 'Filesystem path comes from request input{via} (path traversal)',
    remediation: PATH_FIX,
    pattern:
      /(?<![\w$])(?:(?:res|reply)\.(?:sendFile|download)|(?:fs\.(?:promises\.)?|fsp\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync)|path\.(?:join|resolve))\s*\(/g,
    skipIf: /\broot\s*:/,
  },
  {
    ruleId: 'shell-command-interpolation',
    severity: 'Critical',
    message: 'Shell command comes from request input{via}',
    remediation: 'Use `execFile`/`spawn` with an argv array (no shell) and validate each argument against an allowlist.',
    pattern: /(?:(?<![\w$.])|\b(?:child_process|childProcess|cp)\.)exec(?:Sync)?\s*\(/g,
    firstArgOnly: true,
  },
  {
    ruleId: 'reflected-cors-origin',
    severity: 'High',
    message: 'CORS header echoes the request Origin{via}',
    remediation: CORS_FIX,
    pattern: /\.(?:setHeader|header|set)\s*\(\s*["'`]Access-Control-Allow-Origin["'`]\s*,/gi,
    firstArgOnly: true,
  },
  {
    ruleId: 'open-redirect-user-input',
    severity: 'Medium',
    message: 'Redirect target comes from request input{via} (open redirect)',
    remediation: REDIRECT_FIX,
    pattern: /(?<![\w$])(?:res|reply|ctx)\.redirect\s*\(/g,
    skipIfRaw: SAME_SITE_REDIRECT_RE,
  },
];

const PY_TAINT_SINKS: TaintSink[] = [
  {
    ruleId: 'ssrf-user-controlled-url',
    severity: 'Critical',
    message: 'Outbound request URL comes from request input{via} (SSRF)',
    remediation: SSRF_FIX,
    pattern:
      /(?<![\w.])(?:requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|(?:urllib\.request\.)?urlopen|\w*session\.(?:get|post|put|delete|request))\s*\(/g,
    firstArgOnly: true,
  },
  {
    ruleId: 'path-traversal-user-input',
    severity: 'Critical',
    message: 'Filesystem path comes from request input{via} (path traversal)',
    remediation: PATH_FIX,
    pattern: /(?<![\w.])(?:open|send_file|FileResponse|os\.path\.join|os\.remove|os\.unlink|os\.listdir|shutil\.\w+|Path)\s*\(/g,
  },
  {
    ruleId: 'shell-command-interpolation',
    severity: 'Critical',
    message: 'Shell command comes from request input{via}',
    remediation: 'Pass an argv list without `shell=True` and validate each argument against an allowlist.',
    pattern: /(?<![\w.])(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\s*\(/g,
    require: /os\.(?:system|popen)|shell\s*=\s*True/,
  },
  {
    ruleId: 'reflected-cors-origin',
    severity: 'High',
    message: 'CORS header echoes the request Origin{via}',
    remediation: CORS_FIX,
    pattern: /\bheaders\s*\[\s*["']Access-Control-Allow-Origin["']\s*\]\s*=/gi,
    firstArgOnly: true,
    untilEol: true,
  },
  {
    ruleId: 'open-redirect-user-input',
    severity: 'Medium',
    message: 'Redirect target comes from request input{via} (open redirect)',
    remediation: REDIRECT_FIX,
    pattern: /(?<![\w.])(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(/g,
    skipIfRaw: SAME_SITE_REDIRECT_RE,
  },
];

/**
 * Blank comments and string-literal text (keeping newlines and offsets) while keeping
 * the code inside JS template `${...}` and Python f-string `{...}` interpolations.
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
        blank(textStart, j);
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

/** Blank sanitizer calls (and their arguments) so values they wrap don't count as tainted. */
function stripSanitized(expr: string): string {
  const re = new RegExp(SANITIZER_RE.source, 'g');
  if (!re.test(expr)) return expr;
  re.lastIndex = 0;
  const out = expr.split('');
  let m: RegExpExecArray | null;
  while ((m = re.exec(expr)) !== null) {
    const end = Math.min(expr.length, m.index + m[0].length + extractArgs(expr, m.index + m[0].length, false, false).length + 1);
    for (let k = m.index; k < end; k += 1) if (out[k] !== '\n') out[k] = ' ';
  }
  return out.join('');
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
  params: string[][]; // each parameter: the names it binds (destructuring binds several)
  paramLabels: string[];
  start: number; // 0-based first line of the region
  end: number; // 0-based last line (inclusive)
  exprBody?: string; // JS expression-bodied arrow: the returned expression
}

interface FuncSummary {
  paramSinks: Map<number, { sink: TaintSink; line: number; label: string; chain: string[] }[]>;
  paramReturns: Set<number>;
  returnsSource: boolean;
}

const CALL_TOKEN_RE = /(?:(?<![\w$.])|\b(?:this|self)\.)([A-Za-z_$][\w$]*)\s*\(/g;
const JS_FUNC_DECL_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/;
const JS_FUNC_EXPR_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(?:async\s+)?(?:function\b[^(]*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/;
const JS_METHOD_RE = /^\s*(?:(?:public|private|protected|static|async|readonly|override)\s+)*([A-Za-z_$][\w$]*)\s*\(/;
const JS_NOT_METHODS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'with', 'else', 'do', 'typeof', 'await', 'new']);
const PY_DEF_HEAD_RE = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/;

function jsParamNames(raw: string): string[] {
  let param = raw.trim();
  if (!param) return [];
  param = param.split(/(?<![=!<>])=(?![=>])/)[0].trim(); // drop default value
  if (param.startsWith('{') || param.startsWith('[')) {
    let inner = param.slice(1);
    const close = inner.lastIndexOf(param.startsWith('{') ? '}' : ']');
    if (close !== -1) inner = inner.slice(0, close);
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

function findJsFunctions(code: string, codeLines: string[], lineStarts: number[]): FuncInfo[] {
  const funcs: FuncInfo[] = [];
  codeLines.forEach((ln, idx) => {
    let name: string | null = null;
    let parenAt = -1;
    let singleParam: string | null = null;
    let singleParamAt = -1;
    let m = JS_FUNC_DECL_RE.exec(ln);
    if (m) {
      name = m[1];
      parenAt = m.index + m[0].length - 1;
    } else if ((m = JS_FUNC_EXPR_RE.exec(ln))) {
      name = m[1];
      if (m[2]) {
        singleParam = m[2];
        singleParamAt = m.index + m[0].length - m[0].slice(m[0].lastIndexOf(m[2])).length;
      } else parenAt = m.index + m[0].length - 1;
    } else if ((m = JS_METHOD_RE.exec(ln)) && !JS_NOT_METHODS.has(m[1])) {
      // a method needs `{` after its parameter list, not `;` (that would be a call)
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
    const parts = splitTopLevel(paramsText);
    funcs.push({
      name,
      params: parts.map(jsParamNames),
      paramLabels: parts.map((p) => p.trim().split('=')[0].split(':')[0].trim() || '?'),
      start: idx,
      end: endLine,
      exprBody,
    });
  });
  return funcs;
}

/** Python functions by `def` line and indentation (the Python CLI uses the AST instead). */
function findPyFunctions(code: string, codeLines: string[], lineStarts: number[]): FuncInfo[] {
  const funcs: FuncInfo[] = [];
  codeLines.forEach((ln, idx) => {
    const m = PY_DEF_HEAD_RE.exec(ln);
    if (!m) return;
    const indent = m[1].length;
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
      // one-line body: `def f(x): return x`
      if (!/:\s*\S/.test(code.slice(argsStart + paramsText.length + 1).split('\n')[0])) return;
      bodyStart = headerEndLine;
    }
    let labels = splitTopLevel(paramsText)
      .map((p) => p.trim().replace(/^\*{1,2}/, '').split(/[:=]/)[0].trim())
      .filter((p) => p && p !== '/' && p !== '*');
    if (labels.length && (labels[0] === 'self' || labels[0] === 'cls')) labels = labels.slice(1);
    funcs.push({ name: m[2], params: labels.map((l) => [l]), paramLabels: labels, start: bodyStart, end });
  });
  return funcs;
}

interface TaintAnalysis {
  hits: TaintHit[];
  /** (line, ruleId) pairs where request input reaches a sink only through a sanitizer or a
   * helper whose summary shows it does not flow out: a plain pattern-rule hit there is a false positive. */
  cleared: Set<string>;
}

type Taint = { desc: string; root: number | null }; // root null = real request input, i = parameter i
type RawHit = { sink: TaintSink; line: number; via: string; root: number | null; chain: string[] };

export function analyzeRequestTaint(content: string, ext: string): TaintHit[] {
  return analyzeRequestTaintFull(content, ext).hits;
}

export function analyzeRequestTaintFull(content: string, ext: string): TaintAnalysis {
  const python = ext === '.py';
  const empty: TaintAnalysis = { hits: [], cleared: new Set() };
  if (!python && !TAINT_JS_EXTS.includes(ext)) return empty;
  if (!REQUEST_SOURCE_RE.test(content)) return empty;
  const code = blankNonCode(content, python);
  if (!REQUEST_SOURCE_RE.test(code)) return empty;

  const rawLines = content.split('\n');
  const codeLines = code.split('\n');
  const lineStarts = [0];
  for (let k = 0; k < codeLines.length - 1; k += 1) lineStarts.push(lineStarts[k] + codeLines[k].length + 1);
  const sinks = python ? PY_TAINT_SINKS : JS_TAINT_SINKS;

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

  const funcs = (python ? findPyFunctions(code, codeLines, lineStarts) : findJsFunctions(code, codeLines, lineStarts)).slice(0, 2000);
  const funcByName = new Map<string, FuncInfo>();
  for (const fn of funcs) if (!funcByName.has(fn.name)) funcByName.set(fn.name, fn);
  const summaries = new Map<string, FuncSummary>();
  const cleared = new Set<string>();

  const callsIn = (text: string): { name: string; start: number; end: number }[] => {
    const out: { name: string; start: number; end: number }[] = [];
    const re = new RegExp(CALL_TOKEN_RE.source, 'g');
    let cm: RegExpExecArray | null;
    while ((cm = re.exec(text)) !== null) {
      if (funcByName.has(cm[1])) out.push({ name: cm[1], start: cm.index, end: cm.index + cm[0].length });
    }
    return out;
  };

  /** Analyze lines [start, end]; return the hits and the roots that reach a `return`. */
  const run = (start: number, end: number, initial: Map<string, Taint>, inFunction: boolean) => {
    const tainted = new Map(initial);
    const hits: RawHit[] = [];
    const returned = new Set<number | null>();

    const taintsIn = (input: string, depth = 0): { via: string; root: number | null }[] => {
      const found: { via: string; root: number | null }[] = [];
      let expr = stripSanitized(input);
      // Calls to summarized functions count only through what their summary says flows out.
      if (depth < 3 && summaries.size) {
        const spans: [number, number][] = [];
        for (const call of callsIn(expr)) {
          const summ = summaries.get(call.name);
          if (!summ || spans.some(([a, b]) => a <= call.start && call.start < b)) continue;
          const argsText = extractArgs(expr, call.end, false, false);
          spans.push([call.start, Math.min(expr.length, call.end + argsText.length + 1)]);
          if (summ.returnsSource) found.push({ via: ` via the return value of \`${call.name}()\``, root: null });
          if (summ.paramReturns.size) {
            splitTopLevel(argsText).forEach((arg, i) => {
              if (!summ.paramReturns.has(i)) return;
              for (const t of taintsIn(arg, depth + 1)) found.push({ via: ` via \`${call.name}()\`${t.via}`, root: t.root });
            });
          }
        }
        if (spans.length) {
          const chars = expr.split('');
          for (const [a, b] of spans) for (let k = a; k < b; k += 1) if (chars[k] !== '\n') chars[k] = ' ';
          expr = chars.join('');
        }
      }
      if (REQUEST_SOURCE_RE.test(expr)) found.unshift({ via: '', root: null });
      for (const [name, t] of tainted) {
        if (nameRe(name).test(expr)) found.push({ via: ` via \`${name}\` (${t.desc})`, root: t.root });
      }
      return found;
    };

    for (let idx = start; idx <= Math.min(end, codeLines.length - 1); idx += 1) {
      const ln = codeLines[idx];
      if (python && !inFunction && PY_DEF_RE.test(ln)) {
        tainted.clear();
        continue;
      }
      const raw = rawLines[idx] ?? '';

      // 1) Sinks on this line, with the taint state before this line's assignment.
      for (const sink of sinks) {
        const re = new RegExp(sink.pattern.source, sink.pattern.flags.includes('g') ? sink.pattern.flags : `${sink.pattern.flags}g`);
        let m: RegExpExecArray | null;
        let reported = false;
        while (!reported && (m = re.exec(raw)) !== null) {
          const absStart = lineStarts[idx] + m.index;
          if (absStart >= code.length || code[absStart] === ' ') continue;
          const argsStart = absStart + m[0].length;
          const args = extractArgs(code, argsStart, sink.firstArgOnly ?? false, sink.untilEol ?? false);
          if (sink.require && !sink.require.test(code.slice(absStart, argsStart) + args)) continue;
          if (sink.skipIf && sink.skipIf.test(args)) continue;
          if (sink.skipIfRaw && sink.skipIfRaw.test(content.slice(argsStart, argsStart + args.length))) continue;
          const found = taintsIn(args);
          if (!found.length) {
            if (!inFunction && REQUEST_SOURCE_RE.test(args)) cleared.add(`${idx + 1}:${sink.ruleId}`);
            continue;
          }
          for (const t of found) hits.push({ sink, line: idx, via: t.via, root: t.root, chain: [] });
          reported = true;
        }
      }

      // 2) Calls to summarized functions whose parameters reach a sink.
      for (const call of callsIn(ln)) {
        const summ = summaries.get(call.name);
        if (!summ || !summ.paramSinks.size) continue;
        if (/(?:function|def)\s*\*?\s*$/.test(ln.slice(0, call.start))) continue; // the definition itself
        const argsText = extractArgs(code, lineStarts[idx] + call.end, false, false);
        const afterClose = lineStarts[idx] + call.end + argsText.length + 1;
        if (!python && /^\s*(?::[^{;=]+)?\{/.test(code.slice(afterClose, afterClose + 120))) continue; // a method definition
        const fn = funcByName.get(call.name)!;
        const bound = new Map<number, string>();
        splitTopLevel(argsText).forEach((arg, pos) => {
          const kw = python ? /^\s*([A-Za-z_]\w*)\s*=(?!=)([\s\S]*)$/.exec(arg) : null;
          if (kw && fn.paramLabels.includes(kw[1])) bound.set(fn.paramLabels.indexOf(kw[1]), kw[2]);
          else if (!bound.has(pos)) bound.set(pos, arg);
        });
        for (const [i, arg] of bound) {
          for (const entry of summ.paramSinks.get(i) ?? []) {
            for (const t of taintsIn(arg)) {
              hits.push({
                sink: entry.sink,
                line: entry.line,
                via: ` via \`${call.name}()\` parameter \`${entry.label}\`${describeChain(entry.chain)} (called with request input on line ${idx + 1})${t.via}`,
                root: t.root,
                chain: [call.name, ...entry.chain],
              });
            }
          }
        }
      }

      // 3) Returns (for function summaries).
      if (inFunction) {
        const rm = /^\s*return\b(.*)$/.exec(ln);
        if (rm) for (const t of taintsIn(rhsFrom(idx, rm[1]))) returned.add(t.root);
      }

      // 4) Assignments: track variables that receive request input.
      let targets: string[] = [];
      let rhs = '';
      let isDecl = false;
      if (python) {
        const m = PY_ASSIGN_RE.exec(ln);
        if (m && !ln.trimEnd().endsWith(',')) {
          targets = m[1].split(',').map((t) => t.trim());
          rhs = rhsFrom(idx, m[2]);
        }
      } else {
        let m = JS_DESTRUCT_RE.exec(ln);
        if (m) {
          for (let part of m[1].split(',')) {
            part = part.trim().replace(/^\.+/, '').trim();
            if (!part) continue;
            let alias = part.includes(':') ? part.slice(part.indexOf(':') + 1) : part;
            alias = alias.split('=')[0].trim();
            if (/^[A-Za-z_$][\w$]*$/.test(alias)) targets.push(alias);
          }
          rhs = rhsFrom(idx, m[2]);
          isDecl = true;
        } else if ((m = JS_DECL_RE.exec(ln))) {
          targets = [m[1]];
          rhs = rhsFrom(idx, m[2]);
          isDecl = true;
        } else if ((m = JS_REASSIGN_RE.exec(ln)) && !['return', 'yield', 'await', 'typeof'].includes(m[1])) {
          targets = [m[1]];
          rhs = rhsFrom(idx, m[2]);
        }
      }
      if (!targets.length) continue;
      const foundRhs = taintsIn(rhs);
      for (const t of targets) {
        if (foundRhs.length) {
          // prefer real request input over parameter-derived taint
          const root = foundRhs.some((f) => f.root === null) ? null : foundRhs[0].root;
          tainted.set(t, { desc: root === null ? `assigned from request input on line ${idx + 1}` : 'derived from a parameter', root });
        } else if (isDecl && tainted.has(t)) {
          tainted.delete(t); // a fresh declaration with a clean value starts a new variable
        }
      }
    }
    return { hits, returned };
  };

  const summarize = (fn: FuncInfo): FuncSummary => {
    const initial = new Map<string, Taint>();
    fn.params.forEach((names, i) => {
      for (const nm of names) initial.set(nm, { desc: `parameter \`${fn.paramLabels[i]}\` of \`${fn.name}()\``, root: i });
    });
    const { hits, returned } = run(fn.start, fn.end, initial, true);
    if (fn.exprBody !== undefined) {
      fn.params.forEach((names, i) => {
        if (names.some((nm) => nameRe(nm).test(fn.exprBody!))) returned.add(i);
      });
      if (REQUEST_SOURCE_RE.test(fn.exprBody)) returned.add(null);
    }
    const paramSinks: FuncSummary['paramSinks'] = new Map();
    for (const h of hits) {
      if (h.root === null || h.chain.includes(fn.name)) continue; // ignore recursion
      const list = paramSinks.get(h.root) ?? [];
      const label = fn.paramLabels[h.root];
      if (!list.some((e) => e.sink === h.sink && e.line === h.line && e.label === label && e.chain.join() === h.chain.join())) {
        list.push({ sink: h.sink, line: h.line, label, chain: h.chain });
      }
      paramSinks.set(h.root, list);
    }
    const paramReturns = new Set<number>();
    for (const r of returned) if (r !== null) paramReturns.add(r);
    return { paramSinks, paramReturns, returnsSource: returned.has(null) };
  };

  const summaryKey = (s: FuncSummary) =>
    JSON.stringify([
      [...s.paramSinks.entries()].map(([i, v]) => [i, v.map((e) => [e.sink.ruleId, e.line])]).sort(),
      [...s.paramReturns].sort(),
      s.returnsSource,
    ]);

  // Function summaries via a worklist: when a summary changes, its callers are re-analyzed,
  // so f -> g -> ... -> sink chains of any depth resolve. A budget caps pathological files.
  const callers = new Map<string, Set<string>>();
  for (const name of funcByName.keys()) callers.set(name, new Set());
  for (const fn of funcByName.values()) {
    const region = codeLines.slice(fn.start, fn.end + 1).join('\n');
    for (const call of callsIn(region)) if (call.name !== fn.name) callers.get(call.name)!.add(fn.name);
  }
  const worklist = [...funcByName.keys()].reverse(); // later definitions are often callees
  const queued = new Set(worklist);
  let budget = 20 * worklist.length + 50;
  while (worklist.length && budget > 0) {
    budget -= 1;
    const name = worklist.shift()!;
    queued.delete(name);
    const next = summarize(funcByName.get(name)!);
    const prev = summaries.get(name);
    summaries.set(name, next);
    if (!prev || summaryKey(prev) !== summaryKey(next)) {
      for (const caller of callers.get(name) ?? []) {
        if (!queued.has(caller)) {
          worklist.push(caller);
          queued.add(caller);
        }
      }
    }
  }

  // Main pass over the whole file: only real request input (root null) is reported.
  const { hits: allHits } = run(0, codeLines.length - 1, new Map(), false);
  const hits: TaintHit[] = [];
  const seen = new Set<string>();
  for (const h of allHits) {
    const key = `${h.line + 1}:${h.sink.ruleId}`;
    if (h.root !== null || seen.has(key)) continue;
    seen.add(key);
    hits.push({
      ruleId: h.sink.ruleId,
      severity: h.sink.severity,
      category: 'Security & API',
      line: h.line + 1,
      message: h.sink.message.replace('{via}', h.via),
      remediation: h.sink.remediation,
    });
  }
  for (const key of seen) cleared.delete(key);
  return { hits, cleared };
}
