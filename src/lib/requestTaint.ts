/**
 * Request-input variable tracking (browser mirror of `analyze_repository_taint` in
 * skills/slop-ui-ai-auditor/scripts/scan_slop.py; keep the two in sync).
 *
 * Finds variables assigned from request input (`req.query`, `request.args`, ...),
 * follows them through further assignments in source order, and reports when one
 * reaches a risky call: outbound URL (SSRF), filesystem path, shell, CORS header or
 * redirect. Direct use of request input in those calls is reported too; the caller
 * drops hits a line rule already reported on the same line. Values are followed into
 * functions in the same file and, through imports, in other files of the upload.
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
  paramSinks: Map<number, { sink: TaintSink; file: string; line: number; label: string; chain: string[] }[]>;
  paramReturns: Set<number>;
  returnsSource: boolean;
}

// `fn(`, `this.fn(`, `ns.fn(` and `pkg.mod.fn(` call sites (the full dotted name is group 1)
const DOTTED_CALL_RE = /(?:(?<![\w$.])|\b(?:this|self)\.)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/g;
const JS_FUNC_DECL_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/;
const JS_FUNC_EXPR_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(?:async\s+)?(?:function\b[^(]*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/;
// `module.exports = function (...)`, `exports.name = (...) =>` and an anonymous `export default`
const JS_EXPORTS_FUNC_RE =
  /^\s*(?:module\.exports|(?:module\.)?exports\.([A-Za-z_$][\w$]*)|export\s+default)\s*=?\s*(?:async\s+)?(?:function\b\s*\*?\s*[A-Za-z_$]?[\w$]*\s*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/;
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
    } else if ((m = JS_FUNC_EXPR_RE.exec(ln) ?? JS_EXPORTS_FUNC_RE.exec(ln))) {
      name = m[1] ?? 'default';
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

export interface TaintAnalysis {
  hits: TaintHit[];
  /** (line, ruleId) pairs where request input reaches a sink only through a sanitizer or a
   * helper whose summary shows it does not flow out: a plain pattern-rule hit there is a false positive. */
  cleared: Set<string>;
}


export interface RepoTaintHit extends TaintHit {
  /** File holding the sink (it can differ from the file where the request input starts). */
  file: string;
}

export interface RepoTaintAnalysis {
  hits: RepoTaintHit[];
  /** Per file: `line:ruleId` keys where a plain pattern-rule hit is a false positive. */
  cleared: Map<string, Set<string>>;
}

type Taint = { desc: string; root: number | null }; // root null = real request input, i = parameter i
type RawHit = { sink: TaintSink; file: string; line: number; via: string; root: number | null; chain: string[] };
type FuncKey = string; // `${module path}\u0000${function name}`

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

interface Module {
  rel: string;
  python: boolean;
  content: string;
  lines: string[];
  code: string;
  codeLines: string[];
  lineStarts: number[];
  funcs: Map<string, FuncInfo>;
  imports: Map<string, [string, string]>; // local name -> [module, remote name]
  namespaces: Map<string, string>; // local alias -> module
  starExports: string[];
  exportAlias: Map<string, string>; // exported name -> local function
  hasSource: boolean;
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

function resolveJsSpec(importer: string, spec: string, known: Set<string>): string | null {
  let bases: string[];
  if (spec.startsWith('.')) bases = [joinPath(dirOf(importer), spec)];
  else if (spec.startsWith('@/') || spec.startsWith('~/')) bases = [posixNorm(spec.slice(2)), posixNorm(`src/${spec.slice(2)}`)];
  else if (spec.startsWith('/')) bases = [posixNorm(spec)];
  else return null; // a package from node_modules
  for (const base of bases) {
    const candidates = [base, ...JS_RESOLVE_EXTS.map((e) => base + e), ...JS_RESOLVE_EXTS.map((e) => `${base}/index${e}`)];
    if (/\.(?:js|mjs|cjs)$/.test(base)) {
      // TypeScript ESM imports name the emitted .js file
      const stem = base.slice(0, base.lastIndexOf('.'));
      candidates.push(`${stem}.ts`, `${stem}.tsx`);
    }
    for (const cand of candidates) if (known.has(cand)) return cand;
  }
  return null;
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
    // src/ layouts and imports relative to a parent package directory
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

/** Fill a module's import, namespace, re-export and export-alias tables. */
function parseImports(mod: Module, known: Set<string>): void {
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
          if (submodule && submodule !== target) mod.namespaces.set(local, submodule); // `from pkg import module`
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
      const target = resolveJsSpec(mod.rel, m[2], known);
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
      const target = resolveJsSpec(mod.rel, m[2], known);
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
        mod.imports.set(binding, [target, 'default']); // `const fn = require('./fn')` then fn(x)
      }
      return;
    }
    if ((m = JS_REEXPORT_RE.exec(raw))) {
      const target = resolveJsSpec(mod.rel, m[2], known);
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
 * Track request input across functions and files. A sink may sit in a different file from
 * the request input that reaches it; each hit names the file holding the sink.
 */
export function analyzeRepositoryTaint(files: { path: string; content: string }[]): RepoTaintAnalysis {
  const modules = new Map<string, Module>();
  for (const { path, content } of files) {
    const ext = extOf(path);
    if (ext !== '.py' && !TAINT_JS_EXTS.includes(ext)) continue;
    const rel = posixNorm(path);
    modules.set(rel, {
      rel,
      python: ext === '.py',
      content,
      lines: content.split('\n'),
      code: '',
      codeLines: [],
      lineStarts: [],
      funcs: new Map(),
      imports: new Map(),
      namespaces: new Map(),
      starExports: [],
      exportAlias: new Map(),
      hasSource: false,
    });
  }
  const empty: RepoTaintAnalysis = { hits: [], cleared: new Map() };
  if (!modules.size) return empty;
  const known = new Set(modules.keys());
  for (const mod of modules.values()) parseImports(mod, known);

  // Only modules where request input appears, the modules that import them (they can call a
  // helper returning request input), and everything those import can matter.
  const targetsOf = (mod: Module) => [...[...mod.imports.values()].map(([t]) => t), ...mod.namespaces.values(), ...mod.starExports];
  const importers = new Map<string, Set<string>>();
  for (const mod of modules.values()) {
    for (const t of targetsOf(mod)) {
      if (!importers.has(t)) importers.set(t, new Set());
      importers.get(t)!.add(mod.rel);
    }
  }
  const seeds = new Set<string>();
  let stack = [...modules.values()].filter((m) => REQUEST_SOURCE_RE.test(m.content)).map((m) => m.rel);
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

  for (const rel of relevantSorted) {
    const mod = modules.get(rel)!;
    mod.code = blankNonCode(mod.content, mod.python);
    mod.codeLines = mod.code.split('\n');
    mod.lineStarts = [0];
    for (let k = 0; k < mod.codeLines.length - 1; k += 1) mod.lineStarts.push(mod.lineStarts[k] + mod.codeLines[k].length + 1);
    mod.hasSource = REQUEST_SOURCE_RE.test(mod.code);
    const found = mod.python
      ? findPyFunctions(mod.code, mod.codeLines, mod.lineStarts)
      : findJsFunctions(mod.code, mod.codeLines, mod.lineStarts);
    for (const fn of found.slice(0, 2000)) if (!mod.funcs.has(fn.name)) mod.funcs.set(fn.name, fn);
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

  const resolveCall = (mod: Module, token: string): FuncKey | null => {
    if (!token.includes('.')) {
      if (mod.funcs.has(token)) return keyOf(mod.rel, token);
      const imp = mod.imports.get(token);
      return imp ? resolveExport(imp[0], imp[1]) : null;
    }
    const parts = token.split('.');
    if ((parts[0] === 'this' || parts[0] === 'self') && parts.length === 2) {
      return mod.funcs.has(parts[1]) ? keyOf(mod.rel, parts[1]) : null;
    }
    const prefix = parts.slice(0, -1).join('.');
    const target = mod.namespaces.get(prefix);
    return target ? resolveExport(target, parts[parts.length - 1]) : null;
  };

  type Call = { key: FuncKey; short: string; start: number; end: number };
  const callsIn = (mod: Module, text: string): Call[] => {
    const out: Call[] = [];
    const re = new RegExp(DOTTED_CALL_RE.source, 'g');
    let cm: RegExpExecArray | null;
    while ((cm = re.exec(text)) !== null) {
      const key = resolveCall(mod, cm[1]);
      if (key) out.push({ key, short: cm[1].split('.').pop()!, start: cm.index, end: cm.index + cm[0].length });
    }
    return out;
  };

  const summaries = new Map<FuncKey, FuncSummary>();
  const cleared = new Map<string, Set<string>>();

  /** Analyze lines [start, end] of `mod`; return the hits and the roots that reach a `return`. */
  const run = (mod: Module, start: number, end: number, initial: Map<string, Taint>, inFunction: boolean) => {
    const { python, code, codeLines, lineStarts, lines, content } = mod;
    const sinks = python ? PY_TAINT_SINKS : JS_TAINT_SINKS;
    const tainted = new Map(initial);
    const hits: RawHit[] = [];
    const returned = new Set<number | null>();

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

    const taintsIn = (input: string, depth = 0): { via: string; root: number | null }[] => {
      const found: { via: string; root: number | null }[] = [];
      let expr = stripSanitized(input);
      // Calls to summarized functions count only through what their summary says flows out.
      if (depth < 3 && summaries.size) {
        const spans: [number, number][] = [];
        for (const call of callsIn(mod, expr)) {
          const summ = summaries.get(call.key);
          if (!summ || spans.some(([a, b]) => a <= call.start && call.start < b)) continue;
          const argsText = extractArgs(expr, call.end, false, false);
          spans.push([call.start, Math.min(expr.length, call.end + argsText.length + 1)]);
          if (summ.returnsSource) found.push({ via: ` via the return value of \`${call.short}()\``, root: null });
          if (summ.paramReturns.size) {
            splitTopLevel(argsText).forEach((arg, i) => {
              if (!summ.paramReturns.has(i)) return;
              for (const t of taintsIn(arg, depth + 1)) found.push({ via: ` via \`${call.short}()\`${t.via}`, root: t.root });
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
      const raw = lines[idx] ?? '';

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
            if (!inFunction && REQUEST_SOURCE_RE.test(args)) {
              if (!cleared.has(mod.rel)) cleared.set(mod.rel, new Set());
              cleared.get(mod.rel)!.add(`${idx + 1}:${sink.ruleId}`);
            }
            continue;
          }
          for (const t of found) hits.push({ sink, file: mod.rel, line: idx, via: t.via, root: t.root, chain: [] });
          reported = true;
        }
      }

      // 2) Calls to summarized functions (here or imported) whose parameters reach a sink.
      for (const call of callsIn(mod, ln)) {
        const summ = summaries.get(call.key);
        if (!summ || !summ.paramSinks.size) continue;
        if (/(?:function|def)\s*\*?\s*$/.test(ln.slice(0, call.start))) continue; // the definition itself
        const argsText = extractArgs(code, lineStarts[idx] + call.end, false, false);
        const afterClose = lineStarts[idx] + call.end + argsText.length + 1;
        if (!python && /^\s*(?::[^{;=]+)?\{/.test(code.slice(afterClose, afterClose + 120))) continue; // a method definition
        const [calleeRel, calleeName] = splitKey(call.key);
        const fn = modules.get(calleeRel)!.funcs.get(calleeName)!;
        const bound = new Map<number, string>();
        splitTopLevel(argsText).forEach((arg, pos) => {
          const kw = python ? /^\s*([A-Za-z_]\w*)\s*=(?!=)([\s\S]*)$/.exec(arg) : null;
          if (kw && fn.paramLabels.includes(kw[1])) bound.set(fn.paramLabels.indexOf(kw[1]), kw[2]);
          else if (!bound.has(pos)) bound.set(pos, arg);
        });
        const where = `on line ${idx + 1}`;
        for (const [i, arg] of bound) {
          for (const entry of summ.paramSinks.get(i) ?? []) {
            const place = entry.file === mod.rel ? where : `in \`${mod.rel}\` ${where}`;
            for (const t of taintsIn(arg)) {
              hits.push({
                sink: entry.sink,
                file: entry.file,
                line: entry.line,
                via: ` via \`${call.short}()\` parameter \`${entry.label}\`${describeChain(entry.chain)} (called with request input ${place})${t.via}`,
                root: t.root,
                chain: [call.short, ...entry.chain],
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
            if (IDENT_RE.test(alias)) targets.push(alias);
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

  const summarize = (key: FuncKey): FuncSummary => {
    const [rel, name] = splitKey(key);
    const mod = modules.get(rel)!;
    const fn = mod.funcs.get(name)!;
    const initial = new Map<string, Taint>();
    fn.params.forEach((names, i) => {
      for (const nm of names) initial.set(nm, { desc: `parameter \`${fn.paramLabels[i]}\` of \`${fn.name}()\``, root: i });
    });
    const { hits, returned } = run(mod, fn.start, fn.end, initial, true);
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
      if (
        !list.some(
          (e) => e.sink === h.sink && e.file === h.file && e.line === h.line && e.label === label && e.chain.join() === h.chain.join(),
        )
      ) {
        list.push({ sink: h.sink, file: h.file, line: h.line, label, chain: h.chain });
      }
      paramSinks.set(h.root, list);
    }
    const paramReturns = new Set<number>();
    for (const r of returned) if (r !== null) paramReturns.add(r);
    return { paramSinks, paramReturns, returnsSource: returned.has(null) };
  };

  const summaryKey = (s: FuncSummary) =>
    JSON.stringify([
      [...s.paramSinks.entries()].map(([i, v]) => [i, v.map((e) => [e.sink.ruleId, e.file, e.line])]).sort(),
      [...s.paramReturns].sort(),
      s.returnsSource,
    ]);

  // Worklist over every function in the relevant modules: when a summary changes, its callers
  // (in any file) are re-analyzed, so chains of any depth and across files resolve.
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
  const worklist = [...allKeys].reverse(); // later definitions are often callees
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

  // Main pass: modules where request input can start (it appears there, or the module calls a
  // function that returns request input). Only real request input (root null) is reported.
  const hits: RepoTaintHit[] = [];
  const seen = new Set<string>();
  for (const rel of relevantSorted) {
    const mod = modules.get(rel)!;
    if (!mod.hasSource && !callsIn(mod, mod.code).some((c) => summaries.get(c.key)?.returnsSource)) continue;
    const { hits: allHits } = run(mod, 0, mod.codeLines.length - 1, new Map(), false);
    for (const h of allHits) {
      const key = `${h.file}\u0000${h.line + 1}:${h.sink.ruleId}`;
      if (h.root !== null || seen.has(key)) continue;
      seen.add(key);
      hits.push({
        file: h.file,
        ruleId: h.sink.ruleId,
        severity: h.sink.severity,
        category: 'Security & API',
        line: h.line + 1,
        message: h.sink.message.replace('{via}', h.via),
        remediation: h.sink.remediation,
      });
    }
  }
  for (const key of seen) {
    const [file, lineRule] = key.split('\u0000');
    cleared.get(file)?.delete(lineRule);
  }
  return { hits, cleared };
}
