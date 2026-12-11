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
      /(?<![\w$.])(?:fetch|got|needle|request|axios(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request)|superagent\.(?:get|post))\s*\(/g,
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
const nameRe = (name: string) => new RegExp(`(?<![\\w$.])${escapeRegExp(name)}(?![\\w$])`);

export function analyzeRequestTaint(content: string, ext: string): TaintHit[] {
  const python = ext === '.py';
  if (!python && !TAINT_JS_EXTS.includes(ext)) return [];
  if (!REQUEST_SOURCE_RE.test(content)) return [];
  const code = blankNonCode(content, python);
  if (!REQUEST_SOURCE_RE.test(code)) return [];

  const rawLines = content.split('\n');
  const codeLines = code.split('\n');
  const lineStarts = [0];
  for (let k = 0; k < codeLines.length - 1; k += 1) {
    lineStarts.push(lineStarts[k] + codeLines[k].length + 1);
  }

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

  const tainted = new Map<string, number>();
  const firstTainted = (expr: string): string | null => {
    if (REQUEST_SOURCE_RE.test(expr)) return '';
    for (const name of tainted.keys()) {
      if (nameRe(name).test(expr)) return name;
    }
    return null;
  };

  const sinks = python ? PY_TAINT_SINKS : JS_TAINT_SINKS;
  const hits: TaintHit[] = [];

  codeLines.forEach((ln, idx) => {
    if (python && PY_DEF_RE.test(ln)) {
      tainted.clear();
      return;
    }
    const raw = rawLines[idx] ?? '';

    // 1) Sinks on this line, using the taint state before this line's assignment.
    for (const sink of sinks) {
      sink.pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      let reported = false;
      while (!reported && (m = sink.pattern.exec(raw)) !== null) {
        const absStart = lineStarts[idx] + m.index;
        if (absStart >= code.length || code[absStart] === ' ') continue;
        const argsStart = lineStarts[idx] + m.index + m[0].length;
        const args = extractArgs(code, argsStart, sink.firstArgOnly ?? false, sink.untilEol ?? false);
        const fullCall = code.slice(absStart, argsStart) + args;
        if (sink.require && !sink.require.test(fullCall)) continue;
        if (sink.skipIf && sink.skipIf.test(args)) continue;
        if (sink.skipIfRaw && sink.skipIfRaw.test(content.slice(argsStart, argsStart + args.length))) continue;
        const name = firstTainted(args);
        if (name === null) continue;
        const via = name ? ` via \`${name}\` (assigned from request input on line ${tainted.get(name)})` : '';
        hits.push({
          ruleId: sink.ruleId,
          severity: sink.severity,
          category: 'Security & API',
          line: idx + 1,
          message: sink.message.replace('{via}', via),
          remediation: sink.remediation,
        });
        reported = true;
      }
    }

    // 2) Assignments: track variables that receive request input.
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
          let alias = part.includes(':') ? part.split(':', 2)[1] : part;
          alias = alias.split('=', 1)[0].trim();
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
    if (!targets.length) return;
    const source = SANITIZER_RE.test(rhs) ? null : firstTainted(rhs);
    for (const t of targets) {
      if (source !== null) tainted.set(t, idx + 1);
      else if (isDecl && tainted.has(t)) tainted.delete(t); // fresh clean declaration
    }
  });

  return hits;
}
