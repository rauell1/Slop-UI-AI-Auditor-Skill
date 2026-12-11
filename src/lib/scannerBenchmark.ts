/**
 * Client-side rule accuracy (Precision / Recall / F1) and synthetic scale
 * throughput benchmark runner for the browser scanner engine.
 */

import {
  scanCodeSnippet,
  scanProjectFiles,
  type UploadedSourceFile,
} from './slopScanner';

export type BenchmarkFixtureKind = 'must_catch' | 'must_ignore';

export interface BenchmarkFixture {
  id: string;
  category: string;
  kind: BenchmarkFixtureKind;
  filename: string;
  expectedRule: string | null;
  description: string;
  content: string;
  /** Other files scanned together with `filename`, for cross-file cases. */
  extraFiles?: { path: string; content: string }[];
  /** When set, the expected rule must be reported in this file (where the sink is). */
  expectedFile?: string;
  /** When set, the expected rule must be reported at this exact severity. */
  expectedSeverity?: 'Critical' | 'High' | 'Medium' | 'Low';
}

export interface BenchmarkCaseResult {
  id: string;
  category: string;
  kind: BenchmarkFixtureKind;
  filename: string;
  expectedRule: string | null;
  matchedRules: string[];
  passed: boolean;
  description: string;
}

export interface BenchmarkSummary {
  totalCases: number;
  passedCases: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  domainBrandPassed: boolean;
  scaleFiles: number;
  scaleElapsedMs: number;
  filesPerSec: number;
  cleanTreeFalsePositives: number;
  cases: BenchmarkCaseResult[];
}

export const BENCHMARK_FIXTURES: BenchmarkFixture[] = [
  {
    id: 'sec-sql-interp',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/users.ts',
    expectedRule: 'sql-string-interpolation',
    description: 'Catches template-literal SQL string interpolation',
    content: "export const q = (db: { query: (s: string) => void }, id: string) => db.query(`SELECT * FROM users WHERE id = '${id}'`);\n",
  },
  {
    id: 'sec-sql-concat-js',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/orders.js',
    expectedRule: 'sql-string-interpolation',
    description: 'Catches SQL built by string concatenation outside the query() call',
    content: "function byId(id) {\n  const sql = \"SELECT * FROM orders WHERE id = '\" + id + \"'\";\n  return pool.query(sql);\n}\n",
  },
  {
    id: 'sec-shell-template',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/tools.js',
    expectedRule: 'shell-command-interpolation',
    description: 'Catches exec() with a template-literal shell command',
    content: "const { exec } = require('child_process');\n\nfunction lookup(host, cb) {\n  exec(`nslookup ${host}`, cb);\n}\n",
  },
  {
    id: 'sec-path-traversal',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/files.ts',
    expectedRule: 'path-traversal-user-input',
    description: 'Catches sendFile/path.join built from request params',
    content: "router.get('/avatar', (req, res) => {\n  res.sendFile(path.join(UPLOAD_DIR, req.params.name));\n});\n",
  },
  {
    id: 'sec-ssrf-fetch',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/preview.ts',
    expectedRule: 'ssrf-user-controlled-url',
    description: 'Catches fetch() of a URL taken straight from the request body',
    content: "router.post('/preview', async (req, res) => {\n  const controller = new AbortController();\n  const r = await fetch(req.body.url, { signal: controller.signal });\n  res.send(await r.text());\n});\n",
  },
  {
    id: 'sec-reflected-cors',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/cors.ts',
    expectedRule: 'reflected-cors-origin',
    description: 'Catches a CORS origin callback that approves every Origin',
    content: 'app.use(cors({ origin: (origin, callback) => callback(null, true), credentials: true }));\n',
  },
  {
    id: 'py-sql-fstring',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'api/repo.py',
    expectedRule: 'sql-string-interpolation',
    description: 'Catches SQL built with a Python f-string',
    content: "def find(cur, email):\n    cur.execute(f\"SELECT id FROM users WHERE email = '{email}'\")\n",
  },
  {
    id: 'py-debug-mode',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'api/main.py',
    expectedRule: 'debug-mode-enabled',
    description: 'Catches Flask app.run(debug=True)',
    content: "if __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n",
  },
  {
    id: "taint-ssrf-var",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "server/preview.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Tracks request input through two variables into fetch()",
    content: "router.get('/p', async (req, res) => {\n  const target = req.query.url as string;\n  const full = `https://${target}/api`;\n  const r = await fetch(full, { signal: AbortSignal.timeout(5000) });\n  res.send(await r.text());\n});\n",
  },
  {
    id: "taint-path-destructure",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "server/files.js",
    expectedRule: "path-traversal-user-input",
    description: "Tracks destructured (and renamed) request params into fs.readFile()",
    content: "router.get('/f', (req, res) => {\n  const { file, dir: folder } = req.params;\n  fs.readFile(path.join('/data', folder, file), (err, buf) => res.send(buf));\n});\n",
  },
  {
    id: "taint-shell-multiline",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "server/archive.js",
    expectedRule: "shell-command-interpolation",
    description: "Tracks a multi-line assignment into exec()",
    content: "router.post('/zip', (req, res) => {\n  let cmd =\n    'tar -czf out.tgz ' + req.body.path;\n  exec(cmd);\n});\n",
  },
  {
    id: "taint-cors-var",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "server/cors.js",
    expectedRule: "reflected-cors-origin",
    description: "Tracks the request Origin header into Access-Control-Allow-Origin",
    content: "app.use((req, res, next) => {\n  const origin = req.headers.origin;\n  res.setHeader('Access-Control-Allow-Origin', origin);\n  next();\n});\n",
  },
  {
    id: "taint-open-redirect",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "server/login.js",
    expectedRule: "open-redirect-user-input",
    description: "Tracks a query parameter into res.redirect()",
    content: "router.get('/done', (req, res) => {\n  const next = req.query.next;\n  res.redirect(next);\n});\n",
  },
  {
    id: "taint-py-ssrf-var",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "api/proxy.py",
    expectedRule: "ssrf-user-controlled-url",
    description: "Tracks Flask request args through a variable into requests.get()",
    content: "import requests\nfrom flask import request\n\n\ndef proxy():\n    url = request.args.get(\"url\")\n    return requests.get(url, timeout=5).text\n",
  },
  {
    id: "taint-py-path-chain",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "api/download.py",
    expectedRule: "path-traversal-user-input",
    description: "Tracks a form field through os.path.join() into open()",
    content: "import os\nfrom flask import request\n\n\ndef download():\n    name = request.form[\"name\"]\n    full = os.path.join(\"/srv\", name)\n    with open(full) as fh:\n        return fh.read()\n",
  },
  {
    id: "taint-py-redirect",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "api/auth.py",
    expectedRule: "open-redirect-user-input",
    description: "Tracks a query parameter into Flask redirect()",
    content: "from flask import redirect, request\n\n\ndef done():\n    nxt = request.args.get(\"next\", \"/\")\n    return redirect(nxt)\n",
  },
  {
    id: "xfn-param-sink",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/remote.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Request input passed to a helper whose parameter reaches fetch()",
    content: "async function loadRemote(target: string) {\n  const res = await fetch(target, { signal: AbortSignal.timeout(5000) });\n  return res.text();\n}\n\nrouter.get('/a', async (req, res) => {\n  res.send(await loadRemote(req.query.url));\n});\n",
  },
  {
    id: "xfn-return-value",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/urls.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Request input returned by an arrow helper, then fetched",
    content: "const buildUrl = (host: string) => `https://${host}/api`;\n\nrouter.get('/b', async (req, res) => {\n  const u = buildUrl(req.query.host);\n  res.send(await fetch(u, { signal: AbortSignal.timeout(5000) }));\n});\n",
  },
  {
    id: "xfn-destructured-param",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/upload.js",
    expectedRule: "path-traversal-user-input",
    description: "Request body passed to a helper with a destructured parameter",
    content: "function readUpload({ name, folder }) {\n  return fs.readFileSync(path.join('/srv', folder, name));\n}\n\nrouter.post('/c', (req, res) => res.send(readUpload(req.body)));\n",
  },
  {
    id: "xfn-chain",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/tools.js",
    expectedRule: "shell-command-interpolation",
    description: "Request input passed through two helpers into exec()",
    content: "function runTool(cmd) {\n  exec(cmd);\n}\nfunction wrapper(x) {\n  const y = x.trim();\n  runTool(y);\n}\nrouter.post('/d', (req, res) => {\n  wrapper(req.body.cmd);\n  res.end();\n});\n",
  },
  {
    id: "xfn-this-method",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/svc.js",
    expectedRule: "ssrf-user-controlled-url",
    description: "Request input passed to a class method via this.method()",
    content: "class Svc {\n  load(url) {\n    return got(url);\n  }\n  go(req) {\n    return this.load(req.query.u);\n  }\n}\n",
  },
  {
    id: "xfn-source-return",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "server/next.js",
    expectedRule: "open-redirect-user-input",
    description: "Helper that returns request input, used as a redirect target",
    content: "function getNext(req) {\n  return req.query.next;\n}\nrouter.get('/e', (req, res) => {\n  res.redirect(getNext(req));\n});\n",
  },
  {
    id: "xfn-py-param",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "api/remote.py",
    expectedRule: "ssrf-user-controlled-url",
    description: "Flask request input passed to a helper whose parameter reaches requests.get()",
    content: "import requests\nfrom flask import request\n\n\ndef fetch_remote(url, timeout=5):\n    return requests.get(url, timeout=timeout).text\n\n\ndef view():\n    return fetch_remote(request.args[\"u\"])\n",
  },
  {
    id: "xfn-py-kwarg-return",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "api/files.py",
    expectedRule: "path-traversal-user-input",
    description: "Keyword argument flows through a returned path into open()",
    content: "import os\nfrom flask import request\n\n\ndef build_path(base, name):\n    return os.path.join(base, name)\n\n\ndef view():\n    p = build_path(\"/srv\", name=request.form[\"f\"])\n    return open(p).read()\n",
  },
  {
    id: "xfn-py-self-method",
    category: "Cross-Function Tracking",
    kind: 'must_catch',
    filename: "api/jobs.py",
    expectedRule: "ssrf-user-controlled-url",
    description: "Request input passed to a method via self.method()",
    content: "import requests\nfrom flask import request\n\n\nclass Client:\n    def get(self, url):\n        return requests.get(url, timeout=5)\n\n    def proxy(self):\n        return self.get(request.args[\"target\"])\n",
  },
  {
    id: "taint-needle-get",
    category: "Request Tracking",
    kind: 'must_catch',
    filename: "app/routes/research.js",
    expectedRule: "ssrf-user-controlled-url",
    description: "Tracks request input into needle.get() (OWASP NodeGoat SSRF shape)",
    content: "const needle = require('needle');\nfunction handle(req, res) {\n  const url = req.query.url + req.query.symbol;\n  return needle.get(url, (err, r, body) => res.send(body));\n}\n",
  },
  {
    id: 'sec-client-secret',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'src/env.ts',
    expectedRule: 'client-secret-env',
    description: 'Catches secret exposed with VITE_ public prefix',
    content: 'export const k = import.meta.env.VITE_STRIPE_SECRET;\n',
  },
  {
    id: 'sec-jwt-fallback',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/auth.ts',
    expectedRule: 'hardcoded-auth-secret-fallback',
    description: 'Catches hardcoded JWT_SECRET fallback literal',
    content: "const secret = process.env.JWT_SECRET || 'dev-fallback-secret';\n",
  },
  {
    id: 'sec-wildcard-cors',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'server/app.ts',
    expectedRule: 'wildcard-cors',
    description: 'Catches unrestricted cors() wildcard policy',
    content: 'app.use(cors());\n',
  },
  {
    id: 'sec-xss-html',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'src/Answer.tsx',
    expectedRule: 'dangerous-html',
    description: 'Catches raw dangerouslySetInnerHTML sink',
    content: 'export const A = ({ h }: { h: string }) => <div dangerouslySetInnerHTML={{ __html: h }} />;\n',
  },
  {
    id: 'sec-storage-token',
    category: 'Security & API',
    kind: 'must_catch',
    filename: 'src/session.ts',
    expectedRule: 'localstorage-token',
    description: 'Catches auth token stored in localStorage',
    content: "localStorage.setItem('auth_token', token);\n",
  },
  {
    id: 'slop-multiline-catch',
    category: 'AI Slop',
    kind: 'must_catch',
    filename: 'src/client.ts',
    expectedRule: 'multiline-silent-catch',
    description: 'Catches multi-line empty catch block',
    content: 'export async function run() {\n  try {\n    await Promise.resolve();\n  } catch (err) {\n  }\n}\n',
  },
  {
    id: 'slop-multiline-noop',
    category: 'AI Slop',
    kind: 'must_catch',
    filename: 'src/Toolbar.tsx',
    expectedRule: 'multiline-noop-handler',
    description: 'Catches multi-line no-op JSX click handler',
    content: 'export const Bar = () => <button onClick={() => {\n}}>Save</button>;\n',
  },
  {
    id: 'ai-token-cap',
    category: 'AI Integration',
    kind: 'must_catch',
    filename: 'server/ai.ts',
    expectedRule: 'ai-missing-token-cap',
    description: 'Catches LLM generation call missing maxOutputTokens',
    content: "export const ask = (ai: { models: { generateContent: (o: unknown) => void } }) => ai.models.generateContent({ model: 'gemini-2.5-flash', contents: 'hi' });\n",
  },
  {
    id: 'ai-fetch-timeout',
    category: 'AI Integration',
    kind: 'must_catch',
    filename: 'server/proxy.ts',
    expectedRule: 'fetch-without-timeout',
    description: 'Catches fetch() call missing AbortController/timeout',
    content: 'export const pull = (url: string) => fetch(url);\n',
  },
  {
    id: 'seo-meta-desc',
    category: 'Performance & SEO',
    kind: 'must_catch',
    filename: 'index.html',
    expectedRule: 'html-missing-meta-description',
    description: 'Catches HTML head missing meta description',
    content: '<!doctype html><html><head><meta name="viewport" content="width=device-width" /><title>App</title></head><body></body></html>\n',
  },
  {
    id: 'a11y-outline-none',
    category: 'UI/UX & A11y',
    kind: 'must_catch',
    filename: 'src/Input.tsx',
    expectedRule: 'focus-outline-removed',
    description: 'Catches outline-none without focus-visible or focus:ring',
    content: 'export const Input = () => <input className="border outline-none px-3 py-2" />;\n',
  },
  // --- Safe Negative Fixtures (Must Ignore / Zero False Positives) ---
  {
    id: 'safe-sql-params',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'server/safe_users.ts',
    expectedRule: null,
    description: 'Ignores parameterized SQL query',
    content: "export const q = (db: { query: (s: string, a: string[]) => void }, id: string) => db.query('SELECT id FROM users WHERE id = $1', [id]);\n",
  },
  {
    id: 'safe-comment-sink',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'server/notes.ts',
    expectedRule: null,
    description: 'Ignores eval()/cors() mentioned inside code comments',
    content: '// Never use eval() or cors() wildcard on authenticated routes\nexport const ok = true;\n',
  },
  {
    id: 'safe-fetch-abort',
    category: 'AI Integration',
    kind: 'must_ignore',
    filename: 'server/safe_proxy.ts',
    expectedRule: null,
    description: 'Ignores fetch() guarded with AbortController signal',
    content: 'export const pull = (url: string) => { const c = new AbortController(); return fetch(url, { signal: c.signal }); };\n',
  },
  {
    id: 'safe-ai-capped',
    category: 'AI Integration',
    kind: 'must_ignore',
    filename: 'server/safe_ai.ts',
    expectedRule: null,
    description: 'Ignores AI generation call with explicit maxOutputTokens',
    content: "export const ask = (ai: { models: { generateContent: (o: unknown) => void } }) => ai.models.generateContent({ model: 'gemini-2.5-flash', contents: 'hi', config: { maxOutputTokens: 512 } });\n",
  },
  {
    id: 'safe-focus-ring',
    category: 'UI/UX & A11y',
    kind: 'must_ignore',
    filename: 'src/SafeButton.tsx',
    expectedRule: null,
    description: 'Ignores focus-visible:outline-none paired with focus-visible:ring-2',
    content: 'export const Btn = ({ onClick }: { onClick: () => void }) => <button type="button" onClick={onClick} className="focus-visible:outline-none focus-visible:ring-2">Save</button>;\n',
  },
  {
    id: 'safe-html-seo',
    category: 'Performance & SEO',
    kind: 'must_ignore',
    filename: 'safe.html',
    expectedRule: null,
    description: 'Ignores compliant HTML with viewport, description, module script, and alt',
    content: '<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1" /><meta name="description" content="Clinic portal" /><script type="module" src="/src/main.tsx"></script></head><body><img src="/logo.png" alt="Logo" /></body></html>\n',
  },
  {
    id: 'safe-catch-handled',
    category: 'AI Slop',
    kind: 'must_ignore',
    filename: 'src/safe_client.ts',
    expectedRule: null,
    description: 'Ignores catch block that logs or handles error',
    content: "export async function run() {\n  try {\n    await Promise.resolve();\n  } catch (err) {\n    console.error('Failed', err);\n  }\n}\n",
  },
  {
    id: 'safe-python-comment',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'jobs/clean.py',
    expectedRule: null,
    description: 'Ignores shell=True mentioned inside a Python comment',
    content: '# Avoid subprocess.run(..., shell=True) on untrusted input\ndef add(a: int, b: int) -> int:\n    return a + b\n',
  },
  {
    id: 'safe-execfile-argv',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'server/safe_tools.js',
    expectedRule: null,
    description: 'Ignores execFile() with an argv array and RegExp.exec()',
    content: "const { execFile } = require('child_process');\nconst m = /^v(\\d+)/.exec(process.version);\n\nfunction lookup(host, cb) {\n  execFile('nslookup', [host], cb);\n}\n",
  },
  {
    id: 'safe-cors-allowlist',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'server/safe_cors.ts',
    expectedRule: null,
    description: 'Ignores a CORS origin callback checked against an allowlist',
    content: "const ALLOWED = new Set(['https://app.example.com']);\napp.use(cors({ origin: (origin, cb) => cb(null, ALLOWED.has(origin ?? '')), credentials: true }));\n",
  },
  {
    id: 'safe-sql-prose',
    category: 'Security & API',
    kind: 'must_ignore',
    filename: 'src/prose_hints.ts',
    expectedRule: null,
    description: 'Ignores English prose that starts with "Select" or "Update"',
    content: "export const hint = (name: string) => 'Select a file from the list, ' + name;\nexport const tip = (n: string) => \"Update the settings for \" + n;\n",
  },
  {
    id: "safe-taint-scoped",
    category: "Request Tracking",
    kind: 'must_ignore',
    filename: "server/scoped.ts",
    expectedRule: null,
    description: "A clean re-declaration of the same name in another function is not tracked",
    content: "router.get('/a', (req, res) => {\n  const target = req.query.url;\n  res.json({ target });\n});\n\nexport function warm() {\n  const target = 'https://static.example.com';\n  return fetch(target, { signal: AbortSignal.timeout(3000) });\n}\n",
  },
  {
    id: "safe-taint-sanitized",
    category: "Request Tracking",
    kind: 'must_ignore',
    filename: "server/safe_files.js",
    expectedRule: null,
    description: "Ignores sanitized input, sendFile with root, and sink names in comments or strings",
    content: "router.get('/f', (req, res) => {\n  const name = path.basename(req.params.name);\n  res.sendFile(name, { root: '/srv/files' });\n  // fetch(name) in a comment\n  const msg = 'exec(name) in a string';\n  res.redirect('/user/' + req.params.id);\n  res.download(req.params.file, { root: '/srv/files' });\n});\n",
  },
  {
    id: "safe-taint-py",
    category: "Request Tracking",
    kind: 'must_ignore',
    filename: "api/safe_views.py",
    expectedRule: null,
    description: "Ignores secure_filename() output and argv-list subprocess calls",
    content: "import subprocess\nfrom flask import request, send_file\nfrom werkzeug.utils import secure_filename\n\n\ndef convert():\n    name = secure_filename(request.form[\"name\"])\n    subprocess.run([\"convert\", name, \"out.png\"])\n    return send_file(name)\n",
  },
  {
    id: "safe-xfn-constants",
    category: "Cross-Function Tracking",
    kind: 'must_ignore',
    filename: "server/safe_calls.ts",
    expectedRule: null,
    description: "Helpers that reach sinks are fine when called with constants",
    content: "async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\nconst buildUrl = (host: string) => `https://${host}/api`;\n\nrouter.get('/s', async (req, res) => {\n  await loadRemote('https://static.example.com');\n  const v = buildUrl('cdn.example.com');\n  res.send(await fetch(v, { signal: AbortSignal.timeout(1000) }));\n});\n",
  },
  {
    id: "safe-xfn-sanitized",
    category: "Cross-Function Tracking",
    kind: 'must_ignore',
    filename: "server/safe_upload.js",
    expectedRule: null,
    description: "Values wrapped in a sanitizer inside the helper or at the sink are not reported",
    content: "function readUpload(name) {\n  return fs.readFileSync(path.join('/srv', path.basename(name)));\n}\nrouter.get('/s', (req, res) => {\n  res.send(readUpload(req.query.f));\n  fs.readFile(path.basename(req.params.g), (e, b) => res.end(b));\n});\n",
  },
  {
    id: "safe-xfn-py",
    category: "Cross-Function Tracking",
    kind: 'must_ignore',
    filename: "api/safe_helpers.py",
    expectedRule: null,
    description: "A parameter that never reaches the sink, and a helper returning a constant",
    content: "import requests\nfrom flask import request\n\n\ndef status(url):\n    return requests.get(\"https://status.example.com\", timeout=3).ok\n\n\ndef label(name):\n    return \"fixed\"\n\n\ndef view():\n    status(request.args[\"u\"])\n    return open(label(request.args[\"n\"])).read()\n",
  },
  {
    id: "xfile-es-import",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "server/routes/proxy.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Request input passed to a helper imported from another file reaches fetch() there",
    content: "import { loadRemote } from '../lib/remote';\n\nrouter.get('/proxy', async (req, res) => {\n  res.send(await loadRemote(req.query.url));\n});\n",
    extraFiles: [
      { path: "server/lib/remote.ts", content: "export async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\n" },
    ],
    expectedFile: "server/lib/remote.ts",
  },
  {
    id: "xfile-require",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "server/routes/files.js",
    expectedRule: "path-traversal-user-input",
    description: "CommonJS require() of a helper whose parameter becomes a file path",
    content: "const { readUpload } = require('../lib/files');\n\nrouter.get('/f', (req, res) => {\n  res.send(readUpload(req.params.name));\n});\n",
    extraFiles: [
      { path: "server/lib/files.js", content: "const fs = require('fs');\n\nfunction readUpload(name) {\n  return fs.readFileSync('/srv/uploads/' + name);\n}\n\nmodule.exports = { readUpload };\n" },
    ],
    expectedFile: "server/lib/files.js",
  },
  {
    id: "xfile-barrel-namespace",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "server/routes/login.ts",
    expectedRule: "open-redirect-user-input",
    description: "Namespace import through an @/ alias and an export * barrel",
    content: "import * as nav from '@/lib';\n\nrouter.get('/done', (req, res) => {\n  nav.sendTo(res, req.query.next);\n});\n",
    extraFiles: [
      { path: "src/lib/index.ts", content: "export * from './nav';\n" },
      { path: "src/lib/nav.ts", content: "export function sendTo(res, target: string) {\n  res.redirect(target);\n}\n" },
    ],
    expectedFile: "src/lib/nav.ts",
  },
  {
    id: "xfile-returned-input",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "server/routes/back.ts",
    expectedRule: "open-redirect-user-input",
    description: "A helper in another file returns request input that the caller redirects to",
    content: "import { nextUrl } from '../lib/params';\n\nrouter.get('/back', (req, res) => {\n  res.redirect(nextUrl(req));\n});\n",
    extraFiles: [
      { path: "server/lib/params.ts", content: "export function nextUrl(req) {\n  return req.query.next;\n}\n" },
    ],
    expectedFile: "server/routes/back.ts",
  },
  {
    id: "xfile-py-from-import",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "app/views.py",
    expectedRule: "ssrf-user-controlled-url",
    description: "Python from-import of a helper whose parameter becomes an outbound URL",
    content: "from flask import request\n\nfrom app.services.http import fetch_remote\n\n\ndef proxy():\n    return fetch_remote(request.args[\"url\"])\n",
    extraFiles: [
      { path: "app/__init__.py", content: "" },
      { path: "app/services/__init__.py", content: "" },
      { path: "app/services/http.py", content: "import requests\n\n\ndef fetch_remote(url):\n    return requests.get(url, timeout=5).text\n" },
    ],
    expectedFile: "app/services/http.py",
  },
  {
    id: "xfile-py-module-alias",
    category: "Cross-File Tracking",
    kind: 'must_catch',
    filename: "app/download.py",
    expectedRule: "path-traversal-user-input",
    description: "Relative import of a module, then a call through its alias",
    content: "from flask import request\n\nfrom .services import storage as st\n\n\ndef download():\n    return st.read_file(request.form[\"name\"])\n",
    extraFiles: [
      { path: "app/__init__.py", content: "" },
      { path: "app/services/__init__.py", content: "" },
      { path: "app/services/storage.py", content: "import os\n\n\ndef read_file(name):\n    full = os.path.join(\"/srv\", name)\n    with open(full) as fh:\n        return fh.read()\n" },
    ],
    expectedFile: "app/services/storage.py",
  },
  {
    id: "safe-xfile-js",
    category: "Cross-File Tracking",
    kind: 'must_ignore',
    filename: "server/routes/safe.ts",
    expectedRule: null,
    description: "Imported helpers called with constants, or whose parameter never reaches a sink",
    content: "import { loadRemote, status } from '../lib/remote';\nimport { sendTo } from '../lib/nav';\n\nrouter.get('/s', async (req, res) => {\n  await loadRemote('https://static.example.com');\n  await status(req.query.url);\n  sendTo(res, req.query.next);\n});\n",
    extraFiles: [
      { path: "server/lib/remote.ts", content: "export async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\nexport async function status(url: string) {\n  return fetch('https://status.example.com', { signal: AbortSignal.timeout(1000) });\n}\n" },
      { path: "server/lib/nav.ts", content: "export function sendTo(res, target: string) {\n  res.json({ target });\n}\n" },
    ],
  },
  {
    id: "safe-xfile-py",
    category: "Cross-File Tracking",
    kind: 'must_ignore',
    filename: "app/views.py",
    expectedRule: null,
    description: "An imported helper that ignores its parameter, and one that returns a constant",
    content: "import requests\nfrom flask import request\n\nfrom app.util import label, ping\n\n\ndef view():\n    ping(request.args[\"u\"])\n    return requests.get(label(request.args[\"n\"]), timeout=3).text\n",
    extraFiles: [
      { path: "app/__init__.py", content: "" },
      { path: "app/util.py", content: "import requests\n\n\ndef ping(url):\n    return requests.get(\"https://status.example.com\", timeout=3).ok\n\n\ndef label(name):\n    return \"https://fixed.example.com\"\n" },
    ],
  },
  // --- Task 3: 6 New Taint Sinks (JS + Python, Catch + Safe Twins) ---
  {
    id: "taint-sql-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/sql_route.ts",
    expectedRule: "sql-injection-user-input",
    description: "Tainted request query flows through a variable into db.query()",
    content: "app.get('/users', async (req, res) => {\n  const id = req.query.id;\n  const queryText = id;\n  return db.query(queryText);\n});\n",
  },
  {
    id: "safe-taint-sql-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/sql_safe.ts",
    expectedRule: null,
    description: "Parameterized SQL query and Prisma.sql tagged template must be ignored",
    content: "app.get('/users', async (req, res) => {\n  const id = req.query.id;\n  await db.query('SELECT * FROM users WHERE id = $1', [id]);\n  return prisma.$queryRawUnsafe(Prisma.sql`id = ${id}`);\n});\n",
  },
  {
    id: "taint-sql-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/sql_view.py",
    expectedRule: "sql-injection-user-input",
    description: "Tainted Python request arg reaches cursor.execute()",
    content: "def run_report(cursor, request):\n    query_text = request.args[\"query\"]\n    return cursor.execute(query_text)\n",
  },
  {
    id: "safe-taint-sql-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/sql_safe.py",
    expectedRule: null,
    description: "Parameterized Python cursor.execute() must be ignored",
    content: "def load_user(cursor, request):\n    uid = request.args[\"id\"]\n    return cursor.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))\n",
  },
  {
    id: "taint-xss-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/xss_route.ts",
    expectedRule: "xss-user-input",
    description: "Tainted request input built into HTML response via res.send()",
    content: "app.get('/greet', (req, res) => {\n  const name = req.query.name;\n  res.send('<h1>Hello ' + name + '</h1>');\n});\n",
  },
  {
    id: "safe-taint-xss-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/xss_safe.ts",
    expectedRule: null,
    description: "JSON response, escapeHtml, and DOMPurify.sanitize must be ignored",
    content: "app.get('/greet', (req, res) => {\n  const name = req.query.name;\n  res.json({ name });\n  res.send('<h1>' + escapeHtml(name) + '</h1>');\n  panel.innerHTML = DOMPurify.sanitize(req.query.bio);\n});\n",
  },
  {
    id: "taint-xss-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/xss_view.py",
    expectedRule: "xss-user-input",
    description: "Tainted Django request input built into HttpResponse HTML",
    content: "def greet(request):\n    bio = request.GET[\"bio\"]\n    return HttpResponse(\"<p>\" + bio + \"</p>\")\n",
  },
  {
    id: "safe-taint-xss-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/xss_safe.py",
    expectedRule: null,
    description: "html.escape and bleach.clean sanitized HTML responses must be ignored",
    content: "import html\nimport bleach\n\n\ndef greet(request):\n    bio = request.GET[\"bio\"]\n    safe_bio = html.escape(bio)\n    cleaned = bleach.clean(bio)\n    return HttpResponse(\"<p>\" + safe_bio + cleaned + \"</p>\")\n",
  },
  {
    id: "taint-ssti-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/ssti_route.ts",
    expectedRule: "template-injection-user-input",
    description: "Tainted request body passed as template source to ejs.render()",
    content: "app.post('/preview', (req, res) => {\n  const tpl = req.body.template;\n  return res.json({ out: ejs.render(tpl, { user: 'guest' }) });\n});\n",
  },
  {
    id: "safe-taint-ssti-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/ssti_safe.ts",
    expectedRule: null,
    description: "Static template string with tainted context variable must be ignored",
    content: "app.post('/preview', (req, res) => {\n  const name = req.body.name;\n  return res.json({ out: ejs.render('<h1><%= name %></h1>', { name }) });\n});\n",
  },
  {
    id: "taint-ssti-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/ssti_view.py",
    expectedRule: "template-injection-user-input",
    description: "Tainted Flask arg passed as template source to render_template_string()",
    content: "def preview(request):\n    tpl = request.args[\"tpl\"]\n    return render_template_string(tpl)\n",
  },
  {
    id: "safe-taint-ssti-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/ssti_safe.py",
    expectedRule: null,
    description: "Static Jinja template with tainted context kwarg must be ignored",
    content: "def preview(request):\n    name = request.args[\"name\"]\n    return render_template_string(\"Hello {{ name }}\", name=name)\n",
  },
  {
    id: "taint-eval-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/eval_route.ts",
    expectedRule: "code-eval-user-input",
    description: "Tainted request body passed to vm.runInNewContext()",
    content: "app.post('/calc', (req, res) => {\n  const expr = req.body.expr;\n  return res.json({ value: vm.runInNewContext(expr) });\n});\n",
  },
  {
    id: "safe-taint-eval-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/eval_safe.ts",
    expectedRule: null,
    description: "setTimeout with a function callback must be ignored",
    content: "app.post('/delay', (req, res) => {\n  const msg = req.body.msg;\n  setTimeout(() => console.info(msg), 50);\n  res.json({ ok: true });\n});\n",
  },
  {
    id: "taint-eval-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/eval_view.py",
    expectedRule: "code-eval-user-input",
    description: "Tainted Python request arg passed to compile()",
    content: "def run_expr(request):\n    src = request.args[\"expr\"]\n    return compile(src, \"<expr>\", \"eval\")\n",
  },
  {
    id: "safe-taint-eval-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/eval_safe.py",
    expectedRule: null,
    description: "ast.literal_eval on request input must be ignored",
    content: "import ast\n\n\ndef parse_expr(request):\n    src = request.args[\"expr\"]\n    return ast.literal_eval(src)\n",
  },
  {
    id: "taint-nosql-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/nosql_route.ts",
    expectedRule: "nosql-injection-user-input",
    description: "Raw request body object passed as MongoDB findOne() filter",
    content: "app.post('/lookup', async (req, res) => {\n  const filter = req.body.filter;\n  const doc = await users.findOne(filter);\n  res.json(doc);\n});\n",
  },
  {
    id: "safe-taint-nosql-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/nosql_safe.ts",
    expectedRule: null,
    description: "String-coerced NoSQL filter and Array.prototype.find callback must be ignored",
    content: "app.post('/lookup', async (req, res) => {\n  const doc = await users.findOne({ id: String(req.body.id) });\n  const item = list.find((entry) => entry.id === req.query.id);\n  res.json({ doc, item });\n});\n",
  },
  {
    id: "taint-nosql-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/nosql_view.py",
    expectedRule: "nosql-injection-user-input",
    description: "Raw Flask JSON dict passed to PyMongo find_one()",
    content: "def find_account(collection, request):\n    payload = request.get_json()\n    return collection.find_one(payload)\n",
  },
  {
    id: "safe-taint-nosql-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/nosql_safe.py",
    expectedRule: null,
    description: "Coerced str() field in PyMongo filter must be ignored",
    content: "def find_account(collection, request):\n    uid = str(request.args[\"id\"])\n    return collection.find_one({\"id\": uid})\n",
  },
  {
    id: "taint-header-js",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "server/header_route.ts",
    expectedRule: "header-injection-user-input",
    description: "Tainted request query passed to res.setHeader()",
    content: "app.get('/trace', (req, res) => {\n  const traceId = req.query.trace;\n  res.setHeader('X-Trace-Id', traceId);\n  res.json({ ok: true });\n});\n",
  },
  {
    id: "safe-taint-header-js",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "server/header_safe.ts",
    expectedRule: null,
    description: "Regex-guarded value before res.setHeader() must be ignored",
    content: "app.get('/trace', (req, res) => {\n  const traceId = req.query.trace;\n  if (!/^[a-z0-9-]+$/.test(traceId)) return;\n  res.setHeader('X-Trace-Id', traceId);\n  res.json({ ok: true });\n});\n",
  },
  {
    id: "taint-header-py",
    category: "Taint Sinks",
    kind: 'must_catch',
    filename: "app/header_view.py",
    expectedRule: "header-injection-user-input",
    description: "Tainted Flask arg assigned to response.headers[]",
    content: "def set_trace(response, request):\n    trace_id = request.args[\"trace\"]\n    response.headers[\"X-Trace-Id\"] = trace_id\n    return response\n",
  },
  {
    id: "safe-taint-header-py",
    category: "Taint Sinks",
    kind: 'must_ignore',
    filename: "app/header_safe.py",
    expectedRule: null,
    description: "Python regex-guarded header value must be ignored",
    content: "import re\n\n\ndef set_trace(response, request):\n    trace_id = request.args[\"trace\"]\n    if not re.fullmatch(r\"[a-z0-9-]+\", trace_id):\n        return response\n    response.headers[\"X-Trace-Id\"] = trace_id\n    return response\n",
  },
  // --- Task 4: Framework Taint Sources (7 Frameworks, Catch + Safe Twins) ---
  {
    id: "source-nextjs-route",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "app/api/proxy/route.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Next.js App Router GET handler reading request.nextUrl.searchParams",
    content: "export async function GET(request: Request) {\n  const target = request.nextUrl.searchParams.get('url');\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\n",
  },
  {
    id: "safe-source-nextjs-route",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "app/api/health/route.ts",
    expectedRule: null,
    description: "Next.js App Router GET handler fetching a static URL must be ignored",
    content: "export async function GET() {\n  return fetch('https://status.example.com', { signal: AbortSignal.timeout(5000) });\n}\n",
  },
  {
    id: "source-nextjs-page",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "app/portal/page.tsx",
    expectedRule: "ssrf-user-controlled-url",
    description: "Next.js Server Component page using searchParams in fetch()",
    content: "export default async function PortalPage({ searchParams }: { searchParams: { api: string } }) {\n  const res = await fetch(searchParams.api, { signal: AbortSignal.timeout(5000) });\n  return <main>{res.status}</main>;\n}\n",
  },
  {
    id: "safe-source-nextjs-page",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "app/portal/card.tsx",
    expectedRule: null,
    description: "Plain React component props without params/searchParams must be ignored",
    content: "export default function StatusCard({ title }: { title: string }) {\n  return <section><h1>{title}</h1></section>;\n}\n",
  },
  {
    id: "source-express-extras",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "server/express_extra.ts",
    expectedRule: "header-injection-user-input",
    description: "Express req.get() header value echoed into res.setHeader()",
    content: "app.get('/meta', (req, res) => {\n  const clientId = req.get('X-Client');\n  res.setHeader('X-Echo-Client', clientId);\n});\n",
  },
  {
    id: "safe-source-express-extras",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "server/express_safe.ts",
    expectedRule: null,
    description: "Validated Express req.get() value must be ignored",
    content: "app.get('/meta', (req, res) => {\n  const clientId = validateClientId(req.get('X-Client'));\n  res.setHeader('X-Echo-Client', clientId);\n});\n",
  },
  {
    id: "source-koa-context",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "server/koa_handler.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Koa ctx.request.body value flowing to fetch()",
    content: "router.post('/webhook', async (ctx) => {\n  const target = ctx.request.body.endpoint;\n  ctx.body = await fetch(target, { signal: AbortSignal.timeout(5000) });\n});\n",
  },
  {
    id: "safe-source-koa-context",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "server/koa_safe.ts",
    expectedRule: null,
    description: "Koa same-site relative redirect must be ignored",
    content: "router.get('/item/:id', async (ctx) => {\n  ctx.redirect('/items/' + encodeURIComponent(ctx.params.id));\n});\n",
  },
  {
    id: "source-nestjs-decorators",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "server/reports.controller.ts",
    expectedRule: "path-traversal-user-input",
    description: "NestJS @Query parameter flowing into fs.readFile()",
    content: "class ReportsController {\n  async getReport(@Query('file') file: string) {\n    return fs.readFile(file);\n  }\n}\n",
  },
  {
    id: "safe-source-nestjs-decorators",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "server/reports_safe.controller.ts",
    expectedRule: null,
    description: "NestJS @Query parameter wrapped in path.basename() must be ignored",
    content: "class ReportsController {\n  async getReport(@Query('file') file: string) {\n    return fs.readFile(path.basename(file));\n  }\n}\n",
  },
  {
    id: "source-fastapi-params",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "app/fastapi_routes.py",
    expectedRule: "ssrf-user-controlled-url",
    description: "FastAPI route query parameter reaches requests.get()",
    content: "import requests\n\n\n@router.get(\"/proxy\")\nasync def proxy(target: str, db: Session = Depends(get_db)):\n    return requests.get(target, timeout=5).text\n",
  },
  {
    id: "safe-source-fastapi-params",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "app/fastapi_safe.py",
    expectedRule: null,
    description: "FastAPI Depends() parameter and static URL must be ignored",
    content: "import requests\n\n\n@router.get(\"/health\")\nasync def health(db: Session = Depends(get_db)):\n    return requests.get(\"https://status.example.com\", timeout=5).text\n",
  },
  {
    id: "source-django-lambda",
    category: "Framework Sources",
    kind: 'must_catch',
    filename: "app/lambda_handler.py",
    expectedRule: "path-traversal-user-input",
    description: "Python AWS Lambda event dictionary subscript reaches open()",
    content: "def handler(event, context):\n    doc_path = event[\"queryStringParameters\"][\"file\"]\n    with open(doc_path) as fh:\n        return fh.read()\n",
  },
  {
    id: "safe-source-django-lambda",
    category: "Framework Sources",
    kind: 'must_ignore',
    filename: "app/django_safe.py",
    expectedRule: null,
    description: "Django view URL kwarg sanitized with os.path.basename() must be ignored",
    content: "import os\nfrom django.http import HttpResponse\n\n\ndef profile(request, slug):\n    safe_name = os.path.basename(slug)\n    with open(os.path.join(\"/srv/profiles\", safe_name)) as fh:\n        return HttpResponse(fh.read())\n",
  },
  // --- Task 5: Tracking Gaps (Inline Arrows, Classes, tsconfig, Workspaces, Callbacks & Locals) ---
  {
    id: "gap-inline-arrow",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "server/inline_arrow.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Single-line arrow handler assigning and using request input on one line",
    content: "app.get('/p', (req, res) => { const u = req.query.u; fetch(u, { signal: AbortSignal.timeout(5000) }); });\n",
  },
  {
    id: "safe-gap-inline-arrow",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "server/inline_arrow_safe.ts",
    expectedRule: null,
    description: "Single-line arrow handler with encodeURIComponent must be ignored",
    content: "app.get('/p', (req, res) => { const u = encodeURIComponent(req.query.u); fetch('https://api.example.com/' + u, { signal: AbortSignal.timeout(5000) }); });\n",
  },
  {
    id: "gap-class-instance-js",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "server/caller.ts",
    expectedRule: "ssrf-user-controlled-url",
    expectedFile: "server/proxy_service.ts",
    description: "Cross-file JS class instance method call carrying tainted argument",
    content: "import { ProxyService } from './proxy_service';\n\napp.get('/fetch', (req, res) => {\n  const svc = new ProxyService();\n  return svc.load(req.query.url);\n});\n",
    extraFiles: [
      { path: "server/proxy_service.ts", content: "export class ProxyService {\n  async load(url: string) {\n    return fetch(url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n" },
    ],
  },
  {
    id: "safe-gap-class-instance-js",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "server/caller_safe.ts",
    expectedRule: null,
    description: "Cross-file JS class instance method called with constant URL must be ignored",
    content: "import { ProxyService } from './proxy_service';\n\napp.get('/fetch', (req, res) => {\n  const svc = new ProxyService();\n  return svc.load('https://fixed.example.com');\n});\n",
    extraFiles: [
      { path: "server/proxy_service.ts", content: "export class ProxyService {\n  async load(url: string) {\n    return fetch(url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n" },
    ],
  },
  {
    id: "gap-class-di-field-js",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "server/di_controller.ts",
    expectedRule: "path-traversal-user-input",
    expectedFile: "server/file_store.ts",
    description: "Cross-file TypeScript constructor-injected field method call",
    content: "import { FileStore } from './file_store';\n\nexport class DocsController {\n  constructor(private store: FileStore) {}\n  handle(req: any) {\n    return this.store.read(req.params.file);\n  }\n}\n",
    extraFiles: [
      { path: "server/file_store.ts", content: "export class FileStore {\n  read(name: string) {\n    return fs.readFileSync(path.join('/data', name));\n  }\n}\n" },
    ],
  },
  {
    id: "safe-gap-class-di-field-js",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "server/di_controller_safe.ts",
    expectedRule: null,
    description: "Constructor-injected field method call with path.basename() must be ignored",
    content: "import { FileStore } from './file_store';\n\nexport class DocsController {\n  constructor(private store: FileStore) {}\n  handle(req: any) {\n    return this.store.read(path.basename(req.params.file));\n  }\n}\n",
    extraFiles: [
      { path: "server/file_store.ts", content: "export class FileStore {\n  read(name: string) {\n    return fs.readFileSync(path.join('/data', name));\n  }\n}\n" },
    ],
  },
  {
    id: "gap-class-instance-py",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "app/endpoint.py",
    expectedRule: "ssrf-user-controlled-url",
    expectedFile: "app/client.py",
    description: "Cross-file Python class instance method carrying tainted argument",
    content: "from flask import request\nfrom app.client import RemoteClient\n\n\ndef pull():\n    svc = RemoteClient()\n    return svc.fetch_url(request.args[\"u\"])\n",
    extraFiles: [
      { path: "app/__init__.py", content: "" },
      { path: "app/client.py", content: "import requests\n\n\nclass RemoteClient:\n    def fetch_url(self, target):\n        return requests.get(target, timeout=5).text\n" },
    ],
  },
  {
    id: "safe-gap-class-instance-py",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "app/endpoint_safe.py",
    expectedRule: null,
    description: "Cross-file Python class instance method called with constant URL must be ignored",
    content: "from flask import request\nfrom app.client import RemoteClient\n\n\ndef pull():\n    svc = RemoteClient()\n    return svc.fetch_url(\"https://status.example.com\")\n",
    extraFiles: [
      { path: "app/__init__.py", content: "" },
      { path: "app/client.py", content: "import requests\n\n\nclass RemoteClient:\n    def fetch_url(self, target):\n        return requests.get(target, timeout=5).text\n" },
    ],
  },
  {
    id: "gap-tsconfig-paths",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "src/routes/go.ts",
    expectedRule: "open-redirect-user-input",
    expectedFile: "src/nav/redirect.ts",
    description: "Import resolved via tsconfig.json compilerOptions.paths",
    content: "import { jump } from '@nav/redirect';\n\napp.get('/go', (req, res) => {\n  jump(res, req.query.next);\n});\n",
    extraFiles: [
      { path: "tsconfig.json", content: "{\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@nav/*\": [\"src/nav/*\"] }\n  }\n}\n" },
      { path: "src/nav/redirect.ts", content: "export function jump(res: any, dest: string) {\n  res.redirect(dest);\n}\n" },
    ],
  },
  {
    id: "safe-gap-tsconfig-paths",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "src/routes/go_safe.ts",
    expectedRule: null,
    description: "tsconfig paths import called with static path must be ignored",
    content: "import { jump } from '@nav/redirect';\n\napp.get('/go', (req, res) => {\n  jump(res, '/home');\n});\n",
    extraFiles: [
      { path: "tsconfig.json", content: "{\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@nav/*\": [\"src/nav/*\"] }\n  }\n}\n" },
      { path: "src/nav/redirect.ts", content: "export function jump(res: any, dest: string) {\n  res.redirect(dest);\n}\n" },
    ],
  },
  {
    id: "gap-workspace-pkg",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "apps/web/handler.ts",
    expectedRule: "ssrf-user-controlled-url",
    expectedFile: "packages/http/src/index.ts",
    description: "Monorepo workspace package import resolved via root package.json workspaces",
    content: "import { pull } from '@acme/http';\n\napp.get('/pull', (req, res) => {\n  return pull(req.query.target);\n});\n",
    extraFiles: [
      { path: "package.json", content: "{ \"name\": \"mono\", \"workspaces\": [\"packages/*\"] }\n" },
      { path: "packages/http/package.json", content: "{ \"name\": \"@acme/http\", \"exports\": { \".\": \"./src/index.ts\" } }\n" },
      { path: "packages/http/src/index.ts", content: "export function pull(url: string) {\n  return fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n" },
    ],
  },
  {
    id: "safe-gap-workspace-pkg",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "apps/web/handler_safe.ts",
    expectedRule: null,
    description: "Monorepo workspace import called with constant URL must be ignored",
    content: "import { pull } from '@acme/http';\n\napp.get('/pull', (req, res) => {\n  return pull('https://api.example.com/status');\n});\n",
    extraFiles: [
      { path: "package.json", content: "{ \"name\": \"mono\", \"workspaces\": [\"packages/*\"] }\n" },
      { path: "packages/http/package.json", content: "{ \"name\": \"@acme/http\", \"exports\": { \".\": \"./src/index.ts\" } }\n" },
      { path: "packages/http/src/index.ts", content: "export function pull(url: string) {\n  return fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n" },
    ],
  },
  {
    id: "gap-callback-and-locals",
    category: "Tracking Gaps",
    kind: 'must_catch',
    filename: "server/handler.ts",
    expectedRule: "ssrf-user-controlled-url",
    description: "Cross-file res.locals write read and mapped through array callback into fetch()",
    content: "app.post('/batch', (req, res) => {\n  return Promise.all(res.locals.urls.map((u) => fetch(u, { signal: AbortSignal.timeout(5000) })));\n});\n",
    extraFiles: [
      { path: "server/middleware.ts", content: "export function attachUrls(req: any, res: any, next: any) {\n  res.locals.urls = req.body.urls;\n  next();\n}\n" },
    ],
  },
  {
    id: "safe-gap-callback-and-locals",
    category: "Tracking Gaps",
    kind: 'must_ignore',
    filename: "server/handler_safe.ts",
    expectedRule: null,
    description: "Clean constant array stored in res.locals must be ignored",
    content: "app.post('/batch', (req, res) => {\n  return Promise.all(res.locals.urls.map((u) => fetch(u, { signal: AbortSignal.timeout(5000) })));\n});\n",
    extraFiles: [
      { path: "server/middleware_safe.ts", content: "export function attachUrls(req: any, res: any, next: any) {\n  res.locals.urls = ['https://status.example.com'];\n  next();\n}\n" },
    ],
  },
  // --- Task 6: Inline slop-ignore Suppression ---
  {
    id: "ignore-without-reason-js",
    category: "Inline Suppression",
    kind: 'must_catch',
    filename: "server/ignore_noreason.ts",
    expectedRule: "open-redirect-user-input",
    description: "JS slop-ignore comment without a reason must NOT suppress findings",
    content: "app.get('/go', (req, res) => {\n  const next = req.query.next;\n  // slop-ignore: open-redirect-user-input\n  res.redirect(next);\n});\n",
  },
  {
    id: "safe-ignore-with-reason-js",
    category: "Inline Suppression",
    kind: 'must_ignore',
    filename: "server/ignore_reason.ts",
    expectedRule: null,
    description: "JS slop-ignore comment with an explicit reason suppresses the finding",
    content: "app.get('/go', (req, res) => {\n  const next = req.query.next;\n  // slop-ignore: open-redirect-user-input verified by reverse proxy allowlist\n  res.redirect(next);\n});\n",
  },
  {
    id: "ignore-without-reason-py",
    category: "Inline Suppression",
    kind: 'must_catch',
    filename: "app/ignore_noreason.py",
    expectedRule: "open-redirect-user-input",
    description: "Python slop-ignore comment without a reason must NOT suppress findings",
    content: "def go(request):\n    dest = request.args[\"next\"]\n    # slop-ignore: open-redirect-user-input\n    return redirect(dest)\n",
  },
  {
    id: "safe-ignore-with-reason-py",
    category: "Inline Suppression",
    kind: 'must_ignore',
    filename: "app/ignore_reason.py",
    expectedRule: null,
    description: "Python slop-ignore comment with an explicit reason suppresses the finding",
    content: "def go(request):\n    dest = request.args[\"next\"]\n    # slop-ignore: open-redirect-user-input verified by gateway allowlist\n    return redirect(dest)\n",
  },
  // --- Precision Refinements: JS Header Severity & Sequelize ORM Operator Injection ---
  {
    id: 'header-value-low-js',
    category: 'Precision Refinements',
    kind: 'must_catch',
    filename: 'server/hdr_val.ts',
    expectedRule: 'header-injection-user-input',
    expectedSeverity: 'Low',
    description: 'JS header value from request input reports Low severity (Node rejects CR/LF)',
    content: "app.get('/u', (req, res) => {\n  res.setHeader('X-User', req.query.name);\n  res.json({ ok: true });\n});\n",
  },
  {
    id: 'header-name-high-js',
    category: 'Precision Refinements',
    kind: 'must_catch',
    filename: 'server/hdr_name.ts',
    expectedRule: 'header-injection-user-input',
    expectedSeverity: 'High',
    description: 'JS header name from request input stays High severity',
    content: "app.get('/h', (req, res) => {\n  res.setHeader(req.query.h, 'x');\n  res.json({ ok: true });\n});\n",
  },
  {
    id: 'header-location-medium-js',
    category: 'Precision Refinements',
    kind: 'must_catch',
    filename: 'server/hdr_loc.ts',
    expectedRule: 'header-injection-user-input',
    expectedSeverity: 'Medium',
    description: 'JS Location header value from request input reports Medium severity',
    content: "app.get('/r', (req, res) => {\n  res.setHeader('Location', req.query.next);\n  res.status(302).end();\n});\n",
  },
  {
    id: 'safe-header-count-js',
    category: 'Precision Refinements',
    kind: 'must_ignore',
    filename: 'server/hdr_count_safe.ts',
    expectedRule: null,
    description: 'Non-request header value String(items.length) must be ignored',
    content: "app.get('/items', (req, res) => {\n  const items = [1, 2, 3];\n  res.setHeader('X-Count', String(items.length));\n  res.json(items);\n});\n",
  },
  {
    id: 'orm-operator-where-js',
    category: 'Precision Refinements',
    kind: 'must_catch',
    filename: 'server/orm_user.ts',
    expectedRule: 'orm-operator-injection-user-input',
    expectedSeverity: 'Medium',
    description: 'Sequelize/ORM where clause with uncoerced request input reports orm-operator-injection-user-input at Medium',
    content: "app.post('/login', async (req, res) => {\n  const user = await db.User.find({ where: { login: req.body.login } });\n  res.json(user);\n});\n",
  },
  {
    id: 'safe-orm-operator-where-js',
    category: 'Precision Refinements',
    kind: 'must_ignore',
    filename: 'server/orm_user_safe.ts',
    expectedRule: null,
    description: 'Sequelize/ORM where clause with String() cast must be ignored',
    content: "app.post('/login', async (req, res) => {\n  const user = await db.User.find({ where: { login: String(req.body.login) } });\n  res.json(user);\n});\n",
  },
  {
    id: 'nosql-mongo-raw-body-js',
    category: 'Precision Refinements',
    kind: 'must_catch',
    filename: 'server/mongo_user.ts',
    expectedRule: 'nosql-injection-user-input',
    expectedSeverity: 'High',
    description: 'Mongo-style User.findOne(req.body) without where stays nosql-injection-user-input at High',
    content: "app.post('/find', async (req, res) => {\n  const user = await User.findOne(req.body);\n  res.json(user);\n});\n",
  },
];

export function runClientBenchmark(scaleFiles = 500): BenchmarkSummary {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  const cases: BenchmarkCaseResult[] = BENCHMARK_FIXTURES.map((fixture) => {
    const findings = fixture.extraFiles
      ? scanProjectFiles(
          [{ path: fixture.filename, content: fixture.content }, ...fixture.extraFiles].map((f) => ({
            ...f,
            bytes: f.content.length,
          })),
        ).findings
      : scanCodeSnippet(fixture.filename, fixture.content);
    const matchedRules = Array.from(new Set(findings.map((f) => f.ruleId))).sort();

    let passed = false;
    if (fixture.kind === 'must_catch') {
      passed =
        fixture.expectedRule !== null &&
        findings.some(
          (f) =>
            f.ruleId === fixture.expectedRule &&
            (!fixture.expectedFile || f.file === fixture.expectedFile) &&
            (!fixture.expectedSeverity || f.severity === fixture.expectedSeverity),
        );
      if (passed) tp += 1;
      else fn += 1;
    } else {
      passed = matchedRules.length === 0;
      if (passed) tn += 1;
      else fp += 1;
    }

    return {
      id: fixture.id,
      category: fixture.category,
      kind: fixture.kind,
      filename: fixture.filename,
      expectedRule: fixture.expectedRule,
      matchedRules,
      passed,
      description: fixture.description,
    };
  });

  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 10000) / 100 : 100;
  const recall = tp + fn > 0 ? Math.round((tp / (tp + fn)) * 10000) / 100 : 100;
  const f1 =
    precision + recall > 0
      ? Math.round(((2 * precision * recall) / (precision + recall)) * 100) / 100
      : 0;

  // Domain & CSS Brand Color auto-detection test
  const domainCheck = scanProjectFiles([
    {
      path: 'README.md',
      content: '# Mercy General Hospital\nPatient appointment booking, cardiology triage, and clinician portal.\n',
      bytes: 96,
    },
    {
      path: 'src/theme.css',
      content: ':root { --brand-primary: #0F766E; --brand-accent: #0284C7; }\n',
      bytes: 66,
    },
  ]);
  const domainBrandPassed =
    domainCheck.domainDetection.blueprint?.id === 'healthcare-hospitals' &&
    domainCheck.brandColors.includes('#0F766E');

  // Synthetic scale throughput test
  const syntheticFiles: UploadedSourceFile[] = [
    {
      path: 'README.md',
      content: '# Acme SaaS Analytics\nB2B marketing campaign workspace and pricing tiers.\n',
      bytes: 76,
    },
  ];
  for (let i = 0; i < scaleFiles; i += 1) {
    const content =
      i % 2 === 0
        ? `export function computeMetric${i}(v: number): number {\n  return Math.round(v * 100) / 100;\n}\n`
        : `export function Panel${i}({ title }: { title: string }) {\n  return <section className="p-4 border"><h2>{title}</h2></section>;\n}\n`;
    syntheticFiles.push({
      path: i % 2 === 0 ? `src/metric_${i}.ts` : `src/Panel_${i}.tsx`,
      content,
      bytes: content.length,
    });
  }

  const t0 = performance.now();
  const scaleReport = scanProjectFiles(syntheticFiles);
  const scaleElapsedMs = Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10);
  const filesPerSec = Math.round((scaleReport.scannedFiles / (scaleElapsedMs / 1000)) * 10) / 10;

  return {
    totalCases: cases.length,
    passedCases: cases.filter((c) => c.passed).length,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    f1,
    domainBrandPassed,
    scaleFiles: scaleReport.scannedFiles,
    scaleElapsedMs,
    filesPerSec,
    cleanTreeFalsePositives: scaleReport.findings.length,
    cases,
  };
}
