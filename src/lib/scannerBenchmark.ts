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
      passed = fixture.expectedRule !== null && matchedRules.includes(fixture.expectedRule);
      if (passed && fixture.expectedFile) {
        passed = findings.some((f) => f.ruleId === fixture.expectedRule && f.file === fixture.expectedFile);
      }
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
