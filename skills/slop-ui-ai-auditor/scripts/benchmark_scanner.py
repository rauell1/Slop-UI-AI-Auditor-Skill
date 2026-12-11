#!/usr/bin/env python3
"""
Automated accuracy (Precision / Recall / F1) and throughput benchmark suite
for `scan_slop.py` inside the `slop-ui-ai-auditor` Agent Skill.

Zero third-party dependencies (Python 3.8+ standard library only).

Usage:
    python3 benchmark_scanner.py [--format markdown|json] [--scale-files 500]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import scan_slop  # noqa: E402


@dataclass(frozen=True)
class FixtureCase:
    case_id: str
    category: str
    kind: str  # "must_catch" or "must_ignore"
    filename: str
    expected_rule: Optional[str]
    content: str
    description: str
    # Other files written next to `filename`, as (path, content) pairs, for cross-file cases.
    extra_files: Tuple[Tuple[str, str], ...] = ()
    # When set, the expected rule must be reported in this file (where the sink is).
    expected_file: Optional[str] = None


FIXTURES: List[FixtureCase] = [
    # --- Security & API (Must Catch) ---
    FixtureCase(
        case_id="sec-sql-interp",
        category="Security & API",
        kind="must_catch",
        filename="server/users.ts",
        expected_rule="sql-string-interpolation",
        content="export async function find(db: any, id: string) {\n  return db.query(`SELECT * FROM users WHERE id = '${id}'`);\n}\n",
        description="Flags template-literal SQL string interpolation",
    ),
    FixtureCase(
        case_id="sec-secret-env",
        category="Security & API",
        kind="must_catch",
        filename="src/config.ts",
        expected_rule="client-secret-env",
        content="export const apiKey = import.meta.env.VITE_STRIPE_SECRET;\n",
        description="Flags client-exposed secret env variable",
    ),
    FixtureCase(
        case_id="sec-jwt-fallback",
        category="Security & API",
        kind="must_catch",
        filename="server/auth.ts",
        expected_rule="hardcoded-auth-secret-fallback",
        content="const secret = process.env.JWT_SECRET || 'dev-fallback-secret';\n",
        description="Flags weak hardcoded JWT_SECRET fallback",
    ),
    FixtureCase(
        case_id="sec-wildcard-cors",
        category="Security & API",
        kind="must_catch",
        filename="server/app.ts",
        expected_rule="wildcard-cors",
        content="app.use(cors());\n",
        description="Flags unrestricted wildcard CORS middleware",
    ),
    FixtureCase(
        case_id="sec-xss-html",
        category="Security & API",
        kind="must_catch",
        filename="src/Answer.tsx",
        expected_rule="dangerous-html",
        content="export function Answer({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n",
        description="Flags raw dangerouslySetInnerHTML sink",
    ),
    FixtureCase(
        case_id="sec-localstorage-jwt",
        category="Security & API",
        kind="must_catch",
        filename="src/session.ts",
        expected_rule="localstorage-token",
        content="localStorage.setItem('auth_token', token);\n",
        description="Flags auth token stored in localStorage",
    ),
    # --- Python AST Deep Checks (Must Catch) ---
    FixtureCase(
        case_id="ast-py-subprocess-multiline",
        category="Python AST",
        kind="must_catch",
        filename="jobs/runner.py",
        expected_rule="ast-py-subprocess-shell",
        content="import subprocess\n\ndef run(cmd: str):\n    return subprocess.run(\n        cmd,\n        shell=True,\n    )\n",
        description="AST catches multi-line subprocess.run(..., shell=True)",
    ),
    FixtureCase(
        case_id="ast-py-yaml-unsafe",
        category="Python AST",
        kind="must_catch",
        filename="jobs/config.py",
        expected_rule="ast-py-unsafe-yaml",
        content="import yaml\n\ndef load_cfg(raw: str):\n    return yaml.load(raw)\n",
        description="AST catches yaml.load() missing SafeLoader",
    ),
    FixtureCase(
        case_id="ast-py-silent-except",
        category="Python AST",
        kind="must_catch",
        filename="jobs/sync.py",
        expected_rule="ast-py-silent-except",
        content="def sync():\n    try:\n        return 1 / 0\n    except Exception:\n        pass\n",
        description="AST catches multi-line silent except: pass",
    ),
    # --- Multi-Line JS/TS & AI Slop (Must Catch) ---
    FixtureCase(
        case_id="slop-multiline-catch",
        category="AI Slop",
        kind="must_catch",
        filename="src/client.ts",
        expected_rule="multiline-silent-catch",
        content="export async function ping() {\n  try {\n    await Promise.resolve();\n  } catch (err) {\n  }\n}\n",
        description="Structural check catches multi-line empty catch block",
    ),
    FixtureCase(
        case_id="slop-multiline-noop",
        category="AI Slop",
        kind="must_catch",
        filename="src/Toolbar.tsx",
        expected_rule="multiline-noop-handler",
        content="export function Toolbar() {\n  return <button onClick={() => {\n  }}>Save</button>;\n}\n",
        description="Structural check catches multi-line no-op JSX handler",
    ),
    FixtureCase(
        case_id="ai-missing-token-cap",
        category="AI Integration",
        kind="must_catch",
        filename="server/ai.ts",
        expected_rule="ai-missing-token-cap",
        content="export async function ask(ai: any, prompt: string) {\n  return ai.models.generateContent({ model: 'gemini-2.5-flash', contents: prompt });\n}\n",
        description="Flags LLM generation call without maxOutputTokens cap",
    ),
    FixtureCase(
        case_id="ai-fetch-no-timeout",
        category="AI Integration",
        kind="must_catch",
        filename="server/proxy.ts",
        expected_rule="fetch-without-timeout",
        content="export async function pull(url: string) {\n  const res = await fetch(url);\n  return res.json();\n}\n",
        description="Flags fetch() without AbortController or timeout",
    ),
    FixtureCase(
        case_id="sec-sql-concat-js",
        category="Security & API",
        kind="must_catch",
        filename="server/orders.js",
        expected_rule="sql-string-interpolation",
        content="function byId(id) {\n  const sql = \"SELECT * FROM orders WHERE id = '\" + id + \"'\";\n  return pool.query(sql);\n}\n",
        description="Flags SQL built by string concatenation outside the query() call",
    ),
    FixtureCase(
        case_id="sec-shell-template",
        category="Security & API",
        kind="must_catch",
        filename="server/tools.js",
        expected_rule="shell-command-interpolation",
        content="const { exec } = require('child_process');\n\nfunction lookup(host, cb) {\n  exec(`nslookup ${host}`, cb);\n}\n",
        description="Flags exec() with template-literal shell command on a different line from the import",
    ),
    FixtureCase(
        case_id="sec-path-traversal",
        category="Security & API",
        kind="must_catch",
        filename="server/files.ts",
        expected_rule="path-traversal-user-input",
        content="router.get('/avatar', (req, res) => {\n  res.sendFile(path.join(UPLOAD_DIR, req.params.name));\n});\n",
        description="Flags sendFile/path.join built from request params",
    ),
    FixtureCase(
        case_id="sec-ssrf-fetch",
        category="Security & API",
        kind="must_catch",
        filename="server/preview.ts",
        expected_rule="ssrf-user-controlled-url",
        content="router.post('/preview', async (req, res) => {\n  const controller = new AbortController();\n  const r = await fetch(req.body.url, { signal: controller.signal });\n  res.send(await r.text());\n});\n",
        description="Flags fetch() of a URL taken straight from the request body",
    ),
    FixtureCase(
        case_id="sec-reflected-cors",
        category="Security & API",
        kind="must_catch",
        filename="server/cors.ts",
        expected_rule="reflected-cors-origin",
        content="app.use(cors({ origin: (origin, callback) => callback(null, true), credentials: true }));\n",
        description="Flags CORS origin callback that approves every Origin",
    ),
    FixtureCase(
        case_id="ast-py-sql-fstring",
        category="Python AST",
        kind="must_catch",
        filename="api/repo.py",
        expected_rule="ast-py-sql-injection",
        content="def find(cur, email):\n    query = (\n        f\"SELECT id FROM users \"\n        f\"WHERE email = '{email}'\"\n    )\n    cur.execute(query)\n",
        description="AST catches multi-line f-string SQL assembled before execute()",
    ),
    FixtureCase(
        case_id="ast-py-sql-format",
        category="Python AST",
        kind="must_catch",
        filename="api/report.py",
        expected_rule="ast-py-sql-injection",
        content="def report(cur, table):\n    cur.execute(\"DELETE FROM {} WHERE stale = 1\".format(table))\n",
        description="AST catches SQL built with str.format()",
    ),
    FixtureCase(
        case_id="ast-py-ssrf-requests",
        category="Python AST",
        kind="must_catch",
        filename="api/fetcher.py",
        expected_rule="ssrf-user-controlled-url",
        content="import requests\n\ndef proxy():\n    return requests.get(request.args['target'], timeout=5).text\n",
        description="Flags requests.get() of a URL taken from Flask request args",
    ),
    FixtureCase(
        case_id="ast-py-debug",
        category="Python AST",
        kind="must_catch",
        filename="api/main.py",
        expected_rule="ast-py-debug-mode",
        content="from flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n",
        description="AST catches Flask app.run(debug=True)",
    ),
    FixtureCase(
        case_id='taint-ssrf-var',
        category='Request Tracking',
        kind='must_catch',
        filename='server/preview.ts',
        expected_rule='ssrf-user-controlled-url',
        content="router.get('/p', async (req, res) => {\n  const target = req.query.url as string;\n  const full = `https://${target}/api`;\n  const r = await fetch(full, { signal: AbortSignal.timeout(5000) });\n  res.send(await r.text());\n});\n",
        description='Tracks request input through two variables into fetch()',
    ),
    FixtureCase(
        case_id='taint-path-destructure',
        category='Request Tracking',
        kind='must_catch',
        filename='server/files.js',
        expected_rule='path-traversal-user-input',
        content="router.get('/f', (req, res) => {\n  const { file, dir: folder } = req.params;\n  fs.readFile(path.join('/data', folder, file), (err, buf) => res.send(buf));\n});\n",
        description='Tracks destructured (and renamed) request params into fs.readFile()',
    ),
    FixtureCase(
        case_id='taint-shell-multiline',
        category='Request Tracking',
        kind='must_catch',
        filename='server/archive.js',
        expected_rule='shell-command-interpolation',
        content="router.post('/zip', (req, res) => {\n  let cmd =\n    'tar -czf out.tgz ' + req.body.path;\n  exec(cmd);\n});\n",
        description='Tracks a multi-line assignment into exec()',
    ),
    FixtureCase(
        case_id='taint-cors-var',
        category='Request Tracking',
        kind='must_catch',
        filename='server/cors.js',
        expected_rule='reflected-cors-origin',
        content="app.use((req, res, next) => {\n  const origin = req.headers.origin;\n  res.setHeader('Access-Control-Allow-Origin', origin);\n  next();\n});\n",
        description='Tracks the request Origin header into Access-Control-Allow-Origin',
    ),
    FixtureCase(
        case_id='taint-open-redirect',
        category='Request Tracking',
        kind='must_catch',
        filename='server/login.js',
        expected_rule='open-redirect-user-input',
        content="router.get('/done', (req, res) => {\n  const next = req.query.next;\n  res.redirect(next);\n});\n",
        description='Tracks a query parameter into res.redirect()',
    ),
    FixtureCase(
        case_id='taint-py-ssrf-var',
        category='Request Tracking',
        kind='must_catch',
        filename='api/proxy.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\nfrom flask import request\n\n\ndef proxy():\n    url = request.args.get("url")\n    return requests.get(url, timeout=5).text\n',
        description='Tracks Flask request args through a variable into requests.get()',
    ),
    FixtureCase(
        case_id='taint-py-path-chain',
        category='Request Tracking',
        kind='must_catch',
        filename='api/download.py',
        expected_rule='path-traversal-user-input',
        content='import os\nfrom flask import request\n\n\ndef download():\n    name = request.form["name"]\n    full = os.path.join("/srv", name)\n    with open(full) as fh:\n        return fh.read()\n',
        description='Tracks a form field through os.path.join() into open()',
    ),
    FixtureCase(
        case_id='taint-py-redirect',
        category='Request Tracking',
        kind='must_catch',
        filename='api/auth.py',
        expected_rule='open-redirect-user-input',
        content='from flask import redirect, request\n\n\ndef done():\n    nxt = request.args.get("next", "/")\n    return redirect(nxt)\n',
        description='Tracks a query parameter into Flask redirect()',
    ),
    FixtureCase(
        case_id='xfn-param-sink',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/remote.ts',
        expected_rule='ssrf-user-controlled-url',
        content="async function loadRemote(target: string) {\n  const res = await fetch(target, { signal: AbortSignal.timeout(5000) });\n  return res.text();\n}\n\nrouter.get('/a', async (req, res) => {\n  res.send(await loadRemote(req.query.url));\n});\n",
        description='Request input passed to a helper whose parameter reaches fetch()',
    ),
    FixtureCase(
        case_id='xfn-return-value',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/urls.ts',
        expected_rule='ssrf-user-controlled-url',
        content="const buildUrl = (host: string) => `https://${host}/api`;\n\nrouter.get('/b', async (req, res) => {\n  const u = buildUrl(req.query.host);\n  res.send(await fetch(u, { signal: AbortSignal.timeout(5000) }));\n});\n",
        description='Request input returned by an arrow helper, then fetched',
    ),
    FixtureCase(
        case_id='xfn-destructured-param',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/upload.js',
        expected_rule='path-traversal-user-input',
        content="function readUpload({ name, folder }) {\n  return fs.readFileSync(path.join('/srv', folder, name));\n}\n\nrouter.post('/c', (req, res) => res.send(readUpload(req.body)));\n",
        description='Request body passed to a helper with a destructured parameter',
    ),
    FixtureCase(
        case_id='xfn-chain',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/tools.js',
        expected_rule='shell-command-interpolation',
        content="function runTool(cmd) {\n  exec(cmd);\n}\nfunction wrapper(x) {\n  const y = x.trim();\n  runTool(y);\n}\nrouter.post('/d', (req, res) => {\n  wrapper(req.body.cmd);\n  res.end();\n});\n",
        description='Request input passed through two helpers into exec()',
    ),
    FixtureCase(
        case_id='xfn-this-method',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/svc.js',
        expected_rule='ssrf-user-controlled-url',
        content='class Svc {\n  load(url) {\n    return got(url);\n  }\n  go(req) {\n    return this.load(req.query.u);\n  }\n}\n',
        description='Request input passed to a class method via this.method()',
    ),
    FixtureCase(
        case_id='xfn-source-return',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='server/next.js',
        expected_rule='open-redirect-user-input',
        content="function getNext(req) {\n  return req.query.next;\n}\nrouter.get('/e', (req, res) => {\n  res.redirect(getNext(req));\n});\n",
        description='Helper that returns request input, used as a redirect target',
    ),
    FixtureCase(
        case_id='xfn-py-param',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='api/remote.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\nfrom flask import request\n\n\ndef fetch_remote(url, timeout=5):\n    return requests.get(url, timeout=timeout).text\n\n\ndef view():\n    return fetch_remote(request.args["u"])\n',
        description='Flask request input passed to a helper whose parameter reaches requests.get()',
    ),
    FixtureCase(
        case_id='xfn-py-kwarg-return',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='api/files.py',
        expected_rule='path-traversal-user-input',
        content='import os\nfrom flask import request\n\n\ndef build_path(base, name):\n    return os.path.join(base, name)\n\n\ndef view():\n    p = build_path("/srv", name=request.form["f"])\n    return open(p).read()\n',
        description='Keyword argument flows through a returned path into open()',
    ),
    FixtureCase(
        case_id='xfn-py-self-method',
        category="Cross-Function Tracking",
        kind='must_catch',
        filename='api/jobs.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\nfrom flask import request\n\n\nclass Client:\n    def get(self, url):\n        return requests.get(url, timeout=5)\n\n    def proxy(self):\n        return self.get(request.args["target"])\n',
        description='Request input passed to a method via self.method()',
    ),
    FixtureCase(
        case_id="taint-needle-get",
        category="Request Tracking",
        kind="must_catch",
        filename="app/routes/research.js",
        expected_rule="ssrf-user-controlled-url",
        content="const needle = require('needle');\nfunction handle(req, res) {\n  const url = req.query.url + req.query.symbol;\n  return needle.get(url, (err, r, body) => res.send(body));\n}\n",
        description="Tracks request input into needle.get() (OWASP NodeGoat SSRF shape)",
    ),
    # --- Performance, SEO & Accessibility (Must Catch) ---
    FixtureCase(
        case_id="seo-missing-meta",
        category="Performance & SEO",
        kind="must_catch",
        filename="index.html",
        expected_rule="html-missing-meta-description",
        content='<!doctype html><html><head><meta name="viewport" content="width=device-width" /><title>App</title></head><body></body></html>\n',
        description="Flags HTML head missing meta description",
    ),
    FixtureCase(
        case_id="seo-blocking-script",
        category="Performance & SEO",
        kind="must_catch",
        filename="landing.html",
        expected_rule="render-blocking-script",
        content='<!doctype html><html><head><meta name="viewport" content="width=device-width" /><meta name="description" content="Ok" /><script src="/vendor.js"></script></head></html>\n',
        description="Flags external script without defer/async/module",
    ),
    FixtureCase(
        case_id="a11y-outline-none",
        category="UI/UX & A11y",
        kind="must_catch",
        filename="src/Input.tsx",
        expected_rule="focus-outline-removed",
        content='export const Input = () => <input className="border outline-none px-3 py-2" />;\n',
        description="Flags outline-none without focus-visible or focus:ring",
    ),
    # --- Safe Patterns (Must Ignore / Zero False Positives) ---
    FixtureCase(
        case_id="safe-parameterized-sql",
        category="Security & API",
        kind="must_ignore",
        filename="server/safe_users.ts",
        expected_rule=None,
        content="export async function find(db: { query: (sql: string, args: string[]) => Promise<unknown> }, id: string) {\n  return db.query('SELECT id, email FROM users WHERE id = $1', [id]);\n}\n",
        description="Does not flag parameterized SQL query",
    ),
    FixtureCase(
        case_id="safe-python-comment-eval",
        category="Python AST",
        kind="must_ignore",
        filename="jobs/docs.py",
        expected_rule=None,
        content="# Never use eval() or subprocess.run(..., shell=True) on untrusted input\ndef add(a: int, b: int) -> int:\n    return a + b\n",
        description="AST & comment filter ignore eval()/shell=True inside Python comments",
    ),
    FixtureCase(
        case_id="safe-python-yaml-safe",
        category="Python AST",
        kind="must_ignore",
        filename="jobs/safe_cfg.py",
        expected_rule=None,
        content="import yaml\n\ndef load_cfg(raw: str):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        description="AST allows yaml.load() with explicit yaml.SafeLoader",
    ),
    FixtureCase(
        case_id="safe-fetch-abort",
        category="AI Integration",
        kind="must_ignore",
        filename="server/safe_proxy.ts",
        expected_rule=None,
        content="export async function pull(url: string) {\n  const controller = new AbortController();\n  const res = await fetch(url, { signal: controller.signal });\n  return res.json();\n}\n",
        description="Does not flag fetch() guarded by AbortController signal",
    ),
    FixtureCase(
        case_id="safe-ai-capped",
        category="AI Integration",
        kind="must_ignore",
        filename="server/safe_ai.ts",
        expected_rule=None,
        content="export async function ask(ai: { models: { generateContent: (o: unknown) => Promise<unknown> } }, prompt: string) {\n  return ai.models.generateContent({ model: 'gemini-2.5-flash', contents: prompt, config: { maxOutputTokens: 512 } });\n}\n",
        description="Does not flag AI call with explicit maxOutputTokens",
    ),
    FixtureCase(
        case_id="safe-focus-ring",
        category="UI/UX & A11y",
        kind="must_ignore",
        filename="src/SafeButton.tsx",
        expected_rule=None,
        content='export const SafeButton = ({ onClick }: { onClick: () => void }) => (\n  <button type="button" onClick={onClick} className="focus-visible:outline-none focus-visible:ring-2">Save</button>\n);\n',
        description="Does not flag focus-visible:outline-none paired with focus-visible:ring-2",
    ),
    FixtureCase(
        case_id="safe-html-seo",
        category="Performance & SEO",
        kind="must_ignore",
        filename="safe.html",
        expected_rule=None,
        content='<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1.0" /><meta name="description" content="Clinic portal" /><script type="module" src="/src/main.tsx"></script></head><body><img src="/logo.png" alt="Clinic logo" /></body></html>\n',
        description="Does not flag compliant HTML with viewport, description, module script, and alt",
    ),
    FixtureCase(
        case_id="safe-catch-logged",
        category="AI Slop",
        kind="must_ignore",
        filename="src/safe_client.ts",
        expected_rule=None,
        content="export async function ping() {\n  try {\n    await Promise.resolve();\n  } catch (err) {\n    console.error('Ping failed', err);\n  }\n}\n",
        description="Does not flag catch block that logs/handles error",
    ),
    FixtureCase(
        case_id="safe-execfile-argv",
        category="Security & API",
        kind="must_ignore",
        filename="server/safe_tools.js",
        expected_rule=None,
        content="const { execFile } = require('child_process');\nconst m = /^v(\\d+)/.exec(process.version);\n\nfunction lookup(host, cb) {\n  execFile('nslookup', [host], cb);\n}\n",
        description="Does not flag execFile() with argv array or RegExp.exec()",
    ),
    FixtureCase(
        case_id="safe-cors-allowlist",
        category="Security & API",
        kind="must_ignore",
        filename="server/safe_cors.ts",
        expected_rule=None,
        content="const ALLOWED = new Set(['https://app.example.com']);\napp.use(cors({ origin: (origin, cb) => cb(null, ALLOWED.has(origin ?? '')), credentials: true }));\n",
        description="Does not flag CORS origin callback checked against an allowlist",
    ),
    FixtureCase(
        case_id="safe-python-sql-params",
        category="Python AST",
        kind="must_ignore",
        filename="api/safe_repo.py",
        expected_rule=None,
        content="BASE = \"SELECT id FROM users \" + \"WHERE active = 1\"\n\ndef find(cur, email):\n    cur.execute(BASE + \" AND email = %s\", (email,))\n    return cur.fetchone()\n",
        description="Does not flag parameterized %s SQL or literal-only concatenation",
    ),
    FixtureCase(
        case_id="safe-python-debug-env",
        category="Python AST",
        kind="must_ignore",
        filename="api/safe_main.py",
        expected_rule=None,
        content="import os\nfrom flask import Flask, send_from_directory\napp = Flask(__name__)\n\n@app.get('/f/<name>')\ndef f(name):\n    return send_from_directory('static', name)\n\nif __name__ == '__main__':\n    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')\n",
        description="Does not flag env-controlled debug or safe send_from_directory()",
    ),
    FixtureCase(
        case_id="safe-sql-prose",
        category="Security & API",
        kind="must_ignore",
        filename="src/prose_hints.py",
        expected_rule=None,
        content="def hint(name: str) -> str:\n    return \"Please select from the menu: \" + name\n\n\ndef tip(name: str) -> str:\n    return \"Select a file from the list, \" + name\n",
        description="Does not flag English prose that starts with select/update",
    ),
    FixtureCase(
        case_id='safe-taint-scoped',
        category='Request Tracking',
        kind='must_ignore',
        filename='server/scoped.ts',
        expected_rule=None,
        content="router.get('/a', (req, res) => {\n  const target = req.query.url;\n  res.json({ target });\n});\n\nexport function warm() {\n  const target = 'https://static.example.com';\n  return fetch(target, { signal: AbortSignal.timeout(3000) });\n}\n",
        description='A clean re-declaration of the same name in another function is not tracked',
    ),
    FixtureCase(
        case_id='safe-taint-sanitized',
        category='Request Tracking',
        kind='must_ignore',
        filename='server/safe_files.js',
        expected_rule=None,
        content="router.get('/f', (req, res) => {\n  const name = path.basename(req.params.name);\n  res.sendFile(name, { root: '/srv/files' });\n  // fetch(name) in a comment\n  const msg = 'exec(name) in a string';\n  res.redirect('/user/' + req.params.id);\n  res.download(req.params.file, { root: '/srv/files' });\n});\n",
        description='Ignores sanitized input, sendFile with root, and sink names in comments or strings',
    ),
    FixtureCase(
        case_id='safe-taint-py',
        category='Request Tracking',
        kind='must_ignore',
        filename='api/safe_views.py',
        expected_rule=None,
        content='import subprocess\nfrom flask import request, send_file\nfrom werkzeug.utils import secure_filename\n\n\ndef convert():\n    name = secure_filename(request.form["name"])\n    subprocess.run(["convert", name, "out.png"])\n    return send_file(name)\n',
        description='Ignores secure_filename() output and argv-list subprocess calls',
    ),
    FixtureCase(
        case_id='safe-xfn-constants',
        category="Cross-Function Tracking",
        kind='must_ignore',
        filename='server/safe_calls.ts',
        expected_rule=None,
        content="async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\nconst buildUrl = (host: string) => `https://${host}/api`;\n\nrouter.get('/s', async (req, res) => {\n  await loadRemote('https://static.example.com');\n  const v = buildUrl('cdn.example.com');\n  res.send(await fetch(v, { signal: AbortSignal.timeout(1000) }));\n});\n",
        description='Helpers that reach sinks are fine when called with constants',
    ),
    FixtureCase(
        case_id='safe-xfn-sanitized',
        category="Cross-Function Tracking",
        kind='must_ignore',
        filename='server/safe_upload.js',
        expected_rule=None,
        content="function readUpload(name) {\n  return fs.readFileSync(path.join('/srv', path.basename(name)));\n}\nrouter.get('/s', (req, res) => {\n  res.send(readUpload(req.query.f));\n  fs.readFile(path.basename(req.params.g), (e, b) => res.end(b));\n});\n",
        description='Values wrapped in a sanitizer inside the helper or at the sink are not reported',
    ),
    FixtureCase(
        case_id='safe-xfn-py',
        category="Cross-Function Tracking",
        kind='must_ignore',
        filename='api/safe_helpers.py',
        expected_rule=None,
        content='import requests\nfrom flask import request\n\n\ndef status(url):\n    return requests.get("https://status.example.com", timeout=3).ok\n\n\ndef label(name):\n    return "fixed"\n\n\ndef view():\n    status(request.args["u"])\n    return open(label(request.args["n"])).read()\n',
        description='A parameter that never reaches the sink, and a helper returning a constant',
    ),
    FixtureCase(
        case_id='xfile-es-import',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='server/routes/proxy.ts',
        expected_rule='ssrf-user-controlled-url',
        content="import { loadRemote } from '../lib/remote';\n\nrouter.get('/proxy', async (req, res) => {\n  res.send(await loadRemote(req.query.url));\n});\n",
        description='Request input passed to a helper imported from another file reaches fetch() there',
        extra_files=(
            ('server/lib/remote.ts', 'export async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\n'),
        ),
        expected_file='server/lib/remote.ts',
    ),
    FixtureCase(
        case_id='xfile-require',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='server/routes/files.js',
        expected_rule='path-traversal-user-input',
        content="const { readUpload } = require('../lib/files');\n\nrouter.get('/f', (req, res) => {\n  res.send(readUpload(req.params.name));\n});\n",
        description='CommonJS require() of a helper whose parameter becomes a file path',
        extra_files=(
            ('server/lib/files.js', "const fs = require('fs');\n\nfunction readUpload(name) {\n  return fs.readFileSync('/srv/uploads/' + name);\n}\n\nmodule.exports = { readUpload };\n"),
        ),
        expected_file='server/lib/files.js',
    ),
    FixtureCase(
        case_id='xfile-barrel-namespace',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='server/routes/login.ts',
        expected_rule='open-redirect-user-input',
        content="import * as nav from '@/lib';\n\nrouter.get('/done', (req, res) => {\n  nav.sendTo(res, req.query.next);\n});\n",
        description='Namespace import through an @/ alias and an export * barrel',
        extra_files=(
            ('src/lib/index.ts', "export * from './nav';\n"),
            ('src/lib/nav.ts', 'export function sendTo(res, target: string) {\n  res.redirect(target);\n}\n'),
        ),
        expected_file='src/lib/nav.ts',
    ),
    FixtureCase(
        case_id='xfile-returned-input',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='server/routes/back.ts',
        expected_rule='open-redirect-user-input',
        content="import { nextUrl } from '../lib/params';\n\nrouter.get('/back', (req, res) => {\n  res.redirect(nextUrl(req));\n});\n",
        description='A helper in another file returns request input that the caller redirects to',
        extra_files=(
            ('server/lib/params.ts', 'export function nextUrl(req) {\n  return req.query.next;\n}\n'),
        ),
        expected_file='server/routes/back.ts',
    ),
    FixtureCase(
        case_id='xfile-py-from-import',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='app/views.py',
        expected_rule='ssrf-user-controlled-url',
        content='from flask import request\n\nfrom app.services.http import fetch_remote\n\n\ndef proxy():\n    return fetch_remote(request.args["url"])\n',
        description='Python from-import of a helper whose parameter becomes an outbound URL',
        extra_files=(
            ('app/__init__.py', ''),
            ('app/services/__init__.py', ''),
            ('app/services/http.py', 'import requests\n\n\ndef fetch_remote(url):\n    return requests.get(url, timeout=5).text\n'),
        ),
        expected_file='app/services/http.py',
    ),
    FixtureCase(
        case_id='xfile-py-module-alias',
        category="Cross-File Tracking",
        kind='must_catch',
        filename='app/download.py',
        expected_rule='path-traversal-user-input',
        content='from flask import request\n\nfrom .services import storage as st\n\n\ndef download():\n    return st.read_file(request.form["name"])\n',
        description='Relative import of a module, then a call through its alias',
        extra_files=(
            ('app/__init__.py', ''),
            ('app/services/__init__.py', ''),
            ('app/services/storage.py', 'import os\n\n\ndef read_file(name):\n    full = os.path.join("/srv", name)\n    with open(full) as fh:\n        return fh.read()\n'),
        ),
        expected_file='app/services/storage.py',
    ),
    FixtureCase(
        case_id='safe-xfile-js',
        category="Cross-File Tracking",
        kind='must_ignore',
        filename='server/routes/safe.ts',
        expected_rule=None,
        content="import { loadRemote, status } from '../lib/remote';\nimport { sendTo } from '../lib/nav';\n\nrouter.get('/s', async (req, res) => {\n  await loadRemote('https://static.example.com');\n  await status(req.query.url);\n  sendTo(res, req.query.next);\n});\n",
        description='Imported helpers called with constants, or whose parameter never reaches a sink',
        extra_files=(
            ('server/lib/remote.ts', "export async function loadRemote(target: string) {\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\nexport async function status(url: string) {\n  return fetch('https://status.example.com', { signal: AbortSignal.timeout(1000) });\n}\n"),
            ('server/lib/nav.ts', 'export function sendTo(res, target: string) {\n  res.json({ target });\n}\n'),
        ),
    ),
    FixtureCase(
        case_id='safe-xfile-py',
        category="Cross-File Tracking",
        kind='must_ignore',
        filename='app/views.py',
        expected_rule=None,
        content='import requests\nfrom flask import request\n\nfrom app.util import label, ping\n\n\ndef view():\n    ping(request.args["u"])\n    return requests.get(label(request.args["n"]), timeout=3).text\n',
        description='An imported helper that ignores its parameter, and one that returns a constant',
        extra_files=(
            ('app/__init__.py', ''),
            ('app/util.py', 'import requests\n\n\ndef ping(url):\n    return requests.get("https://status.example.com", timeout=3).ok\n\n\ndef label(name):\n    return "https://fixed.example.com"\n'),
        ),
    ),
]


def run_accuracy_suite() -> Dict[str, object]:
    tp = fp = tn = fn = 0
    results: List[Dict[str, object]] = []

    for case in FIXTURES:
        with tempfile.TemporaryDirectory(prefix="slop-bench-case-") as tmpdir:
            root = Path(tmpdir)
            target = root / case.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(case.content, encoding="utf-8")
            for extra_path, extra_content in case.extra_files:
                extra = root / extra_path
                extra.parent.mkdir(parents=True, exist_ok=True)
                extra.write_text(extra_content, encoding="utf-8")

            report = scan_slop.scan_repository(root)
            matched_rules = sorted({str(item["rule_id"]) for item in report["findings"]})

            if case.kind == "must_catch":
                passed = case.expected_rule in matched_rules
                if passed and case.expected_file:
                    passed = any(
                        item["rule_id"] == case.expected_rule and item["file"] == case.expected_file
                        for item in report["findings"]
                    )
                if passed:
                    tp += 1
                else:
                    fn += 1
            else:
                passed = len(matched_rules) == 0
                if passed:
                    tn += 1
                else:
                    fp += 1

            results.append(
                {
                    "case_id": case.case_id,
                    "category": case.category,
                    "kind": case.kind,
                    "expected_rule": case.expected_rule,
                    "matched_rules": matched_rules,
                    "passed": passed,
                    "description": case.description,
                }
            )

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # Domain & Brand color detection accuracy check
    domain_passed = False
    with tempfile.TemporaryDirectory(prefix="slop-bench-domain-") as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "# Mercy General Hospital\nPatient appointment booking, cardiology triage, and clinician portal.\n",
            encoding="utf-8",
        )
        (root / "src").mkdir()
        (root / "src" / "theme.css").write_text(
            ":root { --brand-primary: #0F766E; --brand-accent: #0284C7; }\n",
            encoding="utf-8",
        )
        dom_report = scan_slop.scan_repository(root)
        dom_id = dom_report["metadata"]["domain_profile"]["domain_id"]
        colors = dom_report["metadata"]["detected_brand_colors"]
        domain_passed = dom_id == "healthcare-hospitals" and "#0F766E" in colors

    return {
        "total_cases": len(FIXTURES),
        "passed_cases": sum(1 for r in results if r["passed"]),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1": round(f1 * 100, 2),
        "domain_brand_detection_passed": domain_passed,
        "cases": results,
    }


def run_throughput_benchmark(num_files: int) -> Dict[str, object]:
    total_bytes = 0
    with tempfile.TemporaryDirectory(prefix="slop-bench-scale-") as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "# Acme SaaS Analytics\nB2B marketing campaign workspace and pricing tiers.\n",
            encoding="utf-8",
        )
        src_dir = root / "src"
        src_dir.mkdir()

        for i in range(num_files):
            if i % 5 == 0:
                p = src_dir / f"worker_{i}.py"
                body = (
                    f"def process_batch_{i}(items: list[int]) -> int:\n"
                    f"    total = 0\n"
                    f"    for item in items:\n"
                    f"        total += item\n"
                    f"    return total\n"
                )
            elif i % 5 == 1:
                p = src_dir / f"Card_{i}.tsx"
                body = (
                    f"export function Card{i}({{ title }}: {{ title: string }}) {{\n"
                    f"  return <section className=\"p-4 border\"><h2>{{title}}</h2></section>;\n"
                    f"}}\n"
                )
            else:
                p = src_dir / f"module_{i}.ts"
                body = (
                    f"export function computeMetric{i}(value: number): number {{\n"
                    f"  return Math.round(value * 100) / 100;\n"
                    f"}}\n"
                )
            p.write_text(body, encoding="utf-8")
            total_bytes += len(body.encode("utf-8"))

        t0 = time.perf_counter()
        report = scan_slop.scan_repository(root)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

    files_scanned = int(report["summary"]["files_scanned"])
    files_per_sec = round(files_scanned / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0
    kb_per_sec = round((total_bytes / 1024.0) / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0

    return {
        "files_scanned": files_scanned,
        "total_kb": round(total_bytes / 1024.0, 1),
        "elapsed_ms": round(elapsed_ms, 1),
        "files_per_sec": files_per_sec,
        "kb_per_sec": kb_per_sec,
        "false_positives_on_clean_tree": int(report["summary"]["total_findings"]),
    }


def format_markdown(accuracy: Dict[str, object], throughput: Dict[str, object]) -> str:
    lines = [
        "# slop-ui-ai-auditor Benchmark Report",
        "",
        "## 1. Rule Accuracy (True Positives vs. False Positives)",
        f"- **Fixtures Passed:** {accuracy['passed_cases']} / {accuracy['total_cases']}",
        f"- **Precision:** {accuracy['precision']}% (TP: {accuracy['tp']}, FP: {accuracy['fp']})",
        f"- **Recall:** {accuracy['recall']}% (FN: {accuracy['fn']}, TN: {accuracy['tn']})",
        f"- **F1 Score:** {accuracy['f1']}%",
        f"- **README Domain & Brand Detection:** {'PASS' if accuracy['domain_brand_detection_passed'] else 'FAIL'}",
        "",
        "## 2. Scale Throughput Benchmark",
        f"- **Synthetic Repo Size:** {throughput['files_scanned']} files ({throughput['total_kb']} KB)",
        f"- **Scan Latency:** {throughput['elapsed_ms']} ms",
        f"- **Throughput:** {throughput['files_per_sec']} files/sec ({throughput['kb_per_sec']} KB/sec)",
        f"- **Clean-Tree Noise (FP):** {throughput['false_positives_on_clean_tree']} findings",
        "",
        "## 3. Fixture Details",
        "| Case | Kind | Expected | Matched | Result |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for case in accuracy["cases"]:
        expected = f"`{case['expected_rule']}`" if case["expected_rule"] else "None"
        matched = ", ".join(f"`{r}`" for r in case["matched_rules"]) or "None"
        status = "PASS" if case["passed"] else "FAIL"
        lines.append(
            f"| `{case['case_id']}` | {case['kind']} | {expected} | {matched} | **{status}** |"
        )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run precision/recall rule tests and throughput benchmarks for scan_slop.py."
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--scale-files",
        type=int,
        default=500,
        help="Number of synthetic files to generate for throughput benchmark (default: 500)",
    )
    args = parser.parse_args(argv)

    accuracy = run_accuracy_suite()
    throughput = run_throughput_benchmark(max(20, args.scale_files))
    payload = {"accuracy": accuracy, "throughput": throughput}

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(accuracy, throughput))

    all_clean = (
        accuracy["passed_cases"] == accuracy["total_cases"]
        and accuracy["domain_brand_detection_passed"]
        and throughput["false_positives_on_clean_tree"] == 0
    )
    return 0 if all_clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
