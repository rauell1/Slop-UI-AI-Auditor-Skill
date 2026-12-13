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
    # When set, the expected rule must be reported at this exact severity.
    expected_severity: Optional[str] = None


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
    # --- Task 3: 6 New Taint Sinks (JS + Python, Catch + Safe Twins) ---
    FixtureCase(
        case_id='taint-sql-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/sql_route.ts',
        expected_rule='sql-injection-user-input',
        content="app.get('/users', async (req, res) => {\n  const id = req.query.id;\n  const queryText = id;\n  return db.query(queryText);\n});\n",
        description='Tainted request query flows through a variable into db.query()',
    ),
    FixtureCase(
        case_id='safe-taint-sql-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/sql_safe.ts',
        expected_rule=None,
        content="app.get('/users', async (req, res) => {\n  const id = req.query.id;\n  await db.query('SELECT * FROM users WHERE id = $1', [id]);\n  return prisma.$queryRawUnsafe(Prisma.sql`id = ${id}`);\n});\n",
        description='Parameterized SQL query and Prisma.sql tagged template must be ignored',
    ),
    FixtureCase(
        case_id='taint-sql-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/sql_view.py',
        expected_rule='sql-injection-user-input',
        content='def run_report(cursor, request):\n    query_text = request.args["query"]\n    return cursor.execute(query_text)\n',
        description='Tainted Python request arg reaches cursor.execute()',
    ),
    FixtureCase(
        case_id='safe-taint-sql-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/sql_safe.py',
        expected_rule=None,
        content='def load_user(cursor, request):\n    uid = request.args["id"]\n    return cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n',
        description='Parameterized Python cursor.execute() must be ignored',
    ),
    FixtureCase(
        case_id='taint-xss-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/xss_route.ts',
        expected_rule='xss-user-input',
        content="app.get('/greet', (req, res) => {\n  const name = req.query.name;\n  res.send('<h1>Hello ' + name + '</h1>');\n});\n",
        description='Tainted request input built into HTML response via res.send()',
    ),
    FixtureCase(
        case_id='safe-taint-xss-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/xss_safe.ts',
        expected_rule=None,
        content="app.get('/greet', (req, res) => {\n  const name = req.query.name;\n  res.json({ name });\n  res.send('<h1>' + escapeHtml(name) + '</h1>');\n  panel.innerHTML = DOMPurify.sanitize(req.query.bio);\n});\n",
        description='JSON response, escapeHtml, and DOMPurify.sanitize must be ignored',
    ),
    FixtureCase(
        case_id='taint-xss-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/xss_view.py',
        expected_rule='xss-user-input',
        content='def greet(request):\n    bio = request.GET["bio"]\n    return HttpResponse("<p>" + bio + "</p>")\n',
        description='Tainted Django request input built into HttpResponse HTML',
    ),
    FixtureCase(
        case_id='safe-taint-xss-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/xss_safe.py',
        expected_rule=None,
        content='import html\nimport bleach\n\n\ndef greet(request):\n    bio = request.GET["bio"]\n    safe_bio = html.escape(bio)\n    cleaned = bleach.clean(bio)\n    return HttpResponse("<p>" + safe_bio + cleaned + "</p>")\n',
        description='html.escape and bleach.clean sanitized HTML responses must be ignored',
    ),
    FixtureCase(
        case_id='taint-ssti-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/ssti_route.ts',
        expected_rule='template-injection-user-input',
        content="app.post('/preview', (req, res) => {\n  const tpl = req.body.template;\n  return res.json({ out: ejs.render(tpl, { user: 'guest' }) });\n});\n",
        description='Tainted request body passed as template source to ejs.render()',
    ),
    FixtureCase(
        case_id='safe-taint-ssti-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/ssti_safe.ts',
        expected_rule=None,
        content="app.post('/preview', (req, res) => {\n  const name = req.body.name;\n  return res.json({ out: ejs.render('<h1><%= name %></h1>', { name }) });\n});\n",
        description='Static template string with tainted context variable must be ignored',
    ),
    FixtureCase(
        case_id='taint-ssti-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/ssti_view.py',
        expected_rule='template-injection-user-input',
        content='def preview(request):\n    tpl = request.args["tpl"]\n    return render_template_string(tpl)\n',
        description='Tainted Flask arg passed as template source to render_template_string()',
    ),
    FixtureCase(
        case_id='safe-taint-ssti-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/ssti_safe.py',
        expected_rule=None,
        content='def preview(request):\n    name = request.args["name"]\n    return render_template_string("Hello {{ name }}", name=name)\n',
        description='Static Jinja template with tainted context kwarg must be ignored',
    ),
    FixtureCase(
        case_id='taint-eval-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/eval_route.ts',
        expected_rule='code-eval-user-input',
        content="app.post('/calc', (req, res) => {\n  const expr = req.body.expr;\n  return res.json({ value: vm.runInNewContext(expr) });\n});\n",
        description='Tainted request body passed to vm.runInNewContext()',
    ),
    FixtureCase(
        case_id='safe-taint-eval-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/eval_safe.ts',
        expected_rule=None,
        content="app.post('/delay', (req, res) => {\n  const msg = req.body.msg;\n  setTimeout(() => console.info(msg), 50);\n  res.json({ ok: true });\n});\n",
        description='setTimeout with a function callback must be ignored',
    ),
    FixtureCase(
        case_id='taint-eval-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/eval_view.py',
        expected_rule='code-eval-user-input',
        content='def run_expr(request):\n    src = request.args["expr"]\n    return compile(src, "<expr>", "eval")\n',
        description='Tainted Python request arg passed to compile()',
    ),
    FixtureCase(
        case_id='safe-taint-eval-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/eval_safe.py',
        expected_rule=None,
        content='import ast\n\n\ndef parse_expr(request):\n    src = request.args["expr"]\n    return ast.literal_eval(src)\n',
        description='ast.literal_eval on request input must be ignored',
    ),
    FixtureCase(
        case_id='taint-nosql-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/nosql_route.ts',
        expected_rule='nosql-injection-user-input',
        content="app.post('/lookup', async (req, res) => {\n  const filter = req.body.filter;\n  const doc = await users.findOne(filter);\n  res.json(doc);\n});\n",
        description='Raw request body object passed as MongoDB findOne() filter',
    ),
    FixtureCase(
        case_id='safe-taint-nosql-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/nosql_safe.ts',
        expected_rule=None,
        content="app.post('/lookup', async (req, res) => {\n  const doc = await users.findOne({ id: String(req.body.id) });\n  const item = list.find((entry) => entry.id === req.query.id);\n  res.json({ doc, item });\n});\n",
        description='String-coerced NoSQL filter and Array.prototype.find callback must be ignored',
    ),
    FixtureCase(
        case_id='taint-nosql-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/nosql_view.py',
        expected_rule='nosql-injection-user-input',
        content='def find_account(collection, request):\n    payload = request.get_json()\n    return collection.find_one(payload)\n',
        description='Raw Flask JSON dict passed to PyMongo find_one()',
    ),
    FixtureCase(
        case_id='safe-taint-nosql-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/nosql_safe.py',
        expected_rule=None,
        content='def find_account(collection, request):\n    uid = str(request.args["id"])\n    return collection.find_one({"id": uid})\n',
        description='Coerced str() field in PyMongo filter must be ignored',
    ),
    FixtureCase(
        case_id='taint-header-js',
        category='Taint Sinks',
        kind='must_catch',
        filename='server/header_route.ts',
        expected_rule='header-injection-user-input',
        content="app.get('/trace', (req, res) => {\n  const traceId = req.query.trace;\n  res.setHeader('X-Trace-Id', traceId);\n  res.json({ ok: true });\n});\n",
        description='Tainted request query passed to res.setHeader()',
    ),
    FixtureCase(
        case_id='safe-taint-header-js',
        category='Taint Sinks',
        kind='must_ignore',
        filename='server/header_safe.ts',
        expected_rule=None,
        content="app.get('/trace', (req, res) => {\n  const traceId = req.query.trace;\n  if (!/^[a-z0-9-]+$/.test(traceId)) return;\n  res.setHeader('X-Trace-Id', traceId);\n  res.json({ ok: true });\n});\n",
        description='Regex-guarded value before res.setHeader() must be ignored',
    ),
    FixtureCase(
        case_id='taint-header-py',
        category='Taint Sinks',
        kind='must_catch',
        filename='app/header_view.py',
        expected_rule='header-injection-user-input',
        content='def set_trace(response, request):\n    trace_id = request.args["trace"]\n    response.headers["X-Trace-Id"] = trace_id\n    return response\n',
        description='Tainted Flask arg assigned to response.headers[]',
    ),
    FixtureCase(
        case_id='safe-taint-header-py',
        category='Taint Sinks',
        kind='must_ignore',
        filename='app/header_safe.py',
        expected_rule=None,
        content='import re\n\n\ndef set_trace(response, request):\n    trace_id = request.args["trace"]\n    if not re.fullmatch(r"[a-z0-9-]+", trace_id):\n        return response\n    response.headers["X-Trace-Id"] = trace_id\n    return response\n',
        description='Python regex-guarded header value must be ignored',
    ),
    # --- Task 4: Framework Taint Sources (7 Frameworks, Catch + Safe Twins) ---
    FixtureCase(
        case_id='source-nextjs-route',
        category='Framework Sources',
        kind='must_catch',
        filename='app/api/proxy/route.ts',
        expected_rule='ssrf-user-controlled-url',
        content="export async function GET(request: Request) {\n  const target = request.nextUrl.searchParams.get('url');\n  return fetch(target, { signal: AbortSignal.timeout(5000) });\n}\n",
        description='Next.js App Router GET handler reading request.nextUrl.searchParams',
    ),
    FixtureCase(
        case_id='safe-source-nextjs-route',
        category='Framework Sources',
        kind='must_ignore',
        filename='app/api/health/route.ts',
        expected_rule=None,
        content="export async function GET() {\n  return fetch('https://status.example.com', { signal: AbortSignal.timeout(5000) });\n}\n",
        description='Next.js App Router GET handler fetching a static URL must be ignored',
    ),
    FixtureCase(
        case_id='source-nextjs-page',
        category='Framework Sources',
        kind='must_catch',
        filename='app/portal/page.tsx',
        expected_rule='ssrf-user-controlled-url',
        content="export default async function PortalPage({ searchParams }: { searchParams: { api: string } }) {\n  const res = await fetch(searchParams.api, { signal: AbortSignal.timeout(5000) });\n  return <main>{res.status}</main>;\n}\n",
        description='Next.js Server Component page using searchParams in fetch()',
    ),
    FixtureCase(
        case_id='safe-source-nextjs-page',
        category='Framework Sources',
        kind='must_ignore',
        filename='app/portal/card.tsx',
        expected_rule=None,
        content="export default function StatusCard({ title }: { title: string }) {\n  return <section><h1>{title}</h1></section>;\n}\n",
        description='Plain React component props without params/searchParams must be ignored',
    ),
    FixtureCase(
        case_id='source-express-extras',
        category='Framework Sources',
        kind='must_catch',
        filename='server/express_extra.ts',
        expected_rule='header-injection-user-input',
        content="app.get('/meta', (req, res) => {\n  const clientId = req.get('X-Client');\n  res.setHeader('X-Echo-Client', clientId);\n});\n",
        description='Express req.get() header value echoed into res.setHeader()',
    ),
    FixtureCase(
        case_id='safe-source-express-extras',
        category='Framework Sources',
        kind='must_ignore',
        filename='server/express_safe.ts',
        expected_rule=None,
        content="app.get('/meta', (req, res) => {\n  const clientId = validateClientId(req.get('X-Client'));\n  res.setHeader('X-Echo-Client', clientId);\n});\n",
        description='Validated Express req.get() value must be ignored',
    ),
    FixtureCase(
        case_id='source-koa-context',
        category='Framework Sources',
        kind='must_catch',
        filename='server/koa_handler.ts',
        expected_rule='ssrf-user-controlled-url',
        content="router.post('/webhook', async (ctx) => {\n  const target = ctx.request.body.endpoint;\n  ctx.body = await fetch(target, { signal: AbortSignal.timeout(5000) });\n});\n",
        description='Koa ctx.request.body value flowing to fetch()',
    ),
    FixtureCase(
        case_id='safe-source-koa-context',
        category='Framework Sources',
        kind='must_ignore',
        filename='server/koa_safe.ts',
        expected_rule=None,
        content="router.get('/item/:id', async (ctx) => {\n  ctx.redirect('/items/' + encodeURIComponent(ctx.params.id));\n});\n",
        description='Koa same-site relative redirect must be ignored',
    ),
    FixtureCase(
        case_id='source-nestjs-decorators',
        category='Framework Sources',
        kind='must_catch',
        filename='server/reports.controller.ts',
        expected_rule='path-traversal-user-input',
        content="class ReportsController {\n  async getReport(@Query('file') file: string) {\n    return fs.readFile(file);\n  }\n}\n",
        description='NestJS @Query parameter flowing into fs.readFile()',
    ),
    FixtureCase(
        case_id='safe-source-nestjs-decorators',
        category='Framework Sources',
        kind='must_ignore',
        filename='server/reports_safe.controller.ts',
        expected_rule=None,
        content="class ReportsController {\n  async getReport(@Query('file') file: string) {\n    return fs.readFile(path.basename(file));\n  }\n}\n",
        description='NestJS @Query parameter wrapped in path.basename() must be ignored',
    ),
    FixtureCase(
        case_id='source-fastapi-params',
        category='Framework Sources',
        kind='must_catch',
        filename='app/fastapi_routes.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\n\n\n@router.get("/proxy")\nasync def proxy(target: str, db: Session = Depends(get_db)):\n    return requests.get(target, timeout=5).text\n',
        description='FastAPI route query parameter reaches requests.get()',
    ),
    FixtureCase(
        case_id='safe-source-fastapi-params',
        category='Framework Sources',
        kind='must_ignore',
        filename='app/fastapi_safe.py',
        expected_rule=None,
        content='import requests\n\n\n@router.get("/health")\nasync def health(db: Session = Depends(get_db)):\n    return requests.get("https://status.example.com", timeout=5).text\n',
        description='FastAPI Depends() parameter and static URL must be ignored',
    ),
    FixtureCase(
        case_id='source-django-lambda',
        category='Framework Sources',
        kind='must_catch',
        filename='app/lambda_handler.py',
        expected_rule='path-traversal-user-input',
        content='def handler(event, context):\n    doc_path = event["queryStringParameters"]["file"]\n    with open(doc_path) as fh:\n        return fh.read()\n',
        description='Python AWS Lambda event dictionary subscript reaches open()',
    ),
    FixtureCase(
        case_id='safe-source-django-lambda',
        category='Framework Sources',
        kind='must_ignore',
        filename='app/django_safe.py',
        expected_rule=None,
        content='import os\nfrom django.http import HttpResponse\n\n\ndef profile(request, slug):\n    safe_name = os.path.basename(slug)\n    with open(os.path.join("/srv/profiles", safe_name)) as fh:\n        return HttpResponse(fh.read())\n',
        description='Django view URL kwarg sanitized with os.path.basename() must be ignored',
    ),
    # --- Task 5: Tracking Gaps (Inline Arrows, Classes, tsconfig, Workspaces, Callbacks & Locals) ---
    FixtureCase(
        case_id='gap-inline-arrow',
        category='Tracking Gaps',
        kind='must_catch',
        filename='server/inline_arrow.ts',
        expected_rule='ssrf-user-controlled-url',
        content="app.get('/p', (req, res) => { const u = req.query.u; fetch(u, { signal: AbortSignal.timeout(5000) }); });\n",
        description='Single-line arrow handler assigning and using request input on one line',
    ),
    FixtureCase(
        case_id='safe-gap-inline-arrow',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='server/inline_arrow_safe.ts',
        expected_rule=None,
        content="app.get('/p', (req, res) => { const u = encodeURIComponent(req.query.u); fetch('https://api.example.com/' + u, { signal: AbortSignal.timeout(5000) }); });\n",
        description='Single-line arrow handler with encodeURIComponent must be ignored',
    ),
    FixtureCase(
        case_id='gap-class-instance-js',
        category='Tracking Gaps',
        kind='must_catch',
        filename='server/caller.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_file='server/proxy_service.ts',
        content="import { ProxyService } from './proxy_service';\n\napp.get('/fetch', (req, res) => {\n  const svc = new ProxyService();\n  return svc.load(req.query.url);\n});\n",
        description='Cross-file JS class instance method call carrying tainted argument',
        extra_files=(
            ('server/proxy_service.ts', "export class ProxyService {\n  async load(url: string) {\n    return fetch(url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n"),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-class-instance-js',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='server/caller_safe.ts',
        expected_rule=None,
        content="import { ProxyService } from './proxy_service';\n\napp.get('/fetch', (req, res) => {\n  const svc = new ProxyService();\n  return svc.load('https://fixed.example.com');\n});\n",
        description='Cross-file JS class instance method called with constant URL must be ignored',
        extra_files=(
            ('server/proxy_service.ts', "export class ProxyService {\n  async load(url: string) {\n    return fetch(url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n"),
        ),
    ),
    FixtureCase(
        case_id='gap-class-di-field-js',
        category='Tracking Gaps',
        kind='must_catch',
        filename='server/di_controller.ts',
        expected_rule='path-traversal-user-input',
        expected_file='server/file_store.ts',
        content="import { FileStore } from './file_store';\n\nexport class DocsController {\n  constructor(private store: FileStore) {}\n  handle(req: any) {\n    return this.store.read(req.params.file);\n  }\n}\n",
        description='Cross-file TypeScript constructor-injected field method call',
        extra_files=(
            ('server/file_store.ts', "export class FileStore {\n  read(name: string) {\n    return fs.readFileSync(path.join('/data', name));\n  }\n}\n"),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-class-di-field-js',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='server/di_controller_safe.ts',
        expected_rule=None,
        content="import { FileStore } from './file_store';\n\nexport class DocsController {\n  constructor(private store: FileStore) {}\n  handle(req: any) {\n    return this.store.read(path.basename(req.params.file));\n  }\n}\n",
        description='Constructor-injected field method call with path.basename() must be ignored',
        extra_files=(
            ('server/file_store.ts', "export class FileStore {\n  read(name: string) {\n    return fs.readFileSync(path.join('/data', name));\n  }\n}\n"),
        ),
    ),
    FixtureCase(
        case_id='gap-class-instance-py',
        category='Tracking Gaps',
        kind='must_catch',
        filename='app/endpoint.py',
        expected_rule='ssrf-user-controlled-url',
        expected_file='app/client.py',
        content='from flask import request\nfrom app.client import RemoteClient\n\n\ndef pull():\n    svc = RemoteClient()\n    return svc.fetch_url(request.args["u"])\n',
        description='Cross-file Python class instance method carrying tainted argument',
        extra_files=(
            ('app/__init__.py', ''),
            ('app/client.py', 'import requests\n\n\nclass RemoteClient:\n    def fetch_url(self, target):\n        return requests.get(target, timeout=5).text\n'),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-class-instance-py',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='app/endpoint_safe.py',
        expected_rule=None,
        content='from flask import request\nfrom app.client import RemoteClient\n\n\ndef pull():\n    svc = RemoteClient()\n    return svc.fetch_url("https://status.example.com")\n',
        description='Cross-file Python class instance method called with constant URL must be ignored',
        extra_files=(
            ('app/__init__.py', ''),
            ('app/client.py', 'import requests\n\n\nclass RemoteClient:\n    def fetch_url(self, target):\n        return requests.get(target, timeout=5).text\n'),
        ),
    ),
    FixtureCase(
        case_id='gap-tsconfig-paths',
        category='Tracking Gaps',
        kind='must_catch',
        filename='src/routes/go.ts',
        expected_rule='open-redirect-user-input',
        expected_file='src/nav/redirect.ts',
        content="import { jump } from '@nav/redirect';\n\napp.get('/go', (req, res) => {\n  jump(res, req.query.next);\n});\n",
        description='Import resolved via tsconfig.json compilerOptions.paths',
        extra_files=(
            ('tsconfig.json', '{\n  "compilerOptions": {\n    "baseUrl": ".",\n    "paths": { "@nav/*": ["src/nav/*"] }\n  }\n}\n'),
            ('src/nav/redirect.ts', 'export function jump(res: any, dest: string) {\n  res.redirect(dest);\n}\n'),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-tsconfig-paths',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='src/routes/go_safe.ts',
        expected_rule=None,
        content="import { jump } from '@nav/redirect';\n\napp.get('/go', (req, res) => {\n  jump(res, '/home');\n});\n",
        description='tsconfig paths import called with static path must be ignored',
        extra_files=(
            ('tsconfig.json', '{\n  "compilerOptions": {\n    "baseUrl": ".",\n    "paths": { "@nav/*": ["src/nav/*"] }\n  }\n}\n'),
            ('src/nav/redirect.ts', 'export function jump(res: any, dest: string) {\n  res.redirect(dest);\n}\n'),
        ),
    ),
    FixtureCase(
        case_id='gap-workspace-pkg',
        category='Tracking Gaps',
        kind='must_catch',
        filename='apps/web/handler.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_file='packages/http/src/index.ts',
        content="import { pull } from '@acme/http';\n\napp.get('/pull', (req, res) => {\n  return pull(req.query.target);\n});\n",
        description='Monorepo workspace package import resolved via root package.json workspaces',
        extra_files=(
            ('package.json', '{ "name": "mono", "workspaces": ["packages/*"] }\n'),
            ('packages/http/package.json', '{ "name": "@acme/http", "exports": { ".": "./src/index.ts" } }\n'),
            ('packages/http/src/index.ts', 'export function pull(url: string) {\n  return fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n'),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-workspace-pkg',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='apps/web/handler_safe.ts',
        expected_rule=None,
        content="import { pull } from '@acme/http';\n\napp.get('/pull', (req, res) => {\n  return pull('https://api.example.com/status');\n});\n",
        description='Monorepo workspace import called with constant URL must be ignored',
        extra_files=(
            ('package.json', '{ "name": "mono", "workspaces": ["packages/*"] }\n'),
            ('packages/http/package.json', '{ "name": "@acme/http", "exports": { ".": "./src/index.ts" } }\n'),
            ('packages/http/src/index.ts', 'export function pull(url: string) {\n  return fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n'),
        ),
    ),
    FixtureCase(
        case_id='gap-callback-and-locals',
        category='Tracking Gaps',
        kind='must_catch',
        filename='server/handler.ts',
        expected_rule='ssrf-user-controlled-url',
        content="app.post('/batch', (req, res) => {\n  return Promise.all(res.locals.urls.map((u) => fetch(u, { signal: AbortSignal.timeout(5000) })));\n});\n",
        description='Cross-file res.locals write read and mapped through array callback into fetch()',
        extra_files=(
            ('server/middleware.ts', "export function attachUrls(req: any, res: any, next: any) {\n  res.locals.urls = req.body.urls;\n  next();\n}\n"),
        ),
    ),
    FixtureCase(
        case_id='safe-gap-callback-and-locals',
        category='Tracking Gaps',
        kind='must_ignore',
        filename='server/handler_safe.ts',
        expected_rule=None,
        content="app.post('/batch', (req, res) => {\n  return Promise.all(res.locals.urls.map((u) => fetch(u, { signal: AbortSignal.timeout(5000) })));\n});\n",
        description='Clean constant array stored in res.locals must be ignored',
        extra_files=(
            ('server/middleware_safe.ts', "export function attachUrls(req: any, res: any, next: any) {\n  res.locals.urls = ['https://status.example.com'];\n  next();\n}\n"),
        ),
    ),
    # --- Task 6: Inline slop-ignore Suppression ---
    FixtureCase(
        case_id='ignore-without-reason-js',
        category='Inline Suppression',
        kind='must_catch',
        filename='server/ignore_noreason.ts',
        expected_rule='open-redirect-user-input',
        content="app.get('/go', (req, res) => {\n  const next = req.query.next;\n  // slop-ignore: open-redirect-user-input\n  res.redirect(next);\n});\n",
        description='JS slop-ignore comment without a reason must NOT suppress findings',
    ),
    FixtureCase(
        case_id='safe-ignore-with-reason-js',
        category='Inline Suppression',
        kind='must_ignore',
        filename='server/ignore_reason.ts',
        expected_rule=None,
        content="app.get('/go', (req, res) => {\n  const next = req.query.next;\n  // slop-ignore: open-redirect-user-input verified by reverse proxy allowlist\n  res.redirect(next);\n});\n",
        description='JS slop-ignore comment with an explicit reason suppresses the finding',
    ),
    FixtureCase(
        case_id='ignore-without-reason-py',
        category='Inline Suppression',
        kind='must_catch',
        filename='app/ignore_noreason.py',
        expected_rule='open-redirect-user-input',
        content='def go(request):\n    dest = request.args["next"]\n    # slop-ignore: open-redirect-user-input\n    return redirect(dest)\n',
        description='Python slop-ignore comment without a reason must NOT suppress findings',
    ),
    FixtureCase(
        case_id='safe-ignore-with-reason-py',
        category='Inline Suppression',
        kind='must_ignore',
        filename='app/ignore_reason.py',
        expected_rule=None,
        content='def go(request):\n    dest = request.args["next"]\n    # slop-ignore: open-redirect-user-input verified by gateway allowlist\n    return redirect(dest)\n',
        description='Python slop-ignore comment with an explicit reason suppresses the finding',
    ),
    # --- Precision Refinements: JS Header Severity & Sequelize ORM Operator Injection ---
    FixtureCase(
        case_id='header-value-low-js',
        category='Precision Refinements',
        kind='must_catch',
        filename='server/hdr_val.ts',
        expected_rule='header-injection-user-input',
        expected_severity='Low',
        content="app.get('/u', (req, res) => {\n  res.setHeader('X-User', req.query.name);\n  res.json({ ok: true });\n});\n",
        description='JS header value from request input reports Low severity (Node rejects CR/LF)',
    ),
    FixtureCase(
        case_id='header-name-high-js',
        category='Precision Refinements',
        kind='must_catch',
        filename='server/hdr_name.ts',
        expected_rule='header-injection-user-input',
        expected_severity='High',
        content="app.get('/h', (req, res) => {\n  res.setHeader(req.query.h, 'x');\n  res.json({ ok: true });\n});\n",
        description='JS header name from request input stays High severity',
    ),
    FixtureCase(
        case_id='header-location-medium-js',
        category='Precision Refinements',
        kind='must_catch',
        filename='server/hdr_loc.ts',
        expected_rule='header-injection-user-input',
        expected_severity='Medium',
        content="app.get('/r', (req, res) => {\n  res.setHeader('Location', req.query.next);\n  res.status(302).end();\n});\n",
        description='JS Location header value from request input reports Medium severity',
    ),
    FixtureCase(
        case_id='safe-header-count-js',
        category='Precision Refinements',
        kind='must_ignore',
        filename='server/hdr_count_safe.ts',
        expected_rule=None,
        content="app.get('/items', (req, res) => {\n  const items = [1, 2, 3];\n  res.setHeader('X-Count', String(items.length));\n  res.json(items);\n});\n",
        description='Non-request header value String(items.length) must be ignored',
    ),
    FixtureCase(
        case_id='orm-operator-where-js',
        category='Precision Refinements',
        kind='must_catch',
        filename='server/orm_user.ts',
        expected_rule='orm-operator-injection-user-input',
        expected_severity='Medium',
        content="app.post('/login', async (req, res) => {\n  const user = await db.User.find({ where: { login: req.body.login } });\n  res.json(user);\n});\n",
        description='Sequelize/ORM where clause with uncoerced request input reports orm-operator-injection-user-input at Medium',
    ),
    FixtureCase(
        case_id='safe-orm-operator-where-js',
        category='Precision Refinements',
        kind='must_ignore',
        filename='server/orm_user_safe.ts',
        expected_rule=None,
        content="app.post('/login', async (req, res) => {\n  const user = await db.User.find({ where: { login: String(req.body.login) } });\n  res.json(user);\n});\n",
        description='Sequelize/ORM where clause with String() cast must be ignored',
    ),
    FixtureCase(
        case_id='nosql-mongo-raw-body-js',
        category='Precision Refinements',
        kind='must_catch',
        filename='server/mongo_user.ts',
        expected_rule='nosql-injection-user-input',
        expected_severity='High',
        content="app.post('/find', async (req, res) => {\n  const user = await User.findOne(req.body);\n  res.json(user);\n});\n",
        description='Mongo-style User.findOne(req.body) without where stays nosql-injection-user-input at High',
    ),
    FixtureCase(
        case_id='guard-url-allowlist-js',
        category='Validation Guards',
        kind='must_ignore',
        filename='server/proxy_safe.ts',
        expected_rule=None,
        content="app.get('/proxy', async (req, res) => {\n  const target = new URL(String(req.query.u));\n  if (!ALLOWED_HOSTS.has(target.hostname)) return res.status(400).end();\n  const r = await fetch(target, { signal: AbortSignal.timeout(5000) });\n  res.json(await r.json());\n});\n",
        description='URL checked against a host allowlist with an exiting guard must be ignored',
    ),
    FixtureCase(
        case_id='guard-url-nonexit-js',
        category='Validation Guards',
        kind='must_catch',
        filename='server/proxy_log.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content="app.get('/proxy', async (req, res) => {\n  const target = new URL(String(req.query.u));\n  if (!ALLOWED_HOSTS.has(target.hostname)) console.warn('unexpected host');\n  const r = await fetch(target, { signal: AbortSignal.timeout(5000) });\n  res.json(await r.json());\n});\n",
        description='A host check that only logs does not protect the fetch and still reports SSRF',
    ),
    FixtureCase(
        case_id='guard-path-resolve-js',
        category='Validation Guards',
        kind='must_ignore',
        filename='server/files_safe.ts',
        expected_rule=None,
        content="app.get('/file', (req, res) => {\n  const p = path.resolve('/srv/files', String(req.query.f));\n  if (!p.startsWith('/srv/files/')) return res.status(400).end();\n  res.send(fs.readFileSync(p));\n});\n",
        description='Resolved path confined with startsWith and an exiting guard must be ignored',
    ),
    FixtureCase(
        case_id='guard-path-unresolved-js',
        category='Validation Guards',
        kind='must_catch',
        filename='server/files_prefix.ts',
        expected_rule='path-traversal-user-input',
        expected_severity='Critical',
        content="app.get('/file', (req, res) => {\n  const p = '/srv/files/' + req.query.f;\n  if (!p.startsWith('/srv/files/')) return res.status(400).end();\n  res.send(fs.readFileSync(p));\n});\n",
        description='A startsWith check on an unresolved path does not stop ../ and still reports path traversal',
    ),
    FixtureCase(
        case_id='guard-redirect-relative-js',
        category='Validation Guards',
        kind='must_ignore',
        filename='server/next_safe.ts',
        expected_rule=None,
        content="app.get('/login/done', (req, res) => {\n  const next = String(req.query.next);\n  if (!next.startsWith('/') || next.startsWith('//')) return res.redirect('/');\n  res.redirect(next);\n});\n",
        description='Redirect target limited to relative paths (rejecting //) must be ignored',
    ),
    FixtureCase(
        case_id='guard-redirect-slash-only-js',
        category='Validation Guards',
        kind='must_catch',
        filename='server/next_slash.ts',
        expected_rule='open-redirect-user-input',
        expected_severity='Medium',
        content="app.get('/login/done', (req, res) => {\n  const next = String(req.query.next);\n  if (!next.startsWith('/')) return res.redirect('/');\n  res.redirect(next);\n});\n",
        description='A redirect check that allows //evil.example still reports open redirect',
    ),
    FixtureCase(
        case_id='guard-py-url-allowlist',
        category='Validation Guards',
        kind='must_ignore',
        filename='app/proxy_safe.py',
        expected_rule=None,
        content="import requests\nfrom urllib.parse import urlparse\nfrom flask import request, abort\n\n\ndef proxy():\n    u = request.args['u']\n    if urlparse(u).hostname not in ALLOWED_HOSTS:\n        abort(400)\n    return requests.get(u, timeout=3).text\n",
        description='Python URL checked against a host allowlist with abort() must be ignored',
    ),
    FixtureCase(
        case_id='guard-py-url-nonexit',
        category='Validation Guards',
        kind='must_catch',
        filename='app/proxy_log.py',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content="import requests\nfrom urllib.parse import urlparse\nfrom flask import request\n\n\ndef proxy():\n    u = request.args['u']\n    if urlparse(u).hostname not in ALLOWED_HOSTS:\n        print('unexpected host')\n    return requests.get(u, timeout=3).text\n",
        description='A Python host check that only prints still reports SSRF',
    ),
    FixtureCase(
        case_id='guard-py-realpath',
        category='Validation Guards',
        kind='must_ignore',
        filename='app/files_safe.py',
        expected_rule=None,
        content="import os\nfrom flask import request\n\nBASE = '/srv/files/'\n\n\ndef read_file():\n    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n    if not p.startswith(BASE):\n        raise ValueError('outside base')\n    with open(p) as fh:\n        return fh.read()\n",
        description='Python realpath confined with startswith and raise must be ignored',
    ),
    FixtureCase(
        case_id='flow-promise-then-js',
        category='Request Flows',
        kind='must_catch',
        filename='server/then_fetch.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content="app.get('/go', (req, res) => {\n  Promise.resolve(req.query.u).then((u) => fetch(u, { signal: AbortSignal.timeout(5000) }));\n  res.end();\n});\n",
        description='Request input passed through Promise.resolve().then() into fetch reports SSRF',
    ),
    FixtureCase(
        case_id='safe-promise-then-js',
        category='Request Flows',
        kind='must_ignore',
        filename='server/then_safe.ts',
        expected_rule=None,
        content="app.get('/go', (req, res) => {\n  Promise.resolve('https://api.example.com/health').then((u) => fetch(u, { signal: AbortSignal.timeout(5000) }));\n  res.end();\n});\n",
        description='A constant URL passed through .then() into fetch must be ignored',
    ),
    FixtureCase(
        case_id='flow-class-field-js',
        category='Request Flows',
        kind='must_catch',
        filename='server/job.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content='export class Job {\n  url: string;\n  constructor(req: any) {\n    this.url = req.query.u;\n  }\n  run() {\n    return fetch(this.url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n',
        description='A class field set from request input and fetched in another method reports SSRF',
    ),
    FixtureCase(
        case_id='safe-class-field-js',
        category='Request Flows',
        kind='must_ignore',
        filename='server/job_safe.ts',
        expected_rule=None,
        content='export class Job {\n  url: string;\n  constructor(config: any) {\n    this.url = config.apiUrl;\n  }\n  run() {\n    return fetch(this.url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n',
        description='A class field set from configuration must be ignored',
    ),
    FixtureCase(
        case_id='flow-py-self-attr',
        category='Request Flows',
        kind='must_catch',
        filename='app/job.py',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content="import requests\n\n\nclass Job:\n    def __init__(self, request):\n        self.url = request.args['u']\n\n    def run(self):\n        return requests.get(self.url, timeout=3)\n",
        description='A Python attribute set from request input and fetched in another method reports SSRF',
    ),
    FixtureCase(
        case_id='safe-py-self-attr',
        category='Request Flows',
        kind='must_ignore',
        filename='app/job_safe.py',
        expected_rule=None,
        content='import requests\n\n\nclass Job:\n    def __init__(self, settings):\n        self.url = settings.API_URL\n\n    def run(self):\n        return requests.get(self.url, timeout=3)\n',
        description='A Python attribute set from settings must be ignored',
    ),
    FixtureCase(
        case_id='flow-spread-args-js',
        category='Request Flows',
        kind='must_catch',
        filename='server/spread.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Critical',
        content="app.get('/go', async (req, res) => {\n  const args = [req.query.u, { signal: AbortSignal.timeout(5000) }];\n  await fetch(...args);\n  res.end();\n});\n",
        description='Request input spread into fetch arguments reports SSRF',
    ),
    FixtureCase(
        case_id='safe-spread-args-js',
        category='Request Flows',
        kind='must_ignore',
        filename='server/spread_safe.ts',
        expected_rule=None,
        content="app.get('/go', async (req, res) => {\n  const args = ['https://api.example.com/health', { signal: AbortSignal.timeout(5000) }];\n  await fetch(...args);\n  res.end();\n});\n",
        description='Constant arguments spread into fetch must be ignored',
    ),
    FixtureCase(
        case_id='flow-router-param-js',
        category='Request Flows',
        kind='must_catch',
        filename='server/params.ts',
        expected_rule='path-traversal-user-input',
        expected_severity='Critical',
        content="router.param('file', (req, res, next, file) => {\n  res.locals.body = fs.readFileSync('/srv/files/' + file);\n  next();\n});\n",
        description='The value argument of a router.param callback reaching readFileSync reports path traversal',
    ),
    FixtureCase(
        case_id='safe-router-param-js',
        category='Request Flows',
        kind='must_ignore',
        filename='server/params_safe.ts',
        expected_rule=None,
        content="router.param('file', (req, res, next, file) => {\n  res.locals.body = fs.readFileSync('/srv/files/' + path.basename(file));\n  next();\n});\n",
        description='A router.param value reduced with path.basename must be ignored',
    ),
    FixtureCase(
        case_id='flow-vue-v-html',
        category='Request Flows',
        kind='must_catch',
        filename='src/pages/Profile.vue',
        expected_rule='xss-user-input',
        expected_severity='High',
        content='<template>\n  <div v-html="bio" />\n</template>\n<script setup>\nconst route = useRoute();\nconst bio = route.query.bio;\n</script>\n',
        description='A Vue v-html binding of a route query value reports XSS on the template line',
    ),
    FixtureCase(
        case_id='safe-vue-text',
        category='Request Flows',
        kind='must_ignore',
        filename='src/pages/ProfileSafe.vue',
        expected_rule=None,
        content='<template>\n  <p>{{ bio }}</p>\n</template>\n<script setup>\nconst route = useRoute();\nconst bio = route.query.bio;\n</script>\n',
        description='A Vue text interpolation of a route query value must be ignored',
    ),
    FixtureCase(
        case_id='flow-svelte-html',
        category='Request Flows',
        kind='must_catch',
        filename='src/routes/Bio.svelte',
        expected_rule='xss-user-input',
        expected_severity='High',
        content="<script>\n  import { page } from '$app/stores';\n  $: bio = $page.url.searchParams.get('bio');\n</script>\n\n<div>{@html bio}</div>\n",
        description='A Svelte {@html} block of a URL search parameter reports XSS on the template line',
    ),
    FixtureCase(
        case_id='safe-svelte-text',
        category='Request Flows',
        kind='must_ignore',
        filename='src/routes/BioSafe.svelte',
        expected_rule=None,
        content="<script>\n  import { page } from '$app/stores';\n  $: bio = $page.url.searchParams.get('bio');\n</script>\n\n<div>{bio}</div>\n",
        description='A Svelte text binding of a URL search parameter must be ignored',
    ),
    FixtureCase(
        case_id='safe-eval-method',
        category='Security & API',
        kind='must_ignore',
        filename='app/smartif.py',
        expected_rule=None,
        content='class Operator:\n    def eval(self, context):\n        return self.first.eval(context)\n\n\ndef check(condition, context):\n    match = condition.eval(context)\n    return match\n',
        description='A method named eval (Django template smartif) is not the eval builtin and must be ignored',
    ),
    FixtureCase(
        case_id='py-eval-request',
        category='Security & API',
        kind='must_catch',
        filename='app/calc.py',
        expected_rule='code-eval-user-input',
        content='from flask import request\n\n\ndef calc():\n    return str(eval(request.args["expr"]))\n',
        description='The eval builtin on request input is still reported',
    ),
    FixtureCase(
        case_id='safe-orm-session',
        category='Request Flows',
        kind='must_ignore',
        filename='app/heroes.py',
        expected_rule=None,
        content='from fastapi import FastAPI\nfrom sqlmodel import Session, select\n\napp = FastAPI()\n\n\n@app.delete("/heroes/{hero_id}")\ndef delete_hero(hero_id: int, session: Session):\n    hero = session.get(Hero, hero_id)\n    session.delete(hero)\n    session.commit()\n    return {"ok": True}\n',
        description='A SQLAlchemy / SQLModel session.delete or session.get is a database call, not an outbound request, and must be ignored',
    ),
    FixtureCase(
        case_id='flow-http-session',
        category='Request Flows',
        kind='must_catch',
        filename='app/proxy.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\nfrom flask import request\n\nhttp_session = requests.Session()\n\n\ndef proxy():\n    target = request.args["u"]\n    return http_session.get(target, timeout=5).text\n',
        description='A requests session fetching a URL from request input is still SSRF',
    ),
    FixtureCase(
        case_id='safe-unary-plus-id',
        category='Request Flows',
        kind='must_ignore',
        filename='src/dogs.controller.ts',
        expected_rule=None,
        content="@Controller('dogs')\nexport class DogsController {\n  constructor(private readonly dogs: DogsService) {}\n\n  @Get(':id')\n  findOne(@Param('id') id: string) {\n    return this.dogs.findOne(+id);\n  }\n}\n\nexport function byId(req: any, res: any) {\n  return Dog.findOne(+req.params.id).then((d: any) => res.json(d));\n}\n",
        description='A route value coerced with unary plus (findOne(+id)) is a number and must be ignored',
    ),
    FixtureCase(
        case_id='flow-nosql-raw-id',
        category='Request Flows',
        kind='must_catch',
        filename='src/dogs.route.ts',
        expected_rule='nosql-injection-user-input',
        content='export function byName(req: any, res: any) {\n  const filter = req.body.filter;\n  return Dog.findOne(filter).then((d: any) => res.json(d));\n}\n',
        description='A raw request value passed to findOne without coercion is still reported',
    ),
    FixtureCase(
        case_id='safe-sql-quote-name',
        category='Security & API',
        kind='must_ignore',
        filename='app/cache_db.py',
        expected_rule=None,
        content='def count(connection, cursor, table_name, keys):\n    table = connection.ops.quote_name(table_name)\n    cursor.execute("SELECT COUNT(*) FROM %s" % table)\n    cursor.execute(\n        "DELETE FROM %s WHERE %s IN (%s)" % (table, connection.ops.quote_name("cache_key"), ", ".join(["%s"] * len(keys))),\n        keys,\n    )\n',
        description='SQL built only from quote_name identifiers and placeholder runs (Django cache backend) must be ignored',
    ),
    FixtureCase(
        case_id='py-sql-percent-raw',
        category='Security & API',
        kind='must_catch',
        filename='app/report.py',
        expected_rule='ast-py-sql-injection',
        content='def report(cursor, column):\n    cursor.execute("SELECT * FROM sales WHERE region = \'%s\'" % column)\n',
        description='SQL built with % from an unquoted value is still reported',
    ),
    FixtureCase(
        case_id='test-code-lowered',
        category='Request Flows',
        kind='must_catch',
        filename='tests/proxy.test.ts',
        expected_rule='ssrf-user-controlled-url',
        expected_severity='Low',
        content='export async function handler(req: any, res: any) {\n  const r = await fetch(req.query.url, { signal: AbortSignal.timeout(5000) });\n  res.json(await r.json());\n}\n',
        description='An SSRF pattern inside a test file is still listed but lowered to Low',
    ),
    FixtureCase(
        case_id='safe-fake-variable',
        category='AI Slop',
        kind='must_ignore',
        filename='app/users.py',
        expected_rule=None,
        content='fake_users_db = {"alice": {"name": "Alice"}}\n\n\ndef fake_hash(password: str) -> str:\n    return "hashed" + password\n',
        description='A lower-case fake_ variable or function name in code is not user-visible placeholder copy and must be ignored',
    ),
    FixtureCase(
        case_id='slop-fake-constant',
        category='AI Slop',
        kind='must_catch',
        filename='src/data.ts',
        expected_rule='placeholder-copy',
        content="export const FAKE_USERS = [{ name: 'Jane Doe' }];\n",
        description='An upper-case FAKE_ constant shipped as data is still placeholder copy',
    ),
    FixtureCase(
        case_id='go-sql-concat',
        category='Request Flows',
        kind='must_catch',
        filename='api/users.go',
        expected_rule='sql-injection-user-input',
        content='package api\n\nfunc Users(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("name")\n\trows, err := db.Query("SELECT * FROM users WHERE name = \'" + name + "\'")\n\t_ = rows\n\t_ = err\n}\n',
        description='Go: a query string concatenated from a URL query value is SQL injection',
    ),
    FixtureCase(
        case_id='safe-go-sql-param',
        category='Request Flows',
        kind='must_ignore',
        filename='api/users_param.go',
        expected_rule=None,
        content='package api\n\nfunc Users(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("name")\n\trows, err := db.Query("SELECT * FROM users WHERE name = $1", name)\n\t_ = rows\n\t_ = err\n}\n',
        description='Go: a parameterized query with the value as a separate argument must be ignored',
    ),
    FixtureCase(
        case_id='go-gin-ssrf',
        category='Request Flows',
        kind='must_catch',
        filename='api/proxy.go',
        expected_rule='ssrf-user-controlled-url',
        content='package api\n\nfunc Proxy(c *gin.Context) {\n\ttarget := c.Query("url")\n\tresp, err := http.Get(target)\n\t_ = resp\n\t_ = err\n}\n',
        description='Go: a gin query value used as an http.Get URL is SSRF',
    ),
    FixtureCase(
        case_id='safe-go-gin-const-url',
        category='Request Flows',
        kind='must_ignore',
        filename='api/health.go',
        expected_rule=None,
        content='package api\n\nfunc Health(c *gin.Context) {\n\t_ = c.Query("verbose")\n\tresp, err := http.Get("https://status.example.com/health")\n\t_ = resp\n\t_ = err\n}\n',
        description='Go: http.Get of a constant URL in a handler must be ignored',
    ),
    FixtureCase(
        case_id='go-exec-command',
        category='Request Flows',
        kind='must_catch',
        filename='api/run.go',
        expected_rule='shell-command-interpolation',
        content='package api\n\nfunc Run(w http.ResponseWriter, r *http.Request) {\n\tdir := r.FormValue("dir")\n\tout, _ := exec.Command("sh", "-c", "ls "+dir).Output()\n\tw.Write(out)\n}\n',
        description='Go: exec.Command built from a form value is command injection',
    ),
    FixtureCase(
        case_id='safe-go-path-base',
        category='Request Flows',
        kind='must_ignore',
        filename='api/files.go',
        expected_rule=None,
        content='package api\n\nfunc File(c *gin.Context) {\n\tname := filepath.Base(c.Param("name"))\n\tf, err := os.Open("/srv/files/" + name)\n\t_ = f\n\t_ = err\n}\n',
        description='Go: a path reduced with filepath.Base must be ignored',
    ),
    FixtureCase(
        case_id='php-sql-concat',
        category='Request Flows',
        kind='must_catch',
        filename='public/user.php',
        expected_rule='sql-injection-user-input',
        content='<?php\nfunction show($conn) {\n    $id = $_GET[\'id\'];\n    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);\n}\n',
        description='PHP: mysqli_query with a $_GET value concatenated in is SQL injection',
    ),
    FixtureCase(
        case_id='safe-php-intval',
        category='Request Flows',
        kind='must_ignore',
        filename='public/user_safe.php',
        expected_rule=None,
        content='<?php\nfunction show($conn) {\n    $id = intval($_GET[\'id\']);\n    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);\n}\n',
        description='PHP: a value cast with intval before the query must be ignored',
    ),
    FixtureCase(
        case_id='php-echo-xss',
        category='Request Flows',
        kind='must_catch',
        filename='public/hello.php',
        expected_rule='xss-user-input',
        content='<?php\nfunction hello() {\n    echo "Hello " . $_GET[\'name\'];\n}\n',
        description='PHP: echo of a raw $_GET value is reflected XSS',
    ),
    FixtureCase(
        case_id='safe-php-echo-escaped',
        category='Request Flows',
        kind='must_ignore',
        filename='public/hello_safe.php',
        expected_rule=None,
        content='<?php\nfunction hello() {\n    echo "Hello " . htmlspecialchars($_GET[\'name\'], ENT_QUOTES);\n}\n',
        description='PHP: echo of an htmlspecialchars value must be ignored',
    ),
    FixtureCase(
        case_id='ruby-where-interp',
        category='Request Flows',
        kind='must_catch',
        filename='app/controllers/users_controller.rb',
        expected_rule='sql-injection-user-input',
        content='class UsersController < ApplicationController\n  def index\n    @users = User.where("name = \'#{params[:name]}\'")\n  end\nend\n',
        description='Ruby on Rails: where() with params interpolated into the string is SQL injection',
    ),
    FixtureCase(
        case_id='safe-ruby-where-bind',
        category='Request Flows',
        kind='must_ignore',
        filename='app/controllers/people_controller.rb',
        expected_rule=None,
        content='class PeopleController < ApplicationController\n  def index\n    @people = Person.where("name = ?", params[:name])\n  end\nend\n',
        description='Ruby on Rails: where() with a bind parameter must be ignored',
    ),
    FixtureCase(
        case_id='ruby-redirect-params',
        category='Request Flows',
        kind='must_catch',
        filename='app/controllers/sessions_controller.rb',
        expected_rule='open-redirect-user-input',
        content='class SessionsController < ApplicationController\n  def create\n    redirect_to params[:return_to]\n  end\nend\n',
        description='Ruby on Rails: redirect_to a params value is an open redirect',
    ),
    FixtureCase(
        case_id='safe-ruby-redirect-path',
        category='Request Flows',
        kind='must_ignore',
        filename='app/controllers/home_controller.rb',
        expected_rule=None,
        content='class HomeController < ApplicationController\n  def create\n    flash[:notice] = params[:msg].to_s.length\n    redirect_to root_path\n  end\nend\n',
        description='Ruby on Rails: redirect_to a route helper must be ignored',
    ),
    FixtureCase(
        case_id='java-sql-concat',
        category='Request Flows',
        kind='must_catch',
        filename='src/main/java/app/UserController.java',
        expected_rule='sql-injection-user-input',
        content='@RestController\npublic class UserController {\n    @GetMapping("/users")\n    public List<User> find(@RequestParam("name") String name) throws SQLException {\n        String sql = "SELECT * FROM users WHERE name = \'" + name + "\'";\n        return map(stmt.executeQuery(sql));\n    }\n}\n',
        description='Java Spring: a @RequestParam value concatenated into executeQuery is SQL injection',
    ),
    FixtureCase(
        case_id='safe-java-prepared',
        category='Request Flows',
        kind='must_ignore',
        filename='src/main/java/app/SafeUserController.java',
        expected_rule=None,
        content='@RestController\npublic class SafeUserController {\n    @GetMapping("/users")\n    public List<User> find(@RequestParam("name") String name) throws SQLException {\n        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");\n        ps.setString(1, name);\n        return map(ps.executeQuery());\n    }\n}\n',
        description='Java Spring: a prepared statement with a placeholder must be ignored',
    ),
    FixtureCase(
        case_id='kotlin-path-file',
        category='Request Flows',
        kind='must_catch',
        filename='src/main/kotlin/app/Files.kt',
        expected_rule='path-traversal-user-input',
        content='@RestController\nclass Files {\n    @GetMapping("/files/{name}")\n    fun get(@PathVariable name: String): ByteArray {\n        val file = File("/srv/files/" + name)\n        return file.readBytes()\n    }\n}\n',
        description='Kotlin Spring: a @PathVariable used in File() is path traversal',
    ),
    FixtureCase(
        case_id='safe-java-parseint',
        category='Request Flows',
        kind='must_ignore',
        filename='src/main/java/app/Paging.java',
        expected_rule=None,
        content='public class Paging extends HttpServlet {\n    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n        int n = Integer.parseInt(request.getParameter("n"));\n        stmt.executeQuery("SELECT * FROM items LIMIT " + n);\n    }\n}\n',
        description='Java: a request parameter parsed with Integer.parseInt must be ignored',
    ),
    FixtureCase(
        case_id='go-branch-reassign',
        category='Request Flows',
        kind='must_catch',
        filename='api/search.go',
        expected_rule='xss-user-input',
        content='package api\n\nfunc Search(w http.ResponseWriter, r *http.Request) {\n\tterm := r.FormValue("term")\n\tif term == "sql injection" {\n\t\tterm = "sqli"\n\t}\n\tmsg := fmt.Sprintf("<b>%s</b> not found", term)\n\trender(w, template.HTML(msg))\n}\n',
        description='Go: a constant assigned inside an if branch does not clear the taint for the code after the branch',
    ),
    FixtureCase(
        case_id='safe-go-reassign-const',
        category='Request Flows',
        kind='must_ignore',
        filename='api/search_safe.go',
        expected_rule=None,
        content='package api\n\nfunc Search(w http.ResponseWriter, r *http.Request) {\n\tterm := r.FormValue("term")\n\tlog.Println(term)\n\tterm = "sqli"\n\tmsg := fmt.Sprintf("<b>%s</b> not found", term)\n\trender(w, template.HTML(msg))\n}\n',
        description='Go: a constant assigned at the same level replaces the request value and must be ignored',
    ),
    FixtureCase(
        case_id='safe-secret-env',
        category='Security & API',
        kind='must_ignore',
        filename='src/supabase.ts',
        expected_rule=None,
        content='export const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;\nexport const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\n',
        description='A public NEXT_PUBLIC_ anon key that is meant for the browser must be ignored',
    ),
    FixtureCase(
        case_id='safe-jwt-fallback',
        category='Security & API',
        kind='must_ignore',
        filename='server/auth_required.ts',
        expected_rule=None,
        content="const secret = process.env.JWT_SECRET;\nif (!secret) {\n  throw new Error('JWT_SECRET must be set');\n}\nexport const JWT_SECRET = secret;\n",
        description='A JWT secret read from the environment that throws when missing must be ignored',
    ),
    FixtureCase(
        case_id='safe-xss-html',
        category='Security & API',
        kind='must_ignore',
        filename='src/AnswerSafe.tsx',
        expected_rule=None,
        content="import DOMPurify from 'dompurify';\n\nexport function Answer({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n}\n",
        description='dangerouslySetInnerHTML fed by DOMPurify.sanitize must be ignored',
    ),
    FixtureCase(
        case_id='safe-localstorage-jwt',
        category='Security & API',
        kind='must_ignore',
        filename='src/theme.ts',
        expected_rule=None,
        content="export function saveTheme(theme: 'light' | 'dark') {\n  localStorage.setItem('theme', theme);\n}\n",
        description='localStorage used for a theme preference must be ignored',
    ),
    FixtureCase(
        case_id='flow-class-field-scope',
        category='Request Flows',
        kind='must_ignore',
        filename='server/clients.ts',
        expected_rule=None,
        content="export class Incoming {\n  constructor(req: any) {\n    this.url = req.query.u;\n  }\n}\n\nexport class Health {\n  constructor() {\n    this.url = 'https://status.example.com';\n  }\n  run() {\n    return fetch(this.url, { signal: AbortSignal.timeout(5000) });\n  }\n}\n",
        description='A field set from request input in one class must not taint the same field name in another class',
    ),
    FixtureCase(
        case_id='flow-django-cbv',
        category='Request Flows',
        kind='must_catch',
        filename='app/views.py',
        expected_rule='ssrf-user-controlled-url',
        content='import requests\nfrom django.views import View\n\n\nclass Proxy(View):\n    def get(self, request, *args, **kwargs):\n        target = self.request.GET["u"]\n        return requests.get(target, timeout=5)\n',
        description='A Django class-based view reading self.request.GET into an outbound request is SSRF',
    ),
    FixtureCase(
        case_id='safe-django-cbv',
        category='Request Flows',
        kind='must_ignore',
        filename='app/views_safe.py',
        expected_rule=None,
        content='import os\nfrom django.views import View\n\n\nclass Files(View):\n    def get(self, request, *args, **kwargs):\n        name = os.path.basename(self.kwargs["name"])\n        return open("/srv/files/" + name).read()\n',
        description='A Django class-based view whose self.kwargs value is reduced with os.path.basename must be ignored',
    ),
    FixtureCase(
        case_id='flow-flask-view-args',
        category='Request Flows',
        kind='must_catch',
        filename='app/files.py',
        expected_rule='path-traversal-user-input',
        content='from flask import request\n\n\ndef download():\n    name = request.view_args["name"]\n    return open("/srv/files/" + name).read()\n',
        description='A Flask request.view_args value used in open() is path traversal',
    ),
    FixtureCase(
        case_id='py-codecs-open-request',
        category='Security & API',
        kind='must_catch',
        filename='app/files.py',
        expected_rule='path-traversal-user-input',
        content="import codecs\nfrom flask import request\n\n@app.route('/read')\ndef read():\n    name = request.args.get('name')\n    fh = codecs.open(f'/srv/data/{name}', 'r', 'utf-8')\n    return fh.read()\n",
        description='Flags codecs.open on a path built from request input',
    ),
    FixtureCase(
        case_id='py-codecs-open-constant',
        category='Security & API',
        kind='must_ignore',
        filename='app/notes.py',
        expected_rule=None,
        content="import codecs\nfrom flask import request\n\n@app.route('/notes')\ndef notes():\n    page = request.args.get('page')\n    fh = codecs.open('/srv/data/notes.txt', 'r', 'utf-8')\n    return {'page': page, 'body': fh.read()}\n",
        description='Ignores codecs.open on a constant path even when the handler reads request input',
    ),
    FixtureCase(
        case_id='py-flask-module-redirect',
        category='Security & API',
        kind='must_catch',
        filename='app/go.py',
        expected_rule='open-redirect-user-input',
        content="import flask\nfrom flask import request\n\n@app.route('/go')\ndef go():\n    target = request.args.get('next')\n    return flask.redirect(target)\n",
        description='Flags flask.redirect called with a request value',
    ),
    FixtureCase(
        case_id='py-flask-module-redirect-url-for',
        category='Security & API',
        kind='must_ignore',
        filename='app/home.py',
        expected_rule=None,
        content="import flask\nfrom flask import request\n\n@app.route('/home')\ndef home():\n    tab = request.args.get('tab')\n    return flask.redirect(flask.url_for('index'))\n",
        description='Ignores flask.redirect to url_for even when the handler reads request input',
    ),
    FixtureCase(
        case_id='slop-duplicate-shadow-copy',
        category='AI Slop',
        kind='must_catch',
        filename='src/components/Button-old.tsx',
        expected_rule='duplicate-filename',
        extra_files=(('src/components/Button.tsx', "export function Button(): string {\n  return 'button';\n}\n"),),
        content="export function Button(): string {\n  return 'button';\n}\n",
        description='Flags a backup copy that sits next to the file it shadows',
    ),
    FixtureCase(
        case_id='slop-duplicate-word-in-name',
        category='AI Slop',
        kind='must_ignore',
        filename='src/recipes/dto/new-recipe.input.ts',
        expected_rule=None,
        extra_files=(('src/recipes/dto/recipes.args.ts', 'export class RecipesArgs {\n  skip = 0;\n}\n'),),
        content="export class NewRecipeInput {\n  title = '';\n}\n",
        description='Ignores names that only contain a marker word (new-recipe.input.ts) when no shadowed original exists',
    ),
    FixtureCase(
        case_id='slop-catch-with-comment',
        category='AI Slop',
        kind='must_ignore',
        filename='src/stream.ts',
        expected_rule=None,
        content='export async function close(source: { return(): Promise<void> }): Promise<void> {\n  try {\n    await source.return();\n  } catch {\n    // Nothing to do: the stream is already closed\n  }\n}\n',
        description='Ignores an empty catch block whose comment explains why the error is ignored',
    ),
    FixtureCase(
        case_id='sec-header-map-set',
        category='Security & API',
        kind='must_ignore',
        filename='src/tenants.ts',
        expected_rule=None,
        content="const tenants = new Map<string, number>();\n\nexport function attach(req: any): number {\n  const tenantId = req.headers['x-tenant-id'] as string;\n  tenants.set(tenantId, tenants.size);\n  return tenants.get(tenantId) ?? 0;\n}\n",
        description='Ignores Map.set with a request header value: a cache, not a response header',
    ),
    FixtureCase(
        case_id='sec-header-res-set',
        category='Security & API',
        kind='must_catch',
        filename='src/headers.ts',
        expected_rule='header-injection-user-input',
        content="export function echo(req: any, res: any) {\n  res.set(req.query.name, 'yes');\n  res.json({ ok: true });\n}\n",
        description='Flags res.set with a header name taken from the query string',
    ),
    FixtureCase(
        case_id='sec-nosql-service-call',
        category='Security & API',
        kind='must_ignore',
        filename='src/users.controller.ts',
        expected_rule=None,
        content='export class UsersController {\n  constructor(private readonly usersService: { findOne(id: string): unknown }) {}\n\n  show(req: any) {\n    return this.usersService.findOne(req.params.id);\n  }\n}\n',
        description='Ignores a service method named findOne: the service, not a database driver, receives the value',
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
                matching = [
                    item
                    for item in report["findings"]
                    if item["rule_id"] == case.expected_rule
                    and (not case.expected_file or item["file"] == case.expected_file)
                    and (not case.expected_severity or item["severity"] == case.expected_severity)
                ]
                passed = len(matching) > 0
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


def run_graph_throughput_benchmark(num_files: int = 3000, graph_depth: int = 50) -> Dict[str, object]:
    """Benchmark a 3,000-file repository containing a 50-module cross-file taint chain."""
    with tempfile.TemporaryDirectory(prefix="slop-bench-graph-") as tmpdir:
        root = Path(tmpdir)
        src_dir = root / "src"
        graph_dir = src_dir / "chain"
        graph_dir.mkdir(parents=True)

        # Build a 50-module import graph carrying request input from mod_0 to mod_49 sink
        (graph_dir / f"node_{graph_depth - 1}.ts").write_text(
            f"export function step{graph_depth - 1}(target: string) {{\n"
            f"  return fetch(target, {{ signal: AbortSignal.timeout(5000) }});\n"
            f"}}\n",
            encoding="utf-8",
        )
        for i in range(graph_depth - 2, 0, -1):
            (graph_dir / f"node_{i}.ts").write_text(
                f"import {{ step{i + 1} }} from './node_{i + 1}';\n"
                f"export function step{i}(val: string) {{\n"
                f"  return step{i + 1}(val);\n"
                f"}}\n",
                encoding="utf-8",
            )
        (graph_dir / "node_0.ts").write_text(
            "import { step1 } from './node_1';\n"
            "export function handleEntry(req: any) {\n"
            "  return step1(req.query.target);\n"
            "}\n",
            encoding="utf-8",
        )

        clean_count = max(0, num_files - graph_depth)
        for i in range(clean_count):
            (src_dir / f"mod_{i}.ts").write_text(
                f"export function calc_{i}(n: number): number {{ return n * 2 + {i}; }}\n",
                encoding="utf-8",
            )

        t0 = time.perf_counter()
        report = scan_slop.scan_repository(root)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

    files_scanned = int(report["summary"]["files_scanned"])
    expected_sink = f"src/chain/node_{graph_depth - 1}.ts"
    chain_detected = any(
        f["rule_id"] == "ssrf-user-controlled-url" and f["file"] == expected_sink
        for f in report["findings"]
    )
    return {
        "files_scanned": files_scanned,
        "graph_modules": graph_depth,
        "elapsed_ms": round(elapsed_ms, 1),
        "files_per_sec": round(files_scanned / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0,
        "chain_detected": chain_detected,
        "total_findings": int(report["summary"]["total_findings"]),
    }


def format_markdown(
    accuracy: Dict[str, object],
    throughput: Dict[str, object],
    graph_bench: Dict[str, object],
) -> str:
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
        "## 3. Large Import Graph Benchmark",
        f"- **Repo Size:** {graph_bench['files_scanned']} files ({graph_bench['graph_modules']}-module import chain)",
        f"- **Scan Latency:** {graph_bench['elapsed_ms']} ms ({graph_bench['files_per_sec']} files/sec)",
        f"- **50-Module Taint Chain Detected:** {'PASS' if graph_bench['chain_detected'] else 'FAIL'} ({graph_bench['total_findings']} findings)",
        "",
        "## 4. Fixture Details",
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
    parser.add_argument(
        "--graph-files",
        type=int,
        default=3000,
        help="Number of files in the 50-module import graph throughput benchmark (default: 3000)",
    )
    args = parser.parse_args(argv)

    accuracy = run_accuracy_suite()
    throughput = run_throughput_benchmark(max(20, args.scale_files))
    graph_bench = run_graph_throughput_benchmark(max(60, args.graph_files), 50)
    payload = {"accuracy": accuracy, "throughput": throughput, "graph_benchmark": graph_bench}

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(accuracy, throughput, graph_bench))

    all_clean = (
        accuracy["passed_cases"] == accuracy["total_cases"]
        and accuracy["domain_brand_detection_passed"]
        and throughput["false_positives_on_clean_tree"] == 0
        and graph_bench["chain_detected"]
        and graph_bench["total_findings"] == 1
    )
    return 0 if all_clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
