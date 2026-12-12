# Round 4 handover prompt

Copy everything below the line into AI Studio (or any coding agent). It is self-contained.

---

You are working in the GitHub repository rauell1/Slop-UI-AI-Auditor-Skill on branch main (v1.1.0, commit 7452dbe or later). It has two halves that must stay in step:

1. The Agent Skill in skills/slop-ui-ai-auditor/: SKILL.md, references/, rules/rules.json (the single source of truth for line rules and taint sinks), scripts/scan_slop.py (a Python 3.8+ scanner, standard library only), scripts/benchmark_scanner.py (156 fixtures) and scripts/verify_runtime.mjs.
2. The React 19 + Vite 8 + Tailwind 4 workbench. src/lib/slopScanner.ts and src/lib/requestTaint.ts are a TypeScript mirror of the Python scanner, and src/lib/scannerBenchmark.ts holds 148 fixtures.

Current state: all CI jobs are green (web, scanner 3.8 and 3.12, browser-bench, parity with export parity and the RULES.md check, corpus, runtime, plus the action self-test). 23 Python unit tests pass. Release v1.1.0 is published with slop-ui-ai-auditor.zip.

Why this round exists: the scanner was run on five popular public repositories (pinned to their default branch on 2026-12-12). The results show where it still fails outside JavaScript, TypeScript and Python applications:

| Repository | Files | Time | Findings | Problem seen |
| --- | --- | --- | --- | --- |
| vercel/commerce (Next.js) | 76 | 0.4 s | 3 | Fine |
| gin-gonic/gin (Go) | 121 | 0.2 s | 18 | Only todo-stub fires: no Go security rules at all |
| nestjs/nest (TypeScript) | 2,819 | 10.9 s | 250 (truncated) | Most criticals are in test files (*.spec.ts) |
| fastapi/fastapi (Python) | 3,274 | 8.6 s | 249 | 136 placeholder-copy hits on `fake_db` in docs_src examples; `session.delete(hero)` reported as SSRF |
| django/django (Python) | 7,007 | 50 s | 250 (truncated) | `condition.eval(context)` and `def eval(self, ...)` reported as command-eval-sink; 1,263 binary .mo files read |

RULES FOR EVERY CHANGE
- Parity: every detection change goes into both scan_slop.py and requestTaint.ts / slopScanner.ts, with identical results. Add each new case to tests/parity/cases.json so the CI parity job checks it.
- After ANY edit to skills/slop-ui-ai-auditor/rules/rules.json, run: python3 scripts/embed_rules.py, then python3 scripts/generate_rules_doc.py. CI fails if the embedded rules or docs/RULES.md are stale.
- Precision first: every new must_catch fixture needs at least one must_ignore lookalike, added to BOTH benchmark suites.
- Fixture file names must not contain copy, old, v2, backup or final (the duplicate-filename rule would fire).
- Keep scan_slop.py standard library only and Python 3.8 compatible.
- Performance budget: a scan of a real node_modules tree (about 3,000 files) must not get more than 25 percent slower than on v1.1.0.
- If a change alters real-world results on purpose, refresh the snapshot with python3 scripts/update_corpus_snapshot.py and say why in the commit message.
- Add an entry under a new "## [Unreleased]" heading in CHANGELOG.md for every user-visible change.
- Never use em dashes or en dashes anywhere (code, comments, docs, commit messages). Use commas, colons, parentheses or separate sentences. Any Word document must be black and white with justified paragraphs.
- Make one focused commit per task, with a clear message.

TASK 1: REMOVE THE FALSE POSITIVES FOUND ON REAL FRAMEWORKS (precision, highest priority)
Each of these must produce NO finding, with a must_ignore fixture in both suites and a must_catch twin that still fires:
a) Method named eval (django/template/smartif.py): `match = condition.eval(context)` and `def eval(self, context):`. Only a bare `eval(` call (not after a dot, not after `def `) is a sink. Twin: `eval(request.GET["x"])` still fires.
b) Database sessions (fastapi docs_src/sql_databases): `session.delete(hero)` and `db.session.get(User, id)`. The Python SSRF sink `\w*session\.(get|post|put|delete|request)` must only match a receiver that was assigned from `requests.Session()`, `httpx.Client()` or `httpx.AsyncClient()` in the same module, or whose first argument looks like a URL (a string starting with http, or a variable whose name contains url, uri, link or endpoint). Twin: `s = requests.Session(); s.get(request.args["u"])` still fires.
c) Numeric coercion as a sanitizer (nest integration/inspector): `this.service.findOne(+id)`, `Number(id)`, `parseInt(id, 10)`, `int(id)` in Python. A value passed through numeric coercion is no longer tainted for the NoSQL, SQL, path and SSRF rules.
d) Quoted identifiers (django/core/cache/backends/db.py): `cursor.execute("SELECT COUNT(*) FROM %s" % table)` where `table = connection.ops.quote_name(...)`. Treat `quote_name`, `sql.Identifier` (psycopg) and `escape_identifier` as sanitizers for ast-py-sql-injection. Twin: `% request.GET["t"]` still fires.

TASK 2: TEST, DOCS AND BINARY FILES (noise and speed)
a) By default, report findings in test and example code at most as Low, and leave them out of --fail-on: paths matching `**/test/**`, `**/tests/**`, `**/__tests__/**`, `*.spec.*`, `*.test.*`, `**/docs_src/**`, `**/examples/**`, `**/fixtures/**`. Add `--include-tests` to restore full severity. Keep the scanner's own tests/ folder behaviour unchanged by passing the flag in benchmark and CI calls where needed.
b) placeholder-copy must not fire on variable names (`fake_db`, `fake_secret_token`) in code files. It is meant for user-visible copy: string literals in JSX, HTML and Markdown.
c) Never read binary or generated files: skip `.mo`, `.pyc`, `.png`, `.jpg`, `.gif`, `.ico`, `.woff`, `.woff2`, `.ttf`, `.pdf`, `.zip`, `.min.js`, `.map`, and any file over 1 MB unless it is listed with `--include-large`. Target: django under 25 s on a CI runner.
d) When findings are truncated by --max-findings (default 250), the summary must still contain the full count per rule and per severity, and the Markdown report must print one line saying how many were cut and how to raise the limit.

TASK 3: GO SUPPORT (first new language)
Add Go rules and request-input taint, following the same module and trace model:
- Sources: `r.URL.Query().Get(...)`, `r.FormValue(...)`, `r.PostFormValue(...)`, `mux.Vars(r)[...]`, `chi.URLParam(r, ...)`, and gin `c.Query(...)`, `c.Param(...)`, `c.PostForm(...)`, `c.GetHeader(...)`, echo `c.QueryParam(...)`, `c.Param(...)`, fiber `c.Query(...)`, `c.Params(...)`.
- Sinks: `exec.Command(...)` (command), `db.Query`/`db.Exec`/`db.QueryRow` with `fmt.Sprintf` or `+` concatenation (SQL), `http.Get`/`http.NewRequest` (SSRF), `os.Open`/`os.ReadFile`/`http.ServeFile`/`c.File` (path), `template.HTML(...)` (XSS), `http.Redirect`/`c.Redirect` (open redirect).
- Sanitizers: `filepath.Base`, `strconv.Atoi`, `url.Parse` followed by a host allowlist guard, `html.EscapeString`.
- Line rules: `InsecureSkipVerify: true`, `Access-Control-Allow-Origin` set to `*` with credentials, `math/rand` used for tokens, hard-coded secrets.
Add at least 12 Go fixtures (6 must_catch, 6 must_ignore) to both suites and one Go case to tests/parity/cases.json. Add gin-gonic/gin at a pinned SHA to tests/corpus/corpus.json.

TASK 4: PHP, RUBY AND JAVA (line rules first)
For each language add line-level rules only (no cross-file taint yet), each with fixtures in both suites:
- PHP: `$_GET`, `$_POST`, `$_REQUEST` reaching `mysqli_query`, `->query(` with concatenation, `shell_exec`, `system`, `exec`, `passthru`, backticks, `include`/`require` with a variable, `file_get_contents` with a variable URL, `echo $_GET`.
- Ruby on Rails: `params[...]` reaching `find_by_sql`, `where("... #{`, `system`, backticks, `send_file`, `redirect_to params`, `.html_safe`, `raw(`.
- Java and Kotlin (Spring): `@RequestParam`/`@PathVariable` values reaching `Statement.executeQuery` with `+`, `Runtime.getRuntime().exec`, `new ProcessBuilder`, `new URL(...).openStream`, `RestTemplate.getForObject`, `Files.readAllBytes(Paths.get(...))`.
Update the "What It Covers" table in README.md to match what ships.

TASK 5: ENGINE GAPS
a) Multi-line callbacks: in `app.get('/x', (req, res) => {` followed by a body over many lines, and in `.then((data) => {` blocks, taint currently stops after the first statement of the body. Track taint for every line until the matching closing brace (count braces outside strings and comments). Fixtures: a 10-line handler with the sink on the last line.
b) Per-class field scope: `this.url` set in class A must not taint `this.url` read in class B in the same file. Key field taint by class name, not by file.
c) Python decorators: a FastAPI route that declares `q: str = Query(...)` or `body: Model` is already a source. Add Django class-based views (`self.request.GET`, `self.kwargs`) and Flask `request.view_args`.

TASK 6: SAFE TWINS FOR THE LAST FOUR RULES
docs/RULES.md shows "No paired safe fixture yet" for client-secret-env, hardcoded-auth-secret-fallback, dangerous-html and localstorage-token. Add a must_ignore lookalike for each in both suites (for example a `NEXT_PUBLIC_` variable that is not a secret, an env read that throws when missing, dangerouslySetInnerHTML fed by DOMPurify.sanitize, and localStorage used for a theme preference). Regenerate docs/RULES.md.

TASK 7: WORKBENCH LEFTOVERS
a) The header ".json" button in the scanner view still exports the old internal shape. Make it call the same function as the ScanToolbar JSON export (src/lib/exportFormats.ts) so every JSON download matches the CLI, and extend scripts/export-parity.ts if needed.
b) Show a "Go / PHP / Ruby / Java: line rules only" note in the scanner view when the scanned folder is mostly those languages, so users know the taint engine did not run.

DEFINITION OF DONE
- Every task above has fixtures in both suites, and both benchmarks report 100 percent precision and recall.
- python3 -m unittest discover -s skills/slop-ui-ai-auditor/tests passes, npm run lint and npm run build pass, and the parity, export parity, RULES.md and corpus checks pass.
- Re-running the five repositories in the table above gives: no eval or session.delete false positives on django and fastapi, no Critical findings in nest test files, at least one real security rule firing on gin's examples if any exist (otherwise zero), and django under 25 s.
- CHANGELOG.md has an [Unreleased] section listing every change. Bump to 1.2.0 in scan_slop.py VERSION, package.json and CHANGELOG only when the user asks for a release.
- No em dashes or en dashes in any changed file (check with: git diff | python3 -c "import sys; t=sys.stdin.read(); print(t.count(chr(8211)) + t.count(chr(8212)))", which must print 0).

AFTER MERGING (done by the repository owner, not the agent)
- To release: tag the merge commit (for example `git tag -a v1.2.0 -m "v1.2.0" <sha>`, then `git push origin v1.2.0`). The release workflow publishes the ZIP and moves `v1` automatically.
- Set the GitHub About description and topics once, with the `gh repo edit` command at the top of README.md or the gear icon next to About.

## Status after round 4

Done in round 4: tasks 1 to 7 above, except the Django speed part of task 1.

Still open for round 5 (the full handover prompt is in docs/next-steps-round5.md):

1. Django speed. A profile shows about 60 percent of the 50 second scan is spent building
   function summaries for every function up front (77,845 summarize calls). Build them
   lazily, only for functions that a tainted call actually reaches, in both scan_slop.py
   and src/lib/requestTaint.ts, then confirm parity and the corpus snapshot are unchanged.
2. Cross-function and cross-file taint for Go, PHP, Ruby, Java and Kotlin. The govwa SQL
   injection helper is missed today because the input passes through a separate function.
3. Language-specific remediation text. Findings from the new languages reuse the
   JavaScript sink messages, so a Go SQL finding still suggests JavaScript fixes.
