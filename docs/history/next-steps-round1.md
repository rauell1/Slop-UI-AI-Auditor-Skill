# Build Prompt: Next Improvements for Slop UI AI Auditor Skill

Copy everything below the line into a coding agent (or hand it to a developer) that has the
repository `rauell1/Slop-UI-AI-Auditor-Skill` checked out on `main` (commit `16e1c76` or later).

---

## Context

You are working in the repository `rauell1/Slop-UI-AI-Auditor-Skill`. It has two halves that
must stay in step:

1. **The Agent Skill** in `skills/slop-ui-ai-auditor/`:
   * `SKILL.md`: the five phase audit workflow an AI agent follows.
   * `scripts/scan_slop.py`: a zero dependency Python 3.8+ pre-scanner. It runs line rules,
     Python AST rules, multi-line JS/TS rules, and a request-input taint engine
     (`analyze_repository_taint`) that follows request input through variables, function
     parameters, return values and imports across files.
   * `scripts/benchmark_scanner.py`: a precision/recall harness with 70 fixtures
     (`FixtureCase`, which supports `extra_files` and `expected_file` for multi-file cases).
   * `scripts/verify_runtime.mjs`: optional Playwright runtime checks.
2. **The browser workbench**: React 19, Vite 8, Tailwind 4. `src/lib/slopScanner.ts` and
   `src/lib/requestTaint.ts` are a TypeScript mirror of the Python scanner.
   `src/lib/scannerBenchmark.ts` holds 62 fixtures for the browser engine.

Facts about the current state:

* Taint sources (`REQUEST_SOURCE_RE` in both engines): `req|request|ctx(.request)` followed by
  `.query/.params/.body/.headers/.cookies/.args/.form/.values/.json/.files/.data/.GET/.POST/
  .FILES/.COOKIES/.get_json/.query_params/.path_params`, AWS Lambda `event.body/
  queryStringParameters/pathParameters`, and `searchParams.get(`.
* Taint sinks (`JS_TAINT_SINKS`, `PY_TAINT_SINKS`): only five rules:
  `ssrf-user-controlled-url`, `path-traversal-user-input`, `shell-command-interpolation`,
  `reflected-cors-origin`, `open-redirect-user-input`. SQL injection and XSS are only caught
  by line and AST pattern rules, not by taint tracking.
* The CLI output formats are `markdown` and `json` only.
* There is **no `.github/workflows` directory**, so pull requests run no CI at all.
* There are no unit test files in the repo. The cross-file test cases used during
  development were throwaway scripts and were not committed.
* Known limitation: a variable assigned and used inside a one-line arrow body, such as
  `(req, res) => { const u = req.query.u; fetch(u); }`, is not tracked, because assignment
  tracking is line based and anchored at the start of a line.
* Known limitation: calls through class instances (`new UserService().load(x)`,
  `this.service.load(x)`, `const svc = new Service(); svc.load(x)`) are not resolved across
  files. Only `this.method()` and `self.method()` inside the same file are.
* Known limitation: only the `@/` and `~/` path aliases are understood. `tsconfig.json`
  `compilerOptions.paths`, `baseUrl`, and monorepo workspace packages are not.

Writing rules for everything you produce (code comments, docs, commit messages, PR text):

* Do not use em dashes or en dashes anywhere. Use commas, colons, parentheses or separate
  sentences instead.
* Any Word document you produce must be black and white only, with justified paragraphs.

## Non negotiable engineering rules

1. **Parity.** Every change to detection logic goes into both `scan_slop.py` and
   `requestTaint.ts` / `slopScanner.ts`, with the same results. Comments at the top of
   `requestTaint.ts` say so.
2. **No regressions.** Before and after each task, run:
   ```bash
   npm ci
   ```
   ```bash
   npm run lint
   ```
   ```bash
   npm run build
   ```
   ```bash
   python3 skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py
   ```
   Every existing fixture must still pass, with 0 false positives on the must-ignore set.
3. **False positives matter more than recall.** For every new must-catch fixture, add at
   least one must-ignore lookalike, for example a sanitized value, a constant argument, or
   the same function name in an unrelated module.
4. **Fixture file names** must not contain words like `copy`, `old`, `v2`, `backup` or
   `final`, because the `duplicate-filename` rule will fire and fail must-ignore cases.
5. **The Python scanner stays zero dependency** (standard library only, Python 3.8+).
6. **Performance budget:** a scan of a real `node_modules` tree (about 3,000 files) must not
   get more than 25% slower than on `main`. Measure before and after.
7. Ship each task below as its own small pull request with a clear description and the
   benchmark numbers before and after.

## Tasks, in recommended order

### Task 1: Continuous integration (do this first)

Create `.github/workflows/ci.yml` that runs on `pull_request` and on `push` to `main`:

* Job `web`: Node 22, `npm ci`, `npm run lint`, `npm run build`, `npm audit --audit-level=high`.
* Job `scanner`: Python 3.8 and 3.12 matrix, `python3 skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py`.
  Make the script exit non-zero when any fixture fails (check `main()`; it already returns 1
  when not all clean, so confirm this covers fixture failures).
* Job `browser-bench`: run the TypeScript benchmark headlessly. Add a script
  `scripts/run-browser-bench.ts` that imports `runClientBenchmark` from
  `src/lib/scannerBenchmark.ts`, prints the summary, and exits 1 when
  `passedCases !== totalCases`. Add `tsx` as a dev dependency and an npm script
  `"bench:web": "tsx scripts/run-browser-bench.ts"`.
* Job `parity`: see Task 2.

Acceptance: a deliberately broken fixture makes CI fail. Revert it afterwards.

### Task 2: Committed tests and an automated parity check

1. Add `skills/slop-ui-ai-auditor/tests/test_cross_file.py` (standard library `unittest`,
   so no new dependency). Cover one case per import style, each with a safe twin:
   ES named, namespace (`* as`), aliased, default, anonymous `export default`, barrel
   `export *` and `export { a as b } from`, `@/` alias, `.js` specifier resolving to `.ts`,
   CommonJS destructured `require`, whole-module `require`, `module.exports = function`,
   `exports.name =`, a helper returning request input, a two hop chain, Python `from x import`,
   relative import, `from pkg import mod as m`, `import pkg.mod`, `import pkg.mod as M`, and
   an `__init__.py` re-export. Safe twins: constant argument, unused parameter, sanitized
   argument, a same-named function in a different module, an npm package import.
2. Add `tests/parity/cases.json` that holds these cases as `{ name, files: {path: content} }`.
3. Add `scripts/parity.ts` (run by `tsx`) and `skills/slop-ui-ai-auditor/tests/parity_dump.py`.
   Each prints a sorted list of `file:line:ruleId` per case. The CI `parity` job diffs the two
   outputs and fails on any difference.
4. Also run both engines on every fixture in both benchmark suites and fail on any difference
   in `(file, line, ruleId)`.

### Task 3: More taint sinks (largest security value)

Add sinks to both engines, each with must-catch and must-ignore fixtures, and run them
through the same parameter and cross-file machinery that already exists:

| New rule id | JS/TS sinks | Python sinks | Safe forms to ignore |
| :--- | :--- | :--- | :--- |
| `sql-injection-user-input` | `db.query(`, `pool.query(`, `connection.execute(`, `knex.raw(`, `sequelize.query(`, `prisma.$queryRawUnsafe(`, `$executeRawUnsafe(` with string building | `cursor.execute(`, `conn.execute(`, `engine.execute(`, `text(` with f-string, `%` or `.format` | parameter arrays (`query(sql, [id])`), tagged `sql\`...\`` and `Prisma.sql`, `cursor.execute(sql, (id,))` |
| `xss-user-input` | `res.send(` / `res.write(` with HTML string building, `element.innerHTML =`, `outerHTML =`, `document.write(`, `insertAdjacentHTML(`, `dangerouslySetInnerHTML={{ __html: ... }}` | `HttpResponse(` / `make_response(` with HTML building, `Markup(`, `mark_safe(` | `res.json(`, `textContent =`, values passed through `escape`, `DOMPurify.sanitize`, `html.escape`, `bleach.clean` |
| `template-injection-user-input` | `ejs.render(`, `pug.render(`, `Handlebars.compile(` on request text | `render_template_string(`, `Template(...).render`, `jinja2.Environment().from_string(` | template files loaded by name with data passed as context |
| `code-eval-user-input` | `eval(`, `new Function(`, `vm.runInNewContext(`, `setTimeout(` with a string | `eval(`, `exec(`, `compile(` | `JSON.parse`, `ast.literal_eval` |
| `nosql-injection-user-input` | `find(`, `findOne(`, `updateOne(`, `deleteMany(` with the whole request object or `$where` | `collection.find(`, `find_one(` with a request dict | explicit field picks such as `{ email: String(req.body.email) }` |
| `header-injection-user-input` | `res.setHeader(` / `res.set(` with a name or value from request input, except `Access-Control-Allow-Origin` (already covered) | `response.headers[...] =` | constant names with values validated by a regex |

Extend `SANITIZER_RE` in both engines with the sanitizers listed in the last column. Update the
`SKILL.md` paragraph that lists what tracking covers.

### Task 4: More taint sources (framework coverage)

Add sources, each with fixtures:

* **Next.js App Router:** `request.nextUrl.searchParams.get(`, `await request.json()`,
  `await request.formData()`, `params` and `searchParams` props of route handlers and page
  components (`export async function GET(request, { params })`).
* **Express extras:** `req.get(`, `req.header(`, `req.ip` (lower severity), `req.originalUrl`, `req.url`.
* **Koa:** `ctx.request.body`, `ctx.query`, `ctx.params` (verify the current regex).
* **NestJS:** method parameters decorated with `@Query()`, `@Param()`, `@Body()`,
  `@Headers()`, `@Req()`: treat the decorated parameter as tainted from the start of the method.
* **FastAPI:** route function parameters (`@app.get(...)` / `@router.post(...)` decorated
  functions): treat every non `Depends(...)` parameter as tainted, plus `request.query_params`
  (already present) and `await request.json()`.
* **Django:** `request.GET`, `request.POST` (present), `request.body`, `request.META`, and
  URL kwargs of view functions.
* **Python AWS Lambda:** `event["queryStringParameters"]`, `event["body"]`, `event.get("body")`.

Implementation note: decorator and parameter based sources need a seed step in the function
summary pass, where `summarize()` marks these parameters with root `None` (real request input)
instead of a parameter index.

### Task 5: Close the known tracking gaps

1. **Statement splitting.** Split each code line on top-level `;` (respecting brackets and the
   blanked strings from `_blank_non_code` / `blankNonCode`) before assignment tracking, so
   one-line arrow bodies and minified-style code are tracked. Keep line numbers correct.
2. **Class instances across files.** Record `export class X { method(...) {...} }` methods as
   functions keyed `X.method`. Resolve `new X().method(`, `const svc = new X(); svc.method(`,
   and constructor-injected fields (`constructor(private svc: X)` then `this.svc.method(`)
   through imports. Python: `svc = X()` then `svc.method(`, and `self.svc = X()`.
3. **tsconfig paths.** Read `tsconfig.json` / `jsconfig.json` (`compilerOptions.baseUrl` and
   `paths`, tolerating comments and trailing commas) and use them in `_resolve_js_spec` /
   `resolveJsSpec`. Also resolve workspace packages from root `package.json` `workspaces`
   (`import { x } from '@acme/utils'` to `packages/utils/src/index.ts`).
4. **Callbacks and middleware.** Track request input passed into callbacks
   (`items.map((u) => fetch(u))` where `items` is tainted) and values stored on
   `req.locals` / `res.locals` by middleware in another file.

### Task 6: Better output and integrations

1. **SARIF 2.1.0 output:** add `--format sarif` to `scan_slop.py`. Map severity to `level`
   (Critical and High to `error`, Medium to `warning`, Low to `note`). Put the taint path into
   `codeFlows` (source location, each helper hop, sink location). Validate the output against
   the official SARIF schema in a test. Add a sample GitHub Action step to the README that
   uploads it with `github/codeql-action/upload-sarif`.
2. **Structured trace in JSON:** add a `trace` array to each taint finding in `--format json`
   (`[{file, line, role: "source" | "call" | "return" | "sink", label}]`) instead of encoding
   the path only in the message text. Keep the message text as it is for markdown output.
3. **Workbench UI:** in the multi-file scan view, show the trace as a clickable list of
   steps that opens each file at the right line. Follow the existing Tailwind patterns in
   `src/components/`.
4. **Baseline file:** `--baseline .slop-baseline.json` suppresses findings recorded in the
   baseline (keyed by rule, file and a hash of the trimmed snippet, not the line number), and
   `--write-baseline` creates it. That lets teams adopt `--fail-on high` in CI without fixing
   every old lead first.
5. **Inline suppression:** honor `// slop-ignore: <rule-id> <reason>` and
   `# slop-ignore: <rule-id> <reason>` on the sink line or the line above. Require a reason,
   and list suppressions in the report summary.

### Task 7: Speed for watch mode and large repositories

1. In `--watch` mode, cache per-module parse results (imports, functions, blanked code) by
   file `mtime` and size. On change, recompute only the changed modules and re-run summaries
   for functions in modules that import them (the reverse import graph already exists as
   `importers`).
2. Add `--jobs N` to run the per-file line rules in a `concurrent.futures.ProcessPoolExecutor`
   (standard library), keeping the taint pass single-process.
3. Add a throughput case with 3,000 files and a 50-module import graph to
   `run_throughput_benchmark` and report it.

### Task 8: Keep the two engines from drifting (optional, larger refactor)

Move rule and sink definitions (rule id, severity, category, message, remediation, regex
source and flags, `first_arg_only`, `until_eol`, `require`, `skip_if`) into one file,
`skills/slop-ui-ai-auditor/rules/rules.json`. The Python scanner loads it at startup (still
standard library only). The TypeScript side imports it through Vite's JSON import. Use only
regex features both engines support (no possessive quantifiers, no Python-only `(?P<name>)`
groups; check lookbehind support). Then the parity test from Task 2 only has to cover the
engine logic, not the rule tables.

## Definition of done for every task

* All existing and new fixtures pass in both benchmarks, with 0 false positives.
* The parity job reports no differences.
* `npm run lint`, `npm run build` and `npm audit` are clean.
* The node_modules performance budget holds (show the numbers in the PR).
* `SKILL.md`, `README.md`, and the fixture counts in `src/components/BenchmarkView.tsx` and
  `src/lib/skillBundle.ts` are updated.
* No em dashes or en dashes were added anywhere (`git diff | grep -cP "\x{2014}|\x{2013}"` prints 0).
