# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). `scan_slop.py --version`,
`package.json` and the newest release heading below always carry the same version.

## [Unreleased]

### Fixed

- False positives found by scanning nine live Next.js projects (one project's SQL leads went from
  250 to 5, and every lead left is a real dynamic identifier):
  - `.open-next` (the OpenNext Cloudflare build output) is skipped like `.next`.
  - `sql-string-interpolation` no longer reports tagged templates such as Drizzle `sql`, Prisma
    `$queryRaw` / `$executeRaw` and postgres.js `tx`, which send their values as bound parameters.
    `String.raw` and `dedent` templates are still reported.
  - `command-eval-sink` no longer reports `execSync` called with a constant string, or `eval(...)`
    method definitions in test doubles (`async eval(script, keys) {`).
  - A path confinement check (`if (!resolved.startsWith(base + path.sep)) return`) now clears the
    finding when the checked path was built from a variable or a function parameter, as in a
    `resolveWithin(base, relative)` helper, not only when built directly from request input.
  - `focus-outline-removed` accepts a focus ring within three lines (class lists split over
    several lines of `cn(...)`) and also counts `focus-within:ring`.

## [1.3.0] - 2026-12-13

### Added

- Accuracy measurement on outside test suites the rules were never tuned on: `scripts/accuracy.py`
  scores the scanner on the OWASP Benchmark for Python (1,230 labeled cases) and Java (2,740), and can
  score Bandit and Semgrep on the same cases. Results and method are in docs/ACCURACY.md. A new CI job
  fails when the counts in tests/accuracy/expected.json change.
- Noise grouping in CLI reports: a low-impact quality rule (TODOs, silent excepts, missing meta tags
  and similar) that fires more than 25 times keeps 5 examples and is summarized in a "Grouped
  Low-Impact Findings" section and in `summary.grouped`. Security rules are never grouped, and the
  `--fail-on` gate still counts every finding. `--all-findings` turns it off, `--group-threshold`
  changes the limit, and the action has an `all-findings` input. On django/django the default report
  drops from 893 to 272 findings.

### Fixed

- False positives found by reviewing scans of nestjs/nest (128 findings down to 75, with no real
  issue lost) and vercel/commerce:
  - `header-injection-user-input` only treats `.set()` as a header write on `res`, `reply`, `ctx`
    or `response`, so `Map.set()` and cache writes are no longer reported.
  - `nosql-injection-user-input` skips `someService.findOne(...)` and `this.findOne(...)`: those
    are application methods, not database drivers.
  - An empty `catch` block whose comment explains why the error is ignored is no longer reported
    as `multiline-silent-catch`.
  - `duplicate-filename` only fires when the file it seems to copy sits next to it
    (`Button-old.tsx` beside `Button.tsx`), so names such as `new-recipe.input.ts`,
    `copy-misc.ts` or versioned `api_v2.js` beside `api_v1.js` are no longer reported.
  - The web workbench now shows the same `duplicate-filename` snippet (the file name) as the CLI.
- Python file access through `codecs.open`, `io.open`, `os.open` and `pathlib.Path` with request
  input is now reported as path traversal, and `flask.redirect(...)` written with the module name is
  reported as an open redirect. Both gaps were found by the accuracy run.

## [1.2.0] - 2026-12-12

### Added

- Same-function request-input taint for Go, PHP, Ruby, Java and Kotlin, driven by a new
  `lang_taint` section in rules.json and implemented in both engines (src/lib/langTaint.ts).
  20 new fixtures, and govwa joins the pinned corpus.
- Class-based views: Django `self.request` and `self.kwargs`, and Flask `view_args`, count
  as request input. Class fields are now scoped per class instead of per file.
- `--include-tests`: findings in test, fixture and example paths are lowered to low severity
  and tagged by default; the flag keeps their full severity.
- Truncated reports state how many findings were cut, the `--max-findings` value that shows
  them all, and per-rule counts (`total_before_truncation` and `by_rule` in JSON).
- Paired safe fixtures for every rule, so docs/RULES.md has no rule without a safe twin.
- The web workbench header `.json` export now uses the CLI report format, and the workbench
  notes when most scanned files are in languages with partial coverage.

### Fixed

- False positives found in fastapi, django and nest: `.eval()` methods (mathjs.eval is still
  caught), SQLAlchemy and Django `session.delete`, unary plus casts, and SQL built only
  from quoted identifiers, numbers or placeholder lists.
- `dangerous-html` skips values passed through DOMPurify, sanitize-html or filterXSS.
- `placeholder-copy` is case sensitive, so names like `fake_init_db` no longer match.

### Changed

- The release workflow only runs for full version tags (`v1.2.3`), and after publishing it
  moves the floating major tag (`v1`) to the same commit, so `@v1` users get each release
  without a manual tag push.
- The action accepts `changed-since: none` to report findings in every file, and the
  self-test uses it so it no longer depends on the PR touching the fixture.
- README: release badge, Quick Start from the release ZIP, a language coverage table with
  known limits, and new About and topics text.
- Removed the last em and en dashes from the reference playbooks and the domain blueprint view.
- Added docs/next-steps-round4.md, a handover prompt built from scans of five public
  repositories (Next.js Commerce, gin, NestJS, FastAPI, Django).

## [1.1.0] - 2026-12-12

### Added

- **Validation guards (round 3).** An `if` that rejects a value and exits (`return`,
  `throw`, `abort()`, `raise`) now marks it as validated in both engines: host allowlists
  on the raw or parsed URL, regex tests, equality allowlists, `startsWith` confinement of
  resolved paths, and relative-only redirect checks. Guards that only log change nothing.
- **More request-input flows (round 3).** `.then()` callbacks, `this.X` and `self.X`
  fields, spread arguments, `router.param` values, and Vue and Svelte single-file
  components (`route.query`, `$route`, `useRoute()`, `$page.url` into `v-html` or
  `{@html}`).
- **Pull request mode (round 3).** `scan_slop.py --changed-since <ref>` reports only
  findings in changed files while the taint analysis still reads the whole repository.
- **Reusable GitHub Action (round 3).** `action.yml` (`uses: rauell1/Slop-UI-AI-Auditor-Skill@v1`)
  with `path`, `fail-on`, `baseline`, `changed-since` and `upload-sarif` inputs, plus a
  self-test workflow.
- **Workbench (round 3).** Scans run in a Web Worker with progress and Cancel; the
  findings panel exports JSON, SARIF and a baseline identical to the CLI and can load a
  baseline to hide known findings.
- **Quality gates (round 3).** A real-world corpus job (NodeGoat, DVNA, Express, Flask at
  pinned commits), an export parity check, `--version`, this changelog, a release
  workflow that attaches the skill ZIP, and `docs/RULES.md` generated from `rules.json`.
- **Rules file fallback** ([#6](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/6)).
  `scan_slop.py` runs when copied on its own: it finds `rules.json` beside it, honors
  `SLOP_RULES_JSON`, or falls back to a built-in copy refreshed by `scripts/embed_rules.py`.
- **Shared rules file and ORM operator injection** (52abae3). Line rules and taint sinks
  moved to `rules/rules.json`, shared by the Python and TypeScript scanners, with a new
  `orm-operator-injection-user-input` rule.
- **SARIF, inline ignores and wider benchmarks** (8beb0f3). SARIF 2.1.0 output with taint
  `codeFlows`, `slop-ignore` comments that require a reason, baselines, `--jobs`, a watch
  cache, Python and browser parity tests, and many new benchmark fixtures.
- **Build prompt for the next round** ([#5](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/5)).
- **Cross-file tracking** ([#4](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/4)).
  Request input passed to a helper in another file is followed through ES, CommonJS and
  Python imports, barrels and path aliases.
- **Cross-function tracking** ([#3](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/3)).
  Per-function summaries (parameters to sinks, parameters to return value, returns request
  input) applied at every call site, to any depth.
- **Variable tracking** ([#2](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/2)).
  A source-ordered taint pass follows request input through variables, destructuring and
  reassignment into SSRF, path, shell, CORS and redirect sinks.
- **More injection patterns** ([#1](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/pull/1)).
  SQL interpolation outside `query()`, shell, path traversal, SSRF, reflected CORS and
  debug-mode rules, a working install, and Playwright checks in `verify_runtime.mjs`.

### Fixed

- The active rules file is no longer scanned as source (d6aa847).
- Five browser finding messages and the severity of inline suppressions now match the CLI
  (found by the new export parity check).

## [1.0.0] - 2026-12-11

### Added

- First release: the `slop-ui-ai-auditor` Agent Skill (SKILL.md, four reference playbooks,
  `scan_slop.py`, `benchmark_scanner.py`, `verify_runtime.mjs`) and the React workbench.

[Unreleased]: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/compare/53d56af...v1.1.0
[1.0.0]: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/commit/53d56af
