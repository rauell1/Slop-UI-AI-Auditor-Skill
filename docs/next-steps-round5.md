# Round 5 handover prompt (for Antigravity)

Open the repository folder in Antigravity, start an agent session, and paste everything below the line. It is self contained: the agent does not need this conversation.

---

You are working in the GitHub repository rauell1/Slop-UI-AI-Auditor-Skill, starting from branch main at release v1.2.0 (commit ff8c4b0 or later). Create a new branch named `round5` from main, do all work there, push it, and open a pull request against main. Do not push to main and do not create tags.

## What the project is

Two halves that must always give the same results:

1. **The Agent Skill** in `skills/slop-ui-ai-auditor/`:
   - `rules/rules.json` is the single source of truth for line rules, JavaScript and Python taint sinks, and the `lang_taint` section for Go, PHP, Ruby and Java/Kotlin.
   - `scripts/scan_slop.py` is the scanner: Python 3.8 or newer, standard library only, about 4,700 lines.
   - `scripts/benchmark_scanner.py` holds 195 fixtures (111 must catch, 84 must ignore).
   - `tests/` holds 26 unit tests.
2. **The React 19 + Vite 8 workbench** in `src/`:
   - `src/lib/slopScanner.ts`, `src/lib/requestTaint.ts` and `src/lib/langTaint.ts` mirror the Python scanner.
   - `src/lib/scannerBenchmark.ts` holds 184 fixtures.

On v1.2.0 every CI job is green, and both benchmarks score 100 percent precision and recall.

## Rules for every change

- **Parity.** Every detection change goes into both scan_slop.py and the TypeScript engine, with identical findings. Add each new case to `tests/parity/cases.json`. A case whose name ends in `-catch` must also be listed in the EXPECTED_RULES map in `skills/slop-ui-ai-auditor/tests/test_cross_file.py`; every other case must produce 0 findings.
- **Rules file.** After ANY edit to `skills/slop-ui-ai-auditor/rules/rules.json`, run `python3 scripts/embed_rules.py` and then `python3 scripts/generate_rules_doc.py`. CI fails if either is stale.
- **Edit rules.json by hand.** Make targeted text edits. Never load it and write it back with json.dumps, which reformats the whole file.
- **Regex must work in both engines.** Patterns run in Python `re` and in JavaScript (V8). Do not use inline flags such as `(?i)`, possessive quantifiers or atomic groups. `npx tsx scripts/check-rules-sync.ts` compiles every pattern in V8.
- **Precision first.** Every new must catch fixture needs at least one must ignore lookalike, added to BOTH benchmark suites. Fixture file names must not contain copy, old, v2, backup or final.
- **Python stays portable.** scan_slop.py stays standard library only and Python 3.8 compatible: no walrus inside comprehensions that 3.8 rejects, and no `match` statements.
- **No dash characters.** Never write the em dash (U+2014) or the en dash (U+2013) in code, docs, commits or the PR text. Use commas, colons or plain hyphens.
- **Windows.** On Windows PowerShell 5, run each command on its own line (no `&&`), and use `python` where these steps say `python3` if `python3` is not found.

## Checks to run before every commit

Run all of these from the repository root. Every one must pass.

```bash
python3 skills/slop-ui-ai-auditor/tests/parity_dump.py > parity_py.txt
```

```bash
npx tsx scripts/parity.ts > parity_ts.txt
```

Then compare `parity_py.txt` and `parity_ts.txt`: they must be identical. Delete both files afterwards and never commit them.

```bash
npx tsx scripts/export-parity.ts
```

```bash
npx tsx scripts/check-rules-sync.ts
```

```bash
python3 -m unittest discover -s skills/slop-ui-ai-auditor/tests
```

```bash
python3 scripts/generate_rules_doc.py --check
```

```bash
python3 scripts/update_corpus_snapshot.py --check
```

```bash
npm run bench
```

```bash
npm run bench:web
```

```bash
npm run lint
```

```bash
npm run build
```

The corpus check needs the pinned repositories in `.corpus/`. The script clones them itself on first run. When a task is meant to change corpus counts, run `python3 scripts/update_corpus_snapshot.py` without `--check` to rewrite `tests/corpus/expected.json`, and explain every changed count in the PR.

## Task 1: make large Python repositories scan faster

### Problem

A scan of django/django at commit `56b3b1bf02099ec86c6a4ef7ed17dd674689cedd` takes about 63 seconds on 4 cores (7,007 files, 893 findings with `--max-findings 100000`). A profile shows about 60 percent of the time goes to building function summaries for every function in the repository before any of them is needed: `summarize()` is called 77,845 times.

### Where the code is

- **Python:** `analyze_repository_taint()` in `skills/slop-ui-ai-auditor/scripts/scan_slop.py`.
  - The inner function `summarize(key)` is near line 3511.
  - Right after it, `all_keys`, the `callers` map and a worklist loop compute a summary for every function and requeue the callers of any function whose summary changed (a fixed point with a budget of `20 * len(worklist) + 50`).
  - The final pass only runs `run()` on modules that hold a request source or call a function whose summary has `returns_source`.
- **TypeScript:** the same structure in `src/lib/requestTaint.ts`: `summarize` near line 2224, then `allKeys`, `callers` and the worklist loop near line 2280.

### What to build

1. Compute summaries on demand. When `run()` meets a call to a function whose summary it needs, compute and memoize that summary, with a recursion guard so that a cycle uses the current partial summary instead of recursing forever.
2. Only analyze functions reachable from a module that has a request source, or a function that itself reads a request source. Skip functions no tainted path can reach.
3. Keep the watch mode cache working: summaries stored in `cache.summaries` for unchanged modules must still be reused. `skills/slop-ui-ai-auditor/tests/test_cache_and_jobs.py` covers this.
4. Make the same change in requestTaint.ts so the two engines stay in parity.

### Done when

- The Django scan at the commit above takes under 25 seconds on the same kind of machine, measured with:

  ```bash
  python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py <path to django> --format json --max-findings 100000 --output dj.json
  ```

- The findings are exactly the same as before. Sort the findings as `rule_id|file|line` strings, one per line, joined with a newline, and take the SHA-256. Its first 16 hex characters must be `9b35371f6c593e93`. The count must stay 893, of which 25 are Critical, 215 High, 288 Medium and 365 Low.
- Parity, export parity, the corpus counts and both benchmarks are unchanged.
- Smaller scans do not get slower. Run `npm run bench` before and after the change and compare the files per second it reports: it must not drop by more than 10 percent.

## Task 2: follow request input across functions in Go, PHP, Ruby, Java and Kotlin

### Problem

`analyze_lang_taint()` in scan_slop.py (near line 702) and `analyzeLangTaint()` in `src/lib/langTaint.ts` only track request input inside one function. Each language's `scope` pattern in `lang_taint` resets the tainted names at every new function.

The pinned govwa corpus repository shows the gap. In `vulnerability/sqli/sqli.go`, `sqli1Handler` does:

```go
uid := util.GetCookie(r,"Uid")
p := NewProfile()
err := p.UnsafeQueryGetData(uid)
```

In `vulnerability/sqli/function.go`, `UnsafeQueryGetData(uid string)` builds SQL with `fmt.Sprintf(... u.id=%s`, uid)` and passes it to `DB.Query(getProfileSql)` on line 41. `util/cookie.go` defines `GetCookie(r *http.Request, name string)`, which returns `cookie.Value` from `r.Cookie(name)`. The scanner misses this SQL injection today.

### What to build

1. **Function declarations.** Add a `func_decl` pattern per language to `lang_taint` in rules.json. It captures the function name in group 1 and the parameter list in group 2:
   - Go: `func Name(` and methods such as `func (p *Profile) Name(`;
   - PHP: `function name(`;
   - Ruby: `def name(` or `def name` without parentheses;
   - Java: method declarations;
   - Kotlin: `fun name(`.

   Also add a small parameter parser per language. Go writes `name type`, PHP `$name`, Ruby `name`, Java `Type name`, and Kotlin `name: Type`.
2. **Two summaries per function**, mirroring the JavaScript and Python engine:
   - which parameter indexes reach a sink, with the rule id and sink line;
   - whether the function returns request input. That happens either when it reads a source and returns it, or when a parameter that holds the request object (Go `*http.Request`, Java `HttpServletRequest`) flows into a source call such as `r.Cookie(` and the result is returned.
3. **Call sites.** When a tainted value is passed as argument N to a known function, report the sink inside that function, at the sink line in its own file. Add a trace that goes from the source, to the call site, to the sink. Calls to look for:
   - plain calls `Name(`;
   - package calls `pkg.Name(`;
   - method calls `obj.Name(`, matched by method name.
4. **Scope.** Resolve functions across files in the same directory, which is the same package in Go and usually the same namespace in PHP. Also resolve Go package calls such as `util.GetCookie(`, using the import path's last element against the directory name. Do not try full type resolution: matching by name is enough, but skip a match when two functions in scope share the name.
5. **Go source.** Add `r.Cookie(` and `req.Cookie(` to the Go `sources` pattern. It is missing today.
6. **Both engines.** Build the same logic in langTaint.ts, with parity cases for each language.

### Done when

- govwa reports `sql-injection-user-input` in `vulnerability/sqli/function.go` for the `DB.Query(getProfileSql)` call (or the `fmt.Sprintf` line, as long as both engines agree). It reports nothing for `SafeQueryGetData`, which uses a prepared statement. Update `tests/corpus/expected.json` and explain the new counts in the PR.
- For each of Go, PHP, Ruby, Java and Kotlin there is:
  - a must catch fixture where a handler passes request input to a helper with a sink;
  - a must ignore twin where the helper uses a parameterized query or the handler sanitizes the value first.

  Add them to both benchmark suites and to tests/parity/cases.json.
- A helper that receives a constant, or a value that went through a sanitizer from that language's `sanitizers` pattern, does not fire.
- All checks pass.

## Task 3: fix advice in each language's own terms

### Problem

`_build_lang_taint()` in scan_slop.py (near line 586) and the matching code in langTaint.ts copy each finding's `message` and `remediation` from the first JavaScript taint sink with the same rule id. A Go SQL finding therefore says "use parameterized queries or Prisma.sql", and a PHP shell finding says "use `execFile`/`spawn`".

### What to build

1. In rules.json, give each `lang_taint` language an optional `messages` object keyed by rule id. Each entry holds a `message` (keep the `{via}` placeholder) and a `remediation`. When an entry exists, it wins over the JavaScript text.
2. Use it in both engines. Python findings carry only `message`; the workbench also shows `remediation`.
3. Fill in at least these, in plain words:

| Language | Rule | Advice to give |
| --- | --- | --- |
| Go | sql-injection-user-input | Use `db.Query` or `db.Exec` with `?` or `$1` placeholders instead of `fmt.Sprintf` |
| Go | shell-command-interpolation | Call `exec.Command` with a fixed program and separate arguments, never `sh -c` with request input |
| Go | path-traversal-user-input | Clean the path with `filepath.Clean`, join it to a base directory, and check the result still starts with that base |
| Go | xss-user-input | Render with `html/template`, which escapes by default, instead of writing request input with `fmt.Fprintf` |
| PHP | sql-injection-user-input | Use PDO prepared statements with bound parameters |
| PHP | shell-command-interpolation | Avoid `shell_exec` and `system`; if a command is required, wrap each argument in `escapeshellarg` |
| PHP | xss-user-input | Escape output with `htmlspecialchars($value, ENT_QUOTES, 'UTF-8')` |
| Ruby | sql-injection-user-input | Use ActiveRecord placeholders such as `where("id = ?", id)` or hash conditions |
| Ruby | shell-command-interpolation | Use `system` or `Open3` with separate arguments instead of backticks or string interpolation |
| Java and Kotlin | sql-injection-user-input | Use `PreparedStatement` with `?` parameters |
| Java and Kotlin | shell-command-interpolation | Use `ProcessBuilder` with a list of arguments and an allowlist of commands |

   Also cover the remaining rule ids each language uses (open redirect, SSRF, path traversal, code eval) in the same style.
4. `scripts/check-rules-sync.ts` must check that every `messages` key is a rule id that the language's sinks actually use.
5. Regenerate docs/RULES.md so it lists the per-language advice.

### Done when

- A Go SQL fixture's finding message mentions placeholders and no longer mentions Prisma.
- The export parity script shows the same message and remediation in both engines.
- All checks pass.

## Finishing

1. Add a `## [Unreleased]` section to CHANGELOG.md with Added, Changed and Fixed entries for all three tasks, including the new Django scan time.
2. In README.md:
   - update the "What It Covers" table: Go, PHP, Ruby, Java and Kotlin now track input across functions and files in the same package;
   - update the "Known limits" paragraph;
   - update the fixture counts in README.md, `src/lib/skillBundle.ts` and `src/components/BenchmarkView.tsx`. skillBundle.ts also stores line counts for rules.json, scan_slop.py and benchmark_scanner.py: refresh those.
3. Add `docs/next-steps-round6.md` listing anything you could not finish, with the reason and the exact file and function to change.
4. Push the `round5` branch, and open a pull request against main. Its description lists each task, the before and after Django timing, the fingerprint check result, every corpus count that changed and why, and the output of every check above.
