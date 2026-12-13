---
name: slop-ui-ai-auditor
description: >
  Project-agnostic codebase auditor, security hardener, performance and SEO
  reviewer, and README-first UI/UX upgrader across any stack (web, APIs,
  workers, mobile, or AI pipelines). Use when asked to audit or review an
  existing repository, remove AI slop or dead/broken fixes, harden APIs, auth,
  injection, XSS, CSRF, SSRF, secrets, CORS, rate limits, dependencies, or AI
  safety, improve Core Web Vitals or SEO, or redesign a weak UI into an
  industry-authentic design system with verified root-cause fixes. Do not use
  for greenfield feature builds from scratch, conceptual security Q&A without
  a codebase, pure copywriting, or unrelated file-format conversions.
license: MIT
compatibility: >
  Requires Python 3.8+ (standard library only) for deterministic pre-scan;
  optional Node.js 18+ and Playwright for live runtime header, SEO, and
  viewport overflow checks.
metadata:
  author: rauell1
  version: "1.3.0"
  repository: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill
  homepage: https://github.com/rauell1/Slop-UI-AI-Auditor-Skill
---

# Slop, Security & Domain-Adaptive UI/UX Auditor

Audit any repository end to end, close real security and API vulnerabilities,
eliminate AI slop and half-wired fixes, read the project's `README.md` and brand
tokens to actively upgrade weak interfaces into industry-authentic 21st-century
design systems, check Core Web Vitals and SEO, and verify every change against
the project's real toolchain.

## Non-Negotiable Principles

1. **Adapt to the repository and its business domain first.** Never assume a
   single tech stack or force one generic UI template onto every project. Read
   manifests, `README.md`, routes, and copy to understand both the engineering
   stack AND the real industry (e.g. hospital, marketing agency, energy
   platform, storefront, fintech, dev tool) before designing or editing.
2. **Respect repository rules & existing brand identity.** Honor `AGENTS.md`,
   `CLAUDE.md`, `GEMINI.md`, `CONTRIBUTING.md`, and `README.md`. When redesigning
   UI, preserve existing logos and brand colors if present (harmonizing them
   into clean 60-30-10 tokens); only synthesize a new domain-native palette when
   no real brand system exists.
3. **Progressive disclosure.** Run the deterministic pre-scan first, then load
   only the reference playbooks relevant to the target repository:
   - `references/ai-and-slop-audit.md`: dead/duplicate fixes, async boundaries,
     and AI/LLM reliability.
   - `references/security-and-api-audit.md`: APIs, auth, database queries,
     uploads, external fetches, AI endpoints, and deployment configs.
   - `references/ui-ux-audit.md` + `references/domain-design-blueprints.md`:
     whenever web, desktop, or mobile UI exists.
   - `references/performance-and-seo-audit.md`: Core Web Vitals, asset/bundle
     hygiene, and SEO metadata on public web apps and sites.
4. **Fix root causes cleanly.** Never paper over issues with duplicate files,
   empty `catch {}` blocks, `as any` casts, wildcard CORS, or CSS `!important`
   overrides. Trace all callers and tests when changing shared contracts.
5. **Evidence over speculation.** Cite exact file paths, lines/symbols, observed
   risks, and concrete fixes. Never claim a check passed without running it.

---

## Phase 1: Project, Domain & Attack-Surface Discovery

Before auditing deeply or editing files, produce a concise **Discovery & Domain
Brief**.

### 1.1 Map Structure & Ignore Noise
Walk the repository while skipping generated, vendored, and cache directories
(plus any patterns listed in `.slopignore`):
`node_modules`, `.git`, `dist`, `build`, `out`, `.next`, `.nuxt`, `.svelte-kit`,
`.wrangler`, `.turbo`, `.vercel`, `coverage`, `venv`, `.venv`, `__pycache__`,
`.pytest_cache`, `target`, `Pods`, `.gradle`, `vendor`.

### 1.2 Read README, Project Rules, Manifests & Entry Points
Inspect whichever exist at the root or workspace packages:
- **Product & domain context:** `README.md`, product docs, `index.html` title/
  meta, primary route labels, and existing logos/CSS brand tokens. Record the
  **industry/domain**, **target audience**, **primary user journeys**, and
  **existing brand colors/assets** (if any).
- **Repo instructions & manifests:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
  `package.json`, `tsconfig.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`,
  `Makefile`, `Dockerfile`, `wrangler.toml`, `vercel.json`, `pubspec.yaml`.
- **Trust boundaries & attack surfaces:** API/RPC handlers, auth middleware,
  database queries, file upload/download paths, outbound URL fetchers, AI proxy
  routes, and webhook handlers.

### 1.3 Run Deterministic Pre-Scan (Local or CI)
When Python 3 is available, run the zero-dependency pre-scanner from this skill
folder against the target repository. It auto-detects stack, verify/audit
commands, probable industry from `README.md`, and existing CSS brand colors:

```bash
python3 <skill-dir>/scripts/scan_slop.py <repo-root> --format markdown
```

For CI Pull Request gates, pass `--fail-on high` (or `critical`), optional
`--exclude <glob>` flags (`.slopignore` at repo root is loaded automatically),
`--format sarif` for GitHub Code Scanning (`SARIF 2.1.0` with `codeFlows`),
`--baseline <path>` / `--write-baseline <path>` to suppress known findings by
`(rule_id, file, snippet hash)` even when line numbers shift,
`--changed-since <git-ref>` to report only findings in files changed since that
ref (taint analysis still reads the whole repository; exit code 2 when git or
the ref is unavailable), and `--jobs N` for multi-process scanning on large
repositories. `--version` prints the scanner version. The repository root also ships `action.yml`, a composite GitHub
Action (`uses: rauell1/Slop-UI-AI-Auditor-Skill@v1`) that wraps these flags. Inline suppressions require
a non-empty reason: `// slop-ignore: <rule-id> <reason>` (JS/TS) or
`# slop-ignore: <rule-id> <reason>` (Python).

Reports group low-impact quality rules (TODOs, silent excepts, missing meta
tags and similar) that fire more than 25 times down to 5 examples each; the
"Grouped Low-Impact Findings" section gives the full counts. Pass
`--all-findings` when you need every location. Findings in test and example
paths are lowered to Low unless `--include-tests` is passed. Treat the scanner's
security findings as leads to verify, not proof: on outside labeled suites it
finds about half of the real Python issues it has rules for, with as many false
alarms (see `docs/ACCURACY.md` in the source repository).

The scanner loads its shared line rules and taint sinks from
`rules/rules.json` (or `SLOP_RULES_JSON`; when the script is copied on its own it
falls back to a built-in copy of the same rules and says so on stderr) and runs Python stdlib AST checks, comment-stripped
multi-line JS/TS checks, and repository-wide request-input tracking across 12
sink classes: SSRF (`ssrf-user-controlled-url`), path traversal
(`path-traversal-user-input`), shell commands (`shell-command-interpolation`),
reflected CORS (`reflected-cors-origin`), open redirects
(`open-redirect-user-input`), SQL injection (`sql-injection-user-input`), XSS
(`xss-user-input`), template injection (`template-injection-user-input`),
dynamic code eval (`code-eval-user-input`), NoSQL injection
(`nosql-injection-user-input`, High on raw document filters), ORM operator
injection (`orm-operator-injection-user-input`, Medium on uncoerced
Sequelize/TypeORM/Prisma `where` objects), and response header injection
(`header-injection-user-input`: High on tainted header names and Python headers,
Medium on `Set-Cookie`/`Location` values in JS/Node, Low on other static header
values in JS/Node).

Request sources cover Express/Fastify, Koa, Next.js App Router route handlers
and page `searchParams`/`params`, NestJS parameter decorators (`@Query`,
`@Param`, `@Body`, `@Headers`, `@Req`), FastAPI route parameters, Django views,
and AWS Lambda `event` objects. Values are followed through single-line arrow
bodies, array callbacks (`.map`/`.forEach`/`.flatMap`/`.filter`), Python `for`
loops and comprehensions, `res.locals`/`req.locals` middleware handoffs,
helper-function parameters and return values, class instances
(`new Service().load(x)`, `this.service.load(x)`, `self.service.load(x)`),
and cross-file imports via ES `import`, CommonJS `require`, Python `import`,
`tsconfig.json` `paths`/`baseUrl`, and monorepo workspace packages. Each
tracked finding includes a structured `trace` (`source`, `call`, `return`,
`sink`) pointing to every hop. Values wrapped in sanitizers (such as
`basename`, `secure_filename`, `DOMPurify.sanitize`, `html.escape`, or
`bleach.clean`) or validated by regex guards are not reported. Packages inside
`node_modules` or `site-packages` are not followed.

It also detects deeper tools (`eslint`, `semgrep`, `ruff`, `playwright`,
`lighthouse`) on PATH. Pass `--watch --interval 2` for live local deltas with
incremental per-file and reverse-importer caching as you edit. Treat pre-scan
hits as **leads**: verify surrounding code before editing.

---

## Phase 2: AI Slop & Broken-Fix Hunt

Read `references/ai-and-slop-audit.md` and audit three defect classes:
1. **Half-wired or dead fixes:** Orphaned components/hooks/helpers, duplicate
   `*V2` / `*_old` / `*_copy` modules, no-op event handlers (`() => {}`), mock
   or placeholder data in live paths, and leftover `TODO`/`FIXME` stubs.
2. **Async & AI integration reliability:** Missing timeouts/`AbortController`,
   missing or unbounded retries, missing fallback/degraded modes, unvalidated
   model/API JSON responses without runtime schemas (Zod/Valibot/Pydantic),
   caller-vs-provider contract drift, and stale/deprecated model IDs.
3. **Contract & caller integrity:** Swallowed exceptions, race conditions or
   uncleaned streams/timers, weakened tests, and shared signature changes that
   silently broke other modules.

---

## Phase 3: Full-Stack Security & API Hardening

Read `references/security-and-api-audit.md` and trace every untrusted entry
point across five attack surfaces:

1. **Auth, access control & route protection:** Server-side session/token
   verification on every protected route, resource-ownership (IDOR) checks,
   server-enforced roles, safe password hashing, and no client-only auth gates.
2. **Injection, XSS, CSRF & input validation:** Parameterized SQL/ORM queries,
   NoSQL operator sanitization, zero untrusted shell/eval execution, path
   confinement, SSRF host/IP validation, safe HTML/URL rendering, CSRF/Origin
   checks on cookie mutations, and strict runtime schema validation on inputs.
3. **Secrets, CORS, security headers & rate limiting:** Private secrets kept
   strictly server-side (never `VITE_`/`NEXT_PUBLIC_` or hardcoded), no wildcard
   CORS on authenticated routes, hardened security headers, and rate/body-size
   limits on public and expensive routes.
4. **AI safety & cost governance:** Prompt-injection separation between system
   instructions and untrusted user/retrieved text, output sanitization before
   DOM/tool execution, explicit token/length/budget caps, and server-side auth
   on AI proxy endpoints.
5. **Dependencies, supply chain & deployment configs:** Run native lockfile
   audits (`bun audit`, `npm audit`, `pnpm audit`, `pip-audit`, `cargo audit`),
   verify lockfile hygiene, ensure debug/dev modes and verbose stack traces are
   disabled in production, and check container/worker least-privilege settings.

---

## Phase 4: Domain-Adaptive 21st-Century UI/UX, Performance & SEO

Whenever frontend or mobile UI exists, read `references/ui-ux-audit.md`,
`references/domain-design-blueprints.md`, and (for web apps/sites)
`references/performance-and-seo-audit.md`:

1. **Match the redesign to the project's domain:** Using the Phase 1 README &
   Domain Brief, select the matching industry blueprint (Healthcare & Hospitals,
   Marketing/Agencies/SaaS, Energy/Industrial/Climate Tech,
   E-Commerce/FinTech/Hospitality, or Education/Government/Developer Tools).
   Preserve existing brand assets/colors if present; otherwise apply a cohesive
   domain-native palette and 2+1 typography pairing.
2. **Elevate visual craft & remove slop:** Enforce clear typographic hierarchy
   (`tabular-nums` for data, balanced headings), 60-30-10 color restraint,
   single-elevation surfaces (no nested cards-in-cards, static pill soup, thick
   left accent bars, or fake telemetry), and clean CSS without specificity wars.
3. **Harden responsive layouts, async states, a11y & Web Vitals:** Eliminate
   horizontal overflow (`360px` to `1440px`), enforce single-line controls, ensure
   loading/empty/error/double-submit states, verify WCAG AA contrast and
   keyboard focus, protect LCP/CLS/INP, optimize images/fonts, and verify page
   titles, descriptions, OG tags, and semantic headings.

---

## Phase 5: Prioritized Fixes & Mandatory Verification

### 5.1 Severity Rubric

| Severity | Criteria |
| :------- | :------- |
| **Critical** | Exploitable security vulnerability (secret leak, auth bypass, SQL/command injection, XSS, SSRF, path traversal), data loss, or broken runtime/build. |
| **High** | Missing API rate/input/CORS hardening, broken AI/API contract or missing timeout causing hangs, broken responsive layout blocking controls, double-submit corruption, or severe accessibility blocker. |
| **Medium** | Half-wired dead code/duplicates, missing loading/empty states, domain-mismatched or dated UI/CSS bloat, Core Web Vitals/SEO regressions, stale model configs, or vulnerable dev dependencies. |
| **Low** | Minor copy/alignment polish, small unused imports, or non-urgent refactors. |

### 5.2 Execution Rules (Audit-Only vs. Fix & Redesign Mode)
- **Audit-only requests:** Stop after delivering the Discovery & Domain Brief,
  prioritized findings table, and concrete patch/redesign plan without editing.
- **Default fix & upgrade mode:**
  1. Remediate **Critical** and **High** security, API, and runtime bugs first.
  2. Delete dead/duplicate AI slop after confirming zero live references.
  3. Apply cohesive **domain-adaptive 21st-century UI/UX, performance & SEO
     upgrades** using the project's existing styling stack (preserving real
     brand assets).
  4. Audit all callers and tests whenever a shared signature or schema changes.

### 5.3 Mandatory Post-Edit Verification
Re-run every real check discovered in Phase 1 in order:
1. Typecheck (`tsc --noEmit`, `mypy`, `pyright`, `cargo check`)
2. Lint & deep static checks (`eslint`, `ruff`, `semgrep`, `clippy`)
3. Dependency security audit (`bun audit`, `npm audit`, `pip-audit`, `cargo audit`)
4. Unit / integration tests (and `scripts/benchmark_scanner.py` when modifying skill rules)
5. Production build
6. Optional live runtime verification on running web apps (`node <skill-dir>/scripts/verify_runtime.mjs <url>`) for HTTP security headers, HTML SEO/alt/viewport, TTFB, and (when Playwright is installed) `360px`/`768px`/`1440px` horizontal overflow & console error checks.

### 5.4 Final Report Format
Deliver a concise, plain-language report with four sections:
1. **Discovery & Domain Brief:** Stack, detected industry/audience from
   `README.md`, extracted brand colors/preservation posture, attack surfaces
   mapped, and real verify commands found.
2. **Prioritized Findings (Critical -> Low):** `[Severity]`, `file:line`,
   `Root Cause`, `Fix / Upgrade Applied` (or `Recommended Fix`), and `Status`.
3. **Security, Slop, Domain UI & Perf/SEO Upgrades Applied:** Clear summary of
   hardened paths, removed slop, and domain-tailored visual/performance gains.
4. **Verification Matrix:** Exact commands executed, pass/fail outcomes, and an
   explicit **Verified vs. Unverified** breakdown.
