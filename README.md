# slop-ui-ai-auditor

[![Release](https://img.shields.io/github/v/release/rauell1/Slop-UI-AI-Auditor-Skill)](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/releases/latest)
[![CI](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/actions/workflows/ci.yml/badge.svg)](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **About:** Agent Skill, zero-dependency CLI and GitHub Action that audits AI-built apps for security holes, AI slop, SEO and UI/UX issues, with request-input taint tracking, SARIF output and baselines.
>
> **Topics:** `agent-skills` · `skill-md` · `claude-code` · `codex` · `gemini-cli` · `cursor` · `ai-coding` · `ai-slop` · `code-audit` · `security-audit` · `sast` · `taint-analysis` · `static-analysis` · `sarif` · `github-actions` · `api-security` · `ui-ux` · `seo` · `core-web-vitals` · `design-systems`

Built on the open [Agent Skills (`SKILL.md`) specification](https://agentskills.io/specification) with progressive disclosure, a Claude Code plugin marketplace manifest, agent-level trigger and audit evals, a zero-dependency Python 3 pre-scanner (with CI/CD severity gates and `.slopignore`), and a local-only React + Tailwind workbench.

> **Tip (GitHub sidebar):** GitHub does not sync the **About** description or **Topics** from committed files. Set them with the gear icon next to **About** on the repository page, or run this once (GitHub CLI, any shell):
> ```bash
> gh repo edit rauell1/Slop-UI-AI-Auditor-Skill --description "Agent Skill, zero-dependency CLI and GitHub Action that audits AI-built apps for security holes, AI slop, SEO and UI/UX issues, with request-input taint tracking, SARIF output and baselines." --homepage "https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/releases/latest" --add-topic agent-skills,skill-md,claude-code,codex,gemini-cli,cursor,ai-coding,ai-slop,code-audit,security-audit,sast,taint-analysis,static-analysis,sarif,github-actions,api-security,ui-ux,seo,core-web-vitals,design-systems
> ```

## Quick Start

1. **Install across any supported agent (`skills.sh` CLI):**
   ```bash
   npx skills add rauell1/Slop-UI-AI-Auditor-Skill
   ```
   Works with **Antigravity, Codex, GitHub Copilot, Cursor, Gemini CLI, and Claude Code** (auto-detects your agents and installs into `.agents/skills/` or each tool's native folder).
2. **Or install via Claude Code plugin marketplace:**
   ```text
   /plugin marketplace add rauell1/Slop-UI-AI-Auditor-Skill
   /plugin install slop-ui-ai-auditor@slop-ui-ai-auditor
   ```
3. **Or drop in manually:** Download `slop-ui-ai-auditor.zip` from the [latest release](https://github.com/rauell1/Slop-UI-AI-Auditor-Skill/releases/latest) and unzip it into your agent's skills folder (see [Drop-In Installation](#drop-in-installation-across-agents)).
4. **Ask your agent** to "use the slop-ui-ai-auditor skill on this repository" (full prompt in [Example Agent Prompt](#example-agent-prompt)).
5. **Or run the scanner directly:** `python3 slop-ui-ai-auditor/scripts/scan_slop.py . --fail-on high` (Python 3.8+, nothing to install).
6. **Or gate pull requests** with `uses: rauell1/Slop-UI-AI-Auditor-Skill@v1` (see [Reusable GitHub Action](#reusable-github-action)).

## What It Covers (and What It Does Not)

The AI review workflow in `SKILL.md` and the `references/` playbooks work on any repository, because the agent reads the code itself. The deterministic scanner is narrower:

| Area | Coverage |
| --- | --- |
| **JavaScript / TypeScript** (Node, Express, Koa, Fastify, Next.js, NestJS, React) | Full: line rules plus request-input taint across variables, functions, files, `.then` callbacks, `router.param`, class fields and object spread |
| **Python** (Flask, Django, FastAPI) | Full: AST rules plus the same taint engine |
| **Vue and Svelte single-file components** | `<script>` blocks get full JS taint, templates get the XSS sink check |
| **HTML, CSS, Markdown, config files** | SEO, viewport, placeholder copy, secrets, wildcard CORS and other line rules |
| **Go, PHP, Ruby, Java, Kotlin** | Line rules plus same-function request-input taint into SQL, command, file path, redirect, SSRF and XSS sinks |
| **C#, Rust** | Generic line rules only (secrets, TODO stubs, placeholder copy) |

Known limits: the taint engine is pattern and line based rather than a full parser. Taint in Go, PHP, Ruby, Java and Kotlin stays inside one function, so input passed to a helper in another function or file is not followed. Findings in test, fixture and example folders are lowered to low severity unless you pass `--include-tests`. Large Python monorepos such as Django take close to a minute to scan. How accurate is it? On the OWASP Benchmark, labeled test suites the rules were never tuned on, the security rules average a score of 24 out of 100 on Python (ahead of Bandit and the free Semgrep rules) but only 4 on Java (far behind Semgrep). Read [docs/ACCURACY.md](docs/ACCURACY.md) before relying on it as a security scanner: it is a fast first pass, not a replacement for one. Large reports group low-impact quality findings (TODOs, silent excepts, missing meta tags) to a few examples per rule; pass `--all-findings` to list them all. See [docs/RULES.md](docs/RULES.md) for every rule.

---

## Why This Exists

AI coding tools move fast, but repeated prompts often leave behind dead duplicate files, no-op handlers, unvalidated LLM calls, exposed secrets, weak API routes, and cookie-cutter UI layouts that ignore the product's actual industry.

`slop-ui-ai-auditor` solves all four problems in one repeatable workflow:

1. **Adapts to the repository and its industry first:** Auto-detects stack, package manager, verification/audit commands, and reads `README.md`, routes, and CSS tokens to identify the business domain (e.g., Healthcare & Hospitals, Marketing/SaaS, Energy/Climate, E-Commerce/FinTech/Hospitality, Education/Government/DevTools).
2. **Preserves real brand identity:** Keeps existing logos and brand colors if present (harmonizing them into clean WCAG AA 60-30-10 tokens), and synthesizes a domain-native palette only when none exists.
3. **Hardens every vulnerable path:** Audits authentication, resource ownership (IDOR), SQL/NoSQL/command injection, XSS, CSRF, path traversal, SSRF, secrets, CORS, security headers, rate limits, AI prompt safety/cost caps, and native lockfile dependency audits.
4. **Verifies before reporting:** Re-runs typecheck, lint, lockfile audits, tests, and production builds after edits, reporting an explicit **Verified vs. Unverified** matrix.

---

## Multi-File Skill Package (`skills/slop-ui-ai-auditor/`)

```text
skills/slop-ui-ai-auditor/
├── SKILL.md                                # Core 5-phase workflow & agentskills.io frontmatter entrypoint
├── LICENSE.txt                             # Self-contained MIT license for marketplace & ZIP distribution
├── references/
│   ├── security-and-api-audit.md           # Auth, injection/XSS/CSRF, CORS/rate limits, AI safety & deps
│   ├── domain-design-blueprints.md         # README-first discovery, brand preservation & 5 industry sets
│   ├── ui-ux-audit.md                      # 21st-century design craft, layout, async states & WCAG AA
│   ├── performance-and-seo-audit.md        # Core Web Vitals (LCP/CLS/INP), assets, fonts & SEO metadata
│   └── ai-and-slop-audit.md                # Dead/duplicate fixes, no-ops, async timeouts & schema contracts
├── rules/
│   └── rules.json                          # Single source of truth for line rules and JS/Python taint sinks
├── scripts/
│   ├── scan_slop.py                        # Zero-dep Python 3.8+ AST, multi-line & cross-file taint pre-scanner (SARIF/baseline/watch/jobs)
│   ├── benchmark_scanner.py                # Automated Precision/Recall/F1 suite (205 fixtures) + 3,000-file graph throughput benchmark
│   └── verify_runtime.mjs                  # Zero-dep Node 18+ HTTP header, SEO, TTFB & optional Playwright verifier
└── evals/
    ├── trigger-evals.json                  # 20 balanced should-trigger / should-not-trigger agent prompts
    ├── evals.json                          # 4 end-to-end audit grading tasks with verifiable expectations
    └── fixtures/                           # Self-contained sample files for agent audit evaluation
```

---

## Interactive Workbench Features

- **Skill Package Explorer:** Browse all 11 bundled skill files (including `rules/rules.json` and `LICENSE.txt`) in rendered Markdown preview or line-numbered raw source, copy individual files, or export the complete `slop-ui-ai-auditor.zip` bundle in one click.
- **Domain Blueprints & README Auto-Detector:** Paste or upload a project's `README.md` to automatically detect the matching industry blueprint, extract existing CSS brand colors, inspect typography/palette/UX structures, and send presets straight to the Prompt Builder.
- **4-Domain Interactive Audit Checklist:** Searchable, filterable checklists parsed directly from the reference playbooks (`Security & APIs`, `21st-C UI/UX`, `Performance & SEO`, `AI & Slop`) with local progress persistence and Markdown sign-off export.
- **Real-Time Security, SEO & Slop Scanner:** Audit single snippets, connect a local project folder with **Live Folder Watch** (auto-re-scans whenever you save files in your editor), or paste any **public GitHub repository URL** to scan live metadata (including missing GitHub About/Topics checks), inspect clickable cross-file taint traces (`source` -> `call` -> `return` -> `sink`) with jump-to-line viewing, review inline `slop-ignore` suppressions, auto-detect industry/brand tokens, and export `.md` or `.json` reports. Scanning runs in a Web Worker with per-batch progress and a Cancel button, so a 3,000-file folder never freezes the page. The findings panel exports **JSON**, **SARIF 2.1.0** and a **baseline** in exactly the formats `scan_slop.py` writes (checked in CI by `scripts/export-parity.ts`), and **Load baseline** hides findings already listed in a CLI or browser baseline file.
- **Benchmarks & Eval Suite:** Run live Precision, Recall, F1 (194 browser fixtures / 205 Python fixtures), and synthetic throughput benchmarks in the browser or via CLI (`benchmark_scanner.py`), and verify live web apps with `verify_runtime.mjs`.
- **Prompt Builder & GitHub Actions CI Generator:** Generate tailored prompts for any stack/domain and copy ready-to-use GitHub Actions PR workflows (`--fail-on high|critical`, SARIF upload) plus `.slopignore` configs.
- **Light & Dark Theme Support:** Built-in appearance switcher with full contrast parity across every view.

---

## Drop-In Installation Across Agents

Run `npx skills add rauell1/Slop-UI-AI-Auditor-Skill`, or copy `skills/slop-ui-ai-auditor/` (or unzip the downloaded bundle) into your repository or global skills directory. Committing to `.agents/skills/slop-ui-ai-auditor/` works across Antigravity, Codex, GitHub Copilot, and Cursor at once:

| Agent / Ecosystem | Project-Local Path | Global User Path |
| :--- | :--- | :--- |
| **Open Standard (Repo-Shared)** | `.agents/skills/slop-ui-ai-auditor/` | `~/.agents/skills/slop-ui-ai-auditor/` |
| **Google Antigravity & Gemini CLI** | `.agents/skills/slop-ui-ai-auditor/` (or `.gemini/skills/`, `.agent/skills/`) | `~/.gemini/skills/slop-ui-ai-auditor/` |
| **OpenAI Codex CLI** | `.agents/skills/slop-ui-ai-auditor/` | `~/.codex/skills/slop-ui-ai-auditor/` |
| **GitHub Copilot (VS Code / CLI)** | `.github/skills/slop-ui-ai-auditor/` (or `.agents/skills/`) | `~/.copilot/skills/slop-ui-ai-auditor/` |
| **Claude Code** | `.claude/skills/slop-ui-ai-auditor/` (or `/plugin marketplace add`) | `~/.claude/skills/slop-ui-ai-auditor/` |
| **Cursor** | `.cursor/skills/slop-ui-ai-auditor/` (or `.agents/skills/`) | `~/.cursor/skills/slop-ui-ai-auditor/` |

---

## Running the Deterministic Pre-Scanner CLI

Requires Python 3.8+ (zero external `pip` packages):

```bash
# Local Markdown pre-scan (auto-detects stack, README domain, CSS brand colors & leads)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py /path/to/repo --format markdown

# Structured JSON output (includes structured taint trace arrays and suppressions)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py /path/to/repo --format json

# SARIF 2.1.0 output with codeFlows for GitHub Code Scanning
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --format sarif --output results.sarif

# Baseline workflow (record existing findings, then fail only on newly introduced leads)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --write-baseline .slop-baseline.json
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --baseline .slop-baseline.json --fail-on high

# CI/CD Pull Request gate with multi-process scanning (honors .slopignore and inline slop-ignore)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --format markdown --fail-on high --jobs 4 --exclude 'tests/fixtures/*'

# Pull request mode: report only findings in files changed since a git ref
# (taint analysis still reads the whole repository, so a new call into an unchanged helper is reported)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --changed-since origin/main --fail-on high

# Keep full severity for findings in tests and examples
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --include-tests

# List every finding instead of grouping low-impact rules that fire more than 25 times
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --all-findings

# Real-time watch mode (incremental per-file & reverse-importer cache with +new / -resolved deltas)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --watch --interval 2

# Automated Precision / Recall / F1 suite (205 fixtures) & 3,000-file import graph benchmark
python3 skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py --scale-files 500

# Live runtime verification (HTTP security headers, SEO, TTFB, optional Playwright overflow)
node skills/slop-ui-ai-auditor/scripts/verify_runtime.mjs http://localhost:3000
```

Every rule is documented in [docs/RULES.md](docs/RULES.md), and changes are listed in [CHANGELOG.md](CHANGELOG.md).
Pushing a version tag such as `v1.3.0` that matches `scan_slop.py --version` publishes a GitHub Release with the skill ZIP attached. The same workflow then moves the floating `v1` tag to that commit, so `@v1` users get the update automatically.

### Reusable GitHub Action

Other repositories can run the scanner with one step. The action sets up Python, scans, uploads SARIF to code scanning and then applies the severity gate. On `pull_request` events it reports only findings in changed files (the base SHA is used by default).

```yaml
name: Slop audit
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rauell1/Slop-UI-AI-Auditor-Skill@v1
        with:
          path: .
          fail-on: high
          # baseline: .slop-baseline.json
          # changed-since: origin/main
          upload-sarif: 'true'
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder to scan |
| `fail-on` | `high` | Fail when a finding meets or exceeds this severity (`none`, `critical`, `high`, `medium`, `low`) |
| `baseline` | none | Baseline JSON from `--write-baseline`; its findings are not reported |
| `changed-since` | pull request base SHA | Only report findings in files changed since this ref; `none` reports findings in every file |
| `all-findings` | `false` | Report every finding instead of grouping low-impact rules that fire more than 25 times (the gate counts them all either way) |
| `upload-sarif` | `true` | Upload `slop.sarif` to code scanning (needs `security-events: write`) |

The action also outputs `sarif-file` and `exit-code`. `.github/workflows/self-test.yml` runs it against `tests/action-fixture/` on every pull request.

### GitHub Code Scanning (SARIF Upload)

Upload `scan_slop.py` findings directly to the GitHub Security tab with taint `codeFlows`:

```yaml
- name: Run slop-ui-ai-auditor SARIF scan
  run: python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --format sarif --output slop-results.sarif --fail-on high
- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: slop-results.sarif
```

---

## Example Agent Prompt

> Use the `slop-ui-ai-auditor` skill on this repository. Discover the stack, repo rules (`AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`README.md`), and real verification + lockfile audit commands first. Read `README.md` and existing CSS tokens to identify the project's industry (preserving real brand assets if present). Run `scripts/scan_slop.py` for deterministic leads, then load the relevant `references/` playbooks to harden security/API boundaries, eliminate AI slop, improve Performance & SEO, and upgrade weak UI into a cohesive 21st-century design system. Re-run typecheck, lint, dependency audit, tests, and build, and report what changed with a Verified vs. Unverified matrix.

---

## Local Workbench Development

```bash
# Install dependencies
npm install

# Run development server on port 3000
npm run dev

# Typecheck
npm run lint

# Production build
npm run build

# Scanner accuracy and throughput benchmark (Python: 205 fixtures)
npm run bench

# Browser scanner benchmark (TypeScript: 194 fixtures)
npm run bench:web

# Shared rules.json sync check (verifies V8 regex compilation and TS/Python rule parity)
npx tsx scripts/check-rules-sync.ts

# After editing rules/rules.json, refresh the built-in copy inside scan_slop.py
python3 scripts/embed_rules.py

# Python unit tests (taint, rules sync, SARIF, baselines, inline ignore, watch cache, --jobs, --changed-since, --version, agentskills.io spec & eval schemas)
python3 -m unittest discover -s skills/slop-ui-ai-auditor/tests -v

# Browser exports (JSON, SARIF, baseline) must equal the CLI output for every fixture
npx tsx scripts/export-parity.ts

# Regenerate docs/RULES.md (every rule with severity, examples and fix) after changing rules.json or fixtures
python3 scripts/generate_rules_doc.py

# Build the release ZIP (same files as the workbench "Download Skill" button)
python3 scripts/build_skill_zip.py

# Real-world corpus: findings per rule on pinned NodeGoat, DVNA, Express and Flask commits
python3 scripts/update_corpus_snapshot.py --check
# ...and after an intended change in results, refresh tests/corpus/expected.json
python3 scripts/update_corpus_snapshot.py
```

`scan_slop.py` reads `rules/rules.json` from the skill folder. If you copy the script on its own, it
also looks for `rules/rules.json` or `rules.json` beside it, and otherwise uses a built-in copy of the
rules (it prints a note on stderr, and JSON reports show `"rules_source": "embedded"`). Set
`SLOP_RULES_JSON=/path/to/rules.json` to use a custom rules file. A rules file that exists but
cannot be read stops the scan with a clear message rather than being skipped. The unit tests and CI
fail if the built-in copy differs from `rules/rules.json`; run `python3 scripts/embed_rules.py` to refresh it.

## License

MIT License. See [LICENSE](LICENSE) (or [skills/slop-ui-ai-auditor/LICENSE.txt](skills/slop-ui-ai-auditor/LICENSE.txt) inside the standalone skill package).
