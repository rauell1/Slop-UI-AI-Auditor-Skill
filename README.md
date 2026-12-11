# slop-ui-ai-auditor

> **About:** Reusable 7-file Agent Skill (`SKILL.md`) and local workbench to eliminate AI slop, harden full-stack APIs & security, audit Core Web Vitals/SEO, and apply README-first 21st-century UI/UX redesigns.
>
> **Topics:** `agent-skills` · `skill-md` · `ai-coding` · `code-audit` · `security-audit` · `api-security` · `ui-ux` · `design-systems` · `core-web-vitals` · `seo` · `static-analysis` · `github-actions` · `claude-code` · `codex` · `gemini-cli` · `cursor`

Built on the open `SKILL.md` standard with progressive disclosure, a zero-dependency Python 3 pre-scanner (with CI/CD severity gates and `.slopignore`), and a local-only React + Tailwind workbench.

> **Tip (GitHub sidebar):** GitHub does not auto-sync its right-hand **About** description or **Topics** from committed files. Set them in GitHub via the gear icon next to **About**, or run:
> ```bash
> gh repo edit --description "Reusable 7-file Agent Skill (SKILL.md) and local workbench to eliminate AI slop, harden full-stack APIs & security, audit Core Web Vitals/SEO, and apply README-first 21st-century UI/UX redesigns." --add-topic agent-skills,skill-md,ai-coding,code-audit,security-audit,api-security,ui-ux,design-systems,core-web-vitals,seo,static-analysis,github-actions,claude-code,codex,gemini-cli,cursor
> ```

---

## Why This Exists

AI coding tools move fast—but repeated prompts often leave behind dead duplicate files, no-op handlers, unvalidated LLM calls, exposed secrets, weak API routes, and cookie-cutter UI layouts that ignore the product's actual industry.

`slop-ui-ai-auditor` solves all four problems in one repeatable workflow:

1. **Adapts to the repository and its industry first:** Auto-detects stack, package manager, verification/audit commands, and reads `README.md`, routes, and CSS tokens to identify the business domain (e.g., Healthcare & Hospitals, Marketing/SaaS, Energy/Climate, E-Commerce/FinTech/Hospitality, Education/Government/DevTools).
2. **Preserves real brand identity:** Keeps existing logos and brand colors if present—harmonizing them into clean WCAG AA 60-30-10 tokens—and synthesizes a domain-native palette only when none exists.
3. **Hardens every vulnerable path:** Audits authentication, resource ownership (IDOR), SQL/NoSQL/command injection, XSS, CSRF, path traversal, SSRF, secrets, CORS, security headers, rate limits, AI prompt safety/cost caps, and native lockfile dependency audits.
4. **Verifies before reporting:** Re-runs typecheck, lint, lockfile audits, tests, and production builds after edits, reporting an explicit **Verified vs. Unverified** matrix.

---

## Multi-File Skill Package (`skills/slop-ui-ai-auditor/`)

```text
skills/slop-ui-ai-auditor/
├── SKILL.md                                # Core 5-phase workflow & progressive disclosure entrypoint
├── references/
│   ├── security-and-api-audit.md           # Auth, injection/XSS/CSRF, CORS/rate limits, AI safety & deps
│   ├── domain-design-blueprints.md         # README-first discovery, brand preservation & 5 industry sets
│   ├── ui-ux-audit.md                      # 21st-century design craft, layout, async states & WCAG AA
│   ├── performance-and-seo-audit.md        # Core Web Vitals (LCP/CLS/INP), assets, fonts & SEO metadata
│   └── ai-and-slop-audit.md                # Dead/duplicate fixes, no-ops, async timeouts & schema contracts
└── scripts/
    ├── scan_slop.py                        # Zero-dep Python 3.8+ AST, multi-line & cross-function request-input tracking pre-scanner (--watch/--fail-on)
    ├── benchmark_scanner.py                # Automated Precision/Recall/F1 rule test & throughput benchmark suite
    └── verify_runtime.mjs                  # Zero-dep Node 18+ HTTP header, SEO, TTFB & optional Playwright verifier
```

---

## Interactive Workbench Features

- **Skill Package Explorer:** Browse all 9 skill files in rendered Markdown preview or line-numbered raw source, copy individual files, or export the complete `slop-ui-ai-auditor.zip` bundle in one click.
- **Domain Blueprints & README Auto-Detector:** Paste or upload a project's `README.md` to automatically detect the matching industry blueprint, extract existing CSS brand colors, inspect typography/palette/UX structures, and send presets straight to the Prompt Builder.
- **4-Domain Interactive Audit Checklist:** Searchable, filterable checklists parsed directly from the reference playbooks (`Security & APIs`, `21st-C UI/UX`, `Performance & SEO`, `AI & Slop`) with local progress persistence and Markdown sign-off export.
- **Real-Time Security, SEO & Slop Scanner:** Audit single snippets, connect a local project folder with **Live Folder Watch** (auto-re-scans whenever you save files in your editor), or paste any **public GitHub repository URL** to scan live metadata (including missing GitHub About/Topics checks), auto-detect industry/brand tokens, and export `.md` or `.json` reports.
- **Benchmarks & Eval Suite:** Run live Precision, Recall, F1, and synthetic 500-file throughput benchmarks in the browser or via CLI (`benchmark_scanner.py`), and verify live web apps with `verify_runtime.mjs`.
- **Prompt Builder & GitHub Actions CI Generator:** Generate tailored prompts for any stack/domain and copy ready-to-use GitHub Actions PR workflows (`--fail-on high|critical`) plus `.slopignore` configs.
- **Light & Dark Theme Support:** Built-in appearance switcher with full contrast parity across every view.

---

## Drop-In Installation Across Agents

Copy `skills/slop-ui-ai-auditor/` (or unzip the downloaded bundle) into your repository or global skills directory:

| Agent / Ecosystem | Project-Local Path | Global User Path |
| :--- | :--- | :--- |
| **Open Standard (Repo-Shared)** | `.agents/skills/slop-ui-ai-auditor/` | `~/.agents/skills/slop-ui-ai-auditor/` |
| **Claude Code** | `.claude/skills/slop-ui-ai-auditor/` | `~/.claude/skills/slop-ui-ai-auditor/` |
| **Codex CLI** | `.agents/skills/slop-ui-ai-auditor/` | `~/.codex/skills/slop-ui-ai-auditor/` |
| **Gemini CLI / Antigravity** | `.gemini/skills/slop-ui-ai-auditor/` | `~/.gemini/skills/slop-ui-ai-auditor/` |
| **Cursor** | `.cursor/skills/slop-ui-ai-auditor/` | `~/.cursor/skills/slop-ui-ai-auditor/` |

---

## Running the Deterministic Pre-Scanner CLI

Requires Python 3.8+ (zero external `pip` packages):

```bash
# Local Markdown pre-scan (auto-detects stack, README domain, CSS brand colors & leads)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py /path/to/repo --format markdown

# Structured JSON output
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py /path/to/repo --format json

# CI/CD Pull Request gate (exits 1 if High or Critical leads exist; honors .slopignore)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --format markdown --fail-on high --exclude 'tests/fixtures/*'

# Real-time watch mode (re-scans on file save with +new / -resolved deltas)
python3 skills/slop-ui-ai-auditor/scripts/scan_slop.py . --watch --interval 2

# Automated Precision / Recall / F1 rule test suite & 500-file throughput benchmark
python3 skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py --scale-files 500

# Live runtime verification (HTTP security headers, SEO, TTFB, optional Playwright overflow)
node skills/slop-ui-ai-auditor/scripts/verify_runtime.mjs http://localhost:3000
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

# Scanner accuracy and throughput benchmark (Python)
npm run bench
```
