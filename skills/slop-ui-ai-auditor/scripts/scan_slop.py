#!/usr/bin/env python3
"""
Deterministic repository discovery, README domain & CSS brand detection,
security/API vulnerability, AI-slop, performance/SEO, and UI/UX pre-scanner
for the `slop-ui-ai-auditor` Agent Skill.

Zero third-party dependencies (Python 3.8+ standard library only).

Usage:
    python3 scan_slop.py [repo_root]
        [--format markdown|json]
        [--fail-on none|critical|high|medium|low]
        [--exclude <glob>]...
        [--watch] [--interval 2.0]
        [--max-findings 250]
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import shutil
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Set, Tuple

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".wrangler",
    ".turbo",
    ".vercel",
    ".cache",
    "coverage",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "target",
    "vendor",
    "Pods",
    ".gradle",
    ".idea",
    ".vscode",
}

TEXT_EXTENSIONS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".java",
    ".kt",
    ".swift",
    ".dart",
    ".vue",
    ".svelte",
    ".astro",
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".html",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
    ".sql",
}

STYLE_EXTENSIONS = {".css", ".scss", ".sass", ".less"}
UI_EXTENSIONS = {".tsx", ".jsx", ".vue", ".svelte", ".astro", ".html", ".dart", ".swift", ".kt"}
CODE_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".rb", ".php"}
MAX_FILE_BYTES = 512 * 1024  # Skip huge minified/generated files

RULE_FILES = [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CONTRIBUTING.md",
    "README.md",
    ".cursorrules",
]

DUPLICATE_NAME_RE = re.compile(
    r"(?:^|[._-])(v2|v3|old|bak|backup|copy|legacy|temp|tmp|new|unused)(?:[._-]|$)",
    re.IGNORECASE,
)

DOMAIN_KEYWORDS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "healthcare-hospitals": (
        "Healthcare & Hospitals",
        (
            "hospital",
            "clinic",
            "patient",
            "doctor",
            "physician",
            "telehealth",
            "appointment",
            "triage",
            "medical",
            "healthcare",
            "pharmacy",
            "hipaa",
            "diagnosis",
            "radiology",
            "cardiology",
            "urgent care",
            "ehr",
        ),
    ),
    "marketing-agencies-saas": (
        "Marketing, Agencies & SaaS",
        (
            "agency",
            "marketing",
            "case study",
            "case studies",
            "saas",
            "pricing tier",
            "book a demo",
            "lead generation",
            "conversion",
            "crm",
            "workspace",
            "campaign",
            "branding",
            "b2b",
            "analytics dashboard",
        ),
    ),
    "energy-industrial-climate": (
        "Energy, Industrial & Climate Tech",
        (
            "energy",
            "solar",
            "wind",
            "grid",
            "substation",
            "megawatt",
            "kwh",
            "mwh",
            "battery",
            "climate",
            "carbon",
            "emissions",
            "utility",
            "manufacturing",
            "industrial",
            "telemetry",
            "ev charging",
        ),
    ),
    "ecommerce-fintech-hospitality": (
        "E-Commerce, FinTech & Hospitality",
        (
            "ecommerce",
            "e-commerce",
            "checkout",
            "shopping cart",
            "storefront",
            "catalog",
            "sku",
            "fintech",
            "banking",
            "ledger",
            "payments",
            "invoice",
            "hotel",
            "hospitality",
            "reservation",
            "booking",
            "restaurant",
        ),
    ),
    "education-gov-devtools": (
        "Education, Government & Developer Tools",
        (
            "university",
            "school",
            "course",
            "curriculum",
            "student",
            "learning",
            "edtech",
            "government",
            "civic",
            "public service",
            "developer",
            "sdk",
            "cli",
            "documentation",
            "api reference",
            "agent skill",
            "linter",
            "auditor",
        ),
    ),
}

HEX_COLOR_RE = re.compile(r"#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


@dataclass
class Finding:
    severity: str
    category: str
    rule_id: str
    file: str
    line: int
    message: str
    snippet: str


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    severity: str
    category: str
    message: str
    pattern: Pattern[str]
    extensions: Optional[Tuple[str, ...]] = None


# Structural SQL statement start: requires a column list / table name so English prose
# such as "Select a file from the list" or "select from the menu" does not match.
SQL_STATEMENT = (
    r"(?:SELECT\s+(?:DISTINCT\s+)?(?:\*|[\w.*()]+(?:\s+AS\s+\w+)?(?:\s*,\s*[\w.*()]+(?:\s+AS\s+\w+)?)*)\s+FROM\s"
    r"|INSERT\s+INTO\s|UPDATE\s+[\w.]+\s+SET\s|DELETE\s+FROM\s)"
)

LINE_RULES: List[PatternRule] = [
    # --- Security & API Vulnerabilities ---
    PatternRule(
        rule_id="secret-literal",
        severity="Critical",
        category="Security & API",
        message="Possible hardcoded API key or provider secret literal",
        pattern=re.compile(
            r"""(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16})"""
        ),
    ),
    PatternRule(
        rule_id="client-secret-env",
        severity="Critical",
        category="Security & API",
        message="Secret-like environment variable exposed with client-public prefix",
        pattern=re.compile(
            r"""\b(?:VITE|NEXT_PUBLIC|PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|SERVICE_ROLE)\b"""
        ),
    ),
    PatternRule(
        rule_id="sql-string-interpolation",
        severity="Critical",
        category="Security & API",
        message="Possible SQL query string interpolation/concatenation; use parameterized queries",
        pattern=re.compile(
            r"""(?:\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{"""
            r"""|(["'])\s*""" + SQL_STATEMENT + r"""(?:(?!\1).)*\1\s*\+(?!\s*["'`])"""
            r"""|`[^`]*\b""" + SQL_STATEMENT + r"""[^`]*\$\{)""",
            re.IGNORECASE,
        ),
        # Python SQL injection is covered by the AST rule `ast-py-sql-injection`.
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"),
    ),
    PatternRule(
        rule_id="shell-command-interpolation",
        severity="Critical",
        category="Security & API",
        message="Shell command built from interpolated or concatenated input; use `execFile`/`spawn` with an argv array",
        pattern=re.compile(
            r"""(?:(?<![.\w$])|\b(?:child_process|childProcess|cp)\.)exec\s*\(\s*"""
            r"""(?:`[^`]*\$\{|(["'])(?:(?!\1).)*\1\s*\+|[A-Za-z_$][\w$.]*\s*\+)"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"),
    ),
    PatternRule(
        rule_id="path-traversal-user-input",
        severity="Critical",
        category="Security & API",
        message="Filesystem path built from request input; resolve and confine it to an allowed base directory",
        pattern=re.compile(
            r"""\b(?:sendFile|download|readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|"""
            r"""appendFile|appendFileSync|unlink|unlinkSync|rmSync|open|send_file|FileResponse|path\.join|path\.resolve|os\.path\.join)"""
            r"""\s*\((?![^\n]*\b(?:root\s*:|basename\s*\(|secure_filename\s*\())[^\n]*\b(?:req|request)\.(?:query|params|body|args|form|values|files)\b"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"),
    ),
    PatternRule(
        rule_id="ssrf-user-controlled-url",
        severity="Critical",
        category="Security & API",
        message="Outbound request URL taken directly from request input (SSRF); validate scheme and host against an allowlist",
        pattern=re.compile(
            r"""\b(?:fetch|(?:got|needle|request|axios|superagent)(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request)|"""
            r"""requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|urlopen)"""
            r"""\s*\(\s*(?:`\$\{\s*)?(?:req|request)\.(?:query|params|body|args|form|values|json)\b"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"),
    ),
    PatternRule(
        rule_id="reflected-cors-origin",
        severity="High",
        category="Security & API",
        message="CORS reflects any request Origin (often with credentials); check the Origin against an explicit allowlist",
        pattern=re.compile(
            r"""(?:Access-Control-Allow-Origin["'`]\]?\s*[,:=]\s*(?:req|request)\.(?:headers|header|get)\b[^\n]*origin"""
            r"""|\borigin\s*:\s*\(?\s*\w+\s*,\s*(\w+)\s*\)?\s*=>\s*\1\s*\(\s*null\s*,\s*(?:true|\w+)\s*\)"""
            r"""|\bCORS\s*\(\s*\w+\s*,(?![^\n]*\b(?:origins|resources)\s*=)[^\n]*supports_credentials\s*=\s*True)""",
            re.IGNORECASE,
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"),
    ),
    PatternRule(
        rule_id="command-eval-sink",
        severity="Critical",
        category="Security & API",
        message="Dynamic eval or shell execution sink detected; verify zero untrusted input reaches it",
        pattern=re.compile(
            r"""(?:\beval\s*\(|\bnew\s+Function\s*\(|\bexecSync\s*\(|\bchild_process\b[^\n]*\bexec\s*\(|\bos\.system\s*\(|shell\s*=\s*True\b)"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"),
    ),
    PatternRule(
        rule_id="hardcoded-auth-secret-fallback",
        severity="Critical",
        category="Security & API",
        message="Weak hardcoded fallback for JWT/session signing secret",
        pattern=re.compile(
            r"""(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|COOKIE_SECRET)\s*(?:\|\||\?\?)\s*["'`][^"'`]+["'`]"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"),
    ),
    PatternRule(
        rule_id="wildcard-cors",
        severity="High",
        category="Security & API",
        message="Wildcard CORS policy detected; verify authenticated endpoints use an explicit origin allowlist",
        pattern=re.compile(
            r"""(?:Access-Control-Allow-Origin["'`]?\s*[,:]\s*["'`]\*["'`]|\bcors\s*\(\s*\)|\borigin\s*:\s*(?:["'`]\*["'`]|true\b))"""
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".toml", ".json"),
    ),
    PatternRule(
        rule_id="dangerous-html",
        severity="High",
        category="Security & API",
        message="Raw HTML injection sink found; verify strict sanitization (especially for AI/user content)",
        pattern=re.compile(r"""(?:dangerouslySetInnerHTML|v-html\s*=|{@html\b|innerHTML\s*=|document\.write\s*\()"""),
    ),
    PatternRule(
        rule_id="unsafe-js-url",
        severity="High",
        category="Security & API",
        message="Possible `javascript:` URI scheme detected; validate dynamic links to prevent XSS",
        pattern=re.compile(r"""(?:href|src)\s*=\s*["'`]\s*javascript:""", re.IGNORECASE),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".html"),
    ),
    PatternRule(
        rule_id="localstorage-token",
        severity="High",
        category="Security & API",
        message="Auth/session token stored in browser storage (`localStorage`/`sessionStorage`); vulnerable to XSS exfiltration",
        pattern=re.compile(
            r"""\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`][^"'`]*(?:token|jwt|auth|session)[^"'`]*["'`]""",
            re.IGNORECASE,
        ),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte"),
    ),
    PatternRule(
        rule_id="tls-verification-disabled",
        severity="High",
        category="Security & API",
        message="TLS certificate verification disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0` or `verify=False`)",
        pattern=re.compile(r"""(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["'`]?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)"""),
    ),
    # --- AI Integration & Broken Fixes ---
    PatternRule(
        rule_id="empty-catch",
        severity="High",
        category="Broken Fix",
        message="Empty catch/except block may silently swallow runtime or API failures",
        pattern=re.compile(r"""(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b)"""),
    ),
    PatternRule(
        rule_id="stale-model-id",
        severity="Medium",
        category="AI Integration",
        message="Potentially stale or deprecated LLM model identifier",
        pattern=re.compile(
            r"""["'`](?:gpt-3\.5-turbo[^"'`]*|text-davinci-[^"'`]*|gemini-1\.0-[^"'`]*|gemini-pro|claude-2(?:\.\d)?|claude-instant-[^"'`]*)["'`]"""
        ),
    ),
    PatternRule(
        rule_id="noop-handler",
        severity="High",
        category="AI Slop",
        message="No-op UI event handler detected (possible dead click or half-wired fix)",
        pattern=re.compile(
            r"""\bon[A-Z][A-Za-z]+\s*=\s*\{\s*(?:\(\s*[^)]*\s*\)\s*=>\s*(?:\{\s*\}|null|undefined)|function\s*\([^)]*\)\s*\{\s*\})\s*\}"""
        ),
        extensions=(".tsx", ".jsx", ".ts", ".js", ".vue", ".svelte"),
    ),
    PatternRule(
        rule_id="type-escape-hatch",
        severity="Medium",
        category="Broken Fix",
        message="Type safety escape hatch (`as any`, `@ts-ignore`, `# type: ignore`) may hide contract drift",
        pattern=re.compile(r"""(?:\bas\s+any\b|@ts-ignore\b|@ts-nocheck\b|#\s*type:\s*ignore\b)"""),
        extensions=(".ts", ".tsx", ".py"),
    ),
    PatternRule(
        rule_id="todo-stub",
        severity="Medium",
        category="AI Slop",
        message="Leftover TODO/FIXME/HACK or unimplemented stub marker",
        pattern=re.compile(
            r"""(?:\b(?:TODO|FIXME|HACK|XXX)\b|NotImplementedError|not\s+implemented\s+yet)""",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="placeholder-copy",
        severity="Medium",
        category="AI Slop",
        message="Placeholder or mock artifact detected; verify it is not wired into production UI/logic",
        pattern=re.compile(
            r"""(?:\blorem\s+ipsum\b|\bcoming\s+soon\b|\b(?:MOCK|DUMMY|FAKE)_[A-Z0-9_]+\b|placeholder\.com|via\.placeholder\.com)""",
            re.IGNORECASE,
        ),
    ),
    # --- UI/UX, Accessibility & Performance/SEO ---
    PatternRule(
        rule_id="focus-outline-removed",
        severity="High",
        category="UI/UX & A11y",
        message="Focus outline removed without obvious `:focus-visible` or `focus:ring` replacement on same line",
        pattern=re.compile(r"""\boutline-none\b(?![^\n]*(?:focus-visible|focus:ring))"""),
        extensions=(".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss"),
    ),
    PatternRule(
        rule_id="browser-alert-dialog",
        severity="Medium",
        category="UI/UX & A11y",
        message="Blocking browser alert/confirm/prompt call; prefer accessible in-app dialogs/toasts",
        pattern=re.compile(r"""\bwindow\.(?:alert|confirm|prompt)\s*\("""),
        extensions=(".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte"),
    ),
    PatternRule(
        rule_id="img-missing-alt",
        severity="Medium",
        category="Performance & SEO",
        message="`<img>` tag appears to be missing an `alt` attribute (impacts accessibility & SEO)",
        pattern=re.compile(r"""<img\b(?![^>]*\balt\s*=)[^>]*>""", re.IGNORECASE),
        extensions=(".tsx", ".jsx", ".vue", ".svelte", ".html", ".astro"),
    ),
    PatternRule(
        rule_id="render-blocking-script",
        severity="Medium",
        category="Performance & SEO",
        message="External `<script src=...>` without `defer`, `async`, or `type=\"module\"` may block rendering (LCP)",
        pattern=re.compile(
            r"""<script\b(?=[^>]*\bsrc\s*=)(?![^>]*(?:\bdefer\b|\basync\b|type\s*=\s*["']module["']))[^>]*>""",
            re.IGNORECASE,
        ),
        extensions=(".html", ".astro"),
    ),
]


def load_ignore_patterns(root: Path, cli_excludes: List[str]) -> List[str]:
    patterns: List[str] = list(cli_excludes)
    ignore_file = root / ".slopignore"
    if ignore_file.exists():
        try:
            for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
        except OSError:
            pass
    return patterns


def is_excluded(rel_posix: str, patterns: List[str]) -> bool:
    for pat in patterns:
        norm = pat.strip().rstrip("/")
        if not norm:
            continue
        if fnmatch.fnmatch(rel_posix, norm) or fnmatch.fnmatch(rel_posix, f"*/{norm}"):
            return True
        if rel_posix == norm or rel_posix.startswith(f"{norm}/"):
            return True
    return False


def iter_repo_files(root: Path, ignore_patterns: List[str]) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in IGNORED_DIRS or d.startswith(".git"):
                continue
            cand = d if rel_dir == "." else f"{rel_dir}/{d}"
            if not is_excluded(cand, ignore_patterns):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            if not is_excluded(rel, ignore_patterns):
                yield full


def is_non_neutral_brand_hex(hex_str: str) -> bool:
    clean = hex_str.lstrip("#")
    if len(clean) == 3:
        clean = "".join(ch * 2 for ch in clean)
    if len(clean) != 6:
        return False
    r, g, b = int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16)
    spread = max(r, g, b) - min(r, g, b)
    # Require noticeable chroma so white/black/slate grays aren't mistaken for brand accents
    return spread >= 28


def normalize_hex(hex_str: str) -> str:
    clean = hex_str.lstrip("#")
    if len(clean) == 3:
        clean = "".join(ch * 2 for ch in clean)
    return f"#{clean.upper()}"


def detect_domain_profile(root: Path, sample_paths: List[str]) -> Dict[str, object]:
    corpus_parts: List[str] = []
    sources_used: List[str] = []

    for candidate in ("README.md", "readme.md", "index.html", "metadata.json", "package.json"):
        p = root / candidate
        if p.exists():
            try:
                corpus_parts.append(p.read_text(encoding="utf-8", errors="ignore")[:32000])
                sources_used.append(candidate)
            except OSError:
                pass

    corpus_parts.append(" ".join(sample_paths[:120]))
    corpus = "\n".join(corpus_parts).lower()

    best_id = "auto"
    best_name = "General / Undetermined"
    best_hits: List[str] = []

    for domain_id, (label, keywords) in DOMAIN_KEYWORDS.items():
        hits = [kw for kw in keywords if re.search(rf"\b{re.escape(kw)}\b", corpus)]
        if len(hits) > len(best_hits):
            best_id = domain_id
            best_name = label
            best_hits = hits

    return {
        "domain_id": best_id,
        "domain_name": best_name,
        "matched_cues": best_hits[:8],
        "sources": sources_used,
    }


def detect_project_metadata(root: Path) -> Dict[str, object]:
    rules_found = [f for f in RULE_FILES if (root / f).exists()]
    package_managers: List[str] = []
    stacks: List[str] = []
    verify_commands: Dict[str, str] = {}

    if (root / "pnpm-lock.yaml").exists():
        package_managers.append("pnpm")
        verify_commands["audit"] = "pnpm audit"
    elif (root / "yarn.lock").exists():
        package_managers.append("yarn")
        verify_commands["audit"] = "yarn npm audit"
    elif (root / "bun.lockb").exists() or (root / "bun.lock").exists():
        package_managers.append("bun")
        verify_commands["audit"] = "bun audit"
    elif (root / "package-lock.json").exists():
        package_managers.append("npm")
        verify_commands["audit"] = "npm audit"
    elif (root / "package.json").exists():
        package_managers.append("npm")

    pkg_path = root / "package.json"
    if pkg_path.exists():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="ignore"))
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            scripts = pkg.get("scripts", {})
            pm = package_managers[0] if package_managers else "npm"
            run_prefix = f"{pm} run" if pm in {"npm", "bun"} else pm

            for key in ("typecheck", "check", "lint", "test", "build"):
                if key in scripts:
                    verify_commands[key] = f"{run_prefix} {key}"

            stack_hints = {
                "react": "React",
                "next": "Next.js",
                "vue": "Vue",
                "svelte": "Svelte",
                "vite": "Vite",
                "tailwindcss": "Tailwind CSS",
                "express": "Express",
                "hono": "Hono",
                "fastify": "Fastify",
                "@google/genai": "Google GenAI SDK",
                "openai": "OpenAI SDK",
                "@anthropic-ai/sdk": "Anthropic SDK",
                "ai": "Vercel AI SDK",
                "react-native": "React Native",
                "expo": "Expo",
            }
            for dep, label in stack_hints.items():
                if dep in deps:
                    stacks.append(label)
        except json.JSONDecodeError:
            pass

    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        stacks.append("Python")
        if (root / "uv.lock").exists():
            package_managers.append("uv")
        elif (root / "poetry.lock").exists():
            package_managers.append("poetry")
        else:
            package_managers.append("pip")
        if (root / "pytest.ini").exists() or (root / "tests").exists():
            verify_commands.setdefault("test", "pytest")
        verify_commands.setdefault("audit", "pip-audit")

    if (root / "Cargo.toml").exists():
        stacks.append("Rust")
        package_managers.append("cargo")
        verify_commands.setdefault("typecheck", "cargo check")
        verify_commands.setdefault("test", "cargo test")
        verify_commands.setdefault("build", "cargo build")
        verify_commands.setdefault("audit", "cargo audit")

    if (root / "go.mod").exists():
        stacks.append("Go")
        package_managers.append("go")
        verify_commands.setdefault("test", "go test ./...")
        verify_commands.setdefault("build", "go build ./...")
        verify_commands.setdefault("audit", "govulncheck ./...")

    if (root / "wrangler.toml").exists() or (root / "wrangler.jsonc").exists():
        stacks.append("Cloudflare Workers")

    if (root / "pubspec.yaml").exists():
        stacks.append("Flutter / Dart")

    available_deep_tools: List[str] = []
    for tool_name in ("eslint", "semgrep", "ruff", "playwright", "lighthouse"):
        if shutil.which(tool_name):
            available_deep_tools.append(tool_name)

    return {
        "root": str(root.resolve()),
        "rule_files": rules_found,
        "package_managers": sorted(set(package_managers)),
        "detected_stacks": sorted(set(stacks)),
        "verify_commands": verify_commands,
        "available_deep_tools": sorted(set(available_deep_tools)),
    }


def _strip_js_comments(source: str) -> str:
    """Replace JS/TS comments with spaces while preserving line numbers."""
    def _blank_match(match: re.Match[str]) -> str:
        text = match.group(0)
        return "".join("\n" if ch == "\n" else " " for ch in text)

    return re.sub(r"/\*[\s\S]*?\*/|(?<![:\\])//[^\n]*", _blank_match, source)


PY_SQL_TEXT_RE = re.compile(r"\b" + SQL_STATEMENT, re.IGNORECASE)


def _ast_literal_text(node: ast.AST) -> str:
    """Concatenate the constant string parts of an f-string / BinOp / .format() expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    if isinstance(node, ast.BinOp):
        return _ast_literal_text(node.left) + " " + _ast_literal_text(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _ast_literal_text(node.func.value)
    return ""


def analyze_python_ast(rel: str, content: str, lines: List[str]) -> List[Finding]:
    """Run stdlib AST checks on Python modules (ignores comments and string literals)."""
    hits: List[Finding] = []
    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError:
        return hits

    seen: Set[Tuple[str, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            is_empty_body = all(
                isinstance(stmt, ast.Pass)
                or (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and stmt.value.value is Ellipsis
                )
                for stmt in node.body
            )
            if is_empty_body:
                line_no = getattr(node, "lineno", 1)
                snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else "except:"
                hits.append(
                    Finding(
                        severity="High",
                        category="AI Slop",
                        rule_id="ast-py-silent-except",
                        file=rel,
                        line=line_no,
                        message="Python AST: silent except block (`pass` / `...`) swallows errors; log or re-raise explicitly",
                        snippet=snippet,
                    )
                )
        elif isinstance(node, ast.Call):
            line_no = getattr(node, "lineno", 1)
            snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
            func = node.func

            if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
                hits.append(
                    Finding(
                        severity="Critical",
                        category="Security & API",
                        rule_id="ast-py-unsafe-eval-exec",
                        file=rel,
                        line=line_no,
                        message=f"Python AST: dynamic `{func.id}()` call risks arbitrary code execution",
                        snippet=snippet,
                    )
                )
            elif isinstance(func, ast.Attribute):
                attr = func.attr
                owner = func.value.id if isinstance(func.value, ast.Name) else ""

                if owner == "pickle" and attr in {"load", "loads"}:
                    hits.append(
                        Finding(
                            severity="Critical",
                            category="Security & API",
                            rule_id="ast-py-unsafe-pickle",
                            file=rel,
                            line=line_no,
                            message=f"Python AST: `pickle.{attr}()` on untrusted bytes allows remote code execution",
                            snippet=snippet,
                        )
                    )
                elif owner == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader"
                        and isinstance(kw.value, (ast.Name, ast.Attribute))
                        and "Safe" in (kw.value.id if isinstance(kw.value, ast.Name) else kw.value.attr)
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        hits.append(
                            Finding(
                                severity="Critical",
                                category="Security & API",
                                rule_id="ast-py-unsafe-yaml",
                                file=rel,
                                line=line_no,
                                message="Python AST: `yaml.load()` without SafeLoader; use `yaml.safe_load()` instead",
                                snippet=snippet,
                            )
                        )
                elif owner == "subprocess" and attr in {"run", "Popen", "call", "check_call", "check_output"}:
                    shell_true = any(
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    )
                    if shell_true:
                        hits.append(
                            Finding(
                                severity="Critical",
                                category="Security & API",
                                rule_id="ast-py-subprocess-shell",
                                file=rel,
                                line=line_no,
                                message=f"Python AST: `subprocess.{attr}(..., shell=True)` risks command injection; pass argv list",
                                snippet=snippet,
                            )
                        )
        # SQL text built via f-string, `+`, `%` or `.format()` (multi-line aware)
        sql_node = None
        if isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in node.values):
            sql_node = node
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, (ast.Add, ast.Mod))
            and not all(isinstance(n, ast.Constant) for n in ast.walk(node) if not isinstance(n, (ast.BinOp, ast.operator)))
        ):
            sql_node = node
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
        ):
            sql_node = node
        if sql_node is not None:
            literal = _ast_literal_text(sql_node)
            if literal and PY_SQL_TEXT_RE.search(literal):
                line_no = getattr(sql_node, "lineno", 1)
                key = ("ast-py-sql-injection", line_no)
                if key not in seen:
                    seen.add(key)
                    hits.append(
                        Finding(
                            severity="Critical",
                            category="Security & API",
                            rule_id="ast-py-sql-injection",
                            file=rel,
                            line=line_no,
                            message="Python AST: SQL built with f-string/`+`/`%`/`.format()`; pass parameters to `execute(sql, params)`",
                            snippet=lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else "",
                        )
                    )

        # Debug mode enabled: `app.run(debug=True)` or Django `DEBUG = True` in settings.py
        debug_line = 0
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
            and any(
                kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
        ):
            debug_line = getattr(node, "lineno", 1)
        elif (
            isinstance(node, ast.Assign)
            and Path(rel).name == "settings.py"
            and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets)
            and isinstance(node.value, ast.Constant)
            and node.value.value is True
        ):
            debug_line = getattr(node, "lineno", 1)
        if debug_line:
            hits.append(
                Finding(
                    severity="High",
                    category="Security & API",
                    rule_id="ast-py-debug-mode",
                    file=rel,
                    line=debug_line,
                    message="Python AST: debug mode hard-enabled; exposes stack traces (and the Werkzeug console) in production",
                    snippet=lines[debug_line - 1].strip()[:120] if 1 <= debug_line <= len(lines) else "",
                )
            )
    return hits


MULTILINE_SILENT_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\n\s*\}")
MULTILINE_NOOP_HANDLER_RE = re.compile(
    r"\bon[A-Z][A-Za-z]+\s*=\s*\{\s*\([^)]*\)\s*=>\s*\{\s*\n\s*\}\s*\}"
)


def analyze_js_ts_multiline(rel: str, content: str, lines: List[str]) -> List[Finding]:
    """Detect multi-line silent catches and no-op handlers after stripping comments."""
    hits: List[Finding] = []
    cleaned = _strip_js_comments(content)

    for match in MULTILINE_SILENT_CATCH_RE.finditer(cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else "catch { }"
        hits.append(
            Finding(
                severity="High",
                category="AI Slop",
                rule_id="multiline-silent-catch",
                file=rel,
                line=line_no,
                message="Multi-line empty `catch` block silently swallows failures; log, recover, or rethrow",
                snippet=snippet,
            )
        )

    for match in MULTILINE_NOOP_HANDLER_RE.finditer(cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else "onClick={() => { }}"
        hits.append(
            Finding(
                severity="Medium",
                category="AI Slop",
                rule_id="multiline-noop-handler",
                file=rel,
                line=line_no,
                message="Multi-line no-op JSX event handler; wire real behavior or remove dead control",
                snippet=snippet,
            )
        )

    return hits


# ---------------------------------------------------------------------------
# Request-input variable tracking (lightweight, per-file, flow-ordered taint)
# ---------------------------------------------------------------------------
# Finds variables assigned from request input (`req.query`, `request.args`, ...),
# follows them through further assignments, and reports when one reaches a risky
# call (outbound URL, filesystem path, shell, CORS header, redirect). Direct use
# of request input in those calls is reported too, so the line rules and this
# pass agree; duplicates on the same line are dropped by the caller.

TAINT_JS_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

REQUEST_SOURCE_RE = re.compile(
    r"(?<![\w$.])(?:req|request|ctx(?:\.request)?)\s*\.\s*"
    r"(?:query|params|body|headers|cookies|args|form|values|json|files|data|GET|POST|FILES|COOKIES|"
    r"get_json|query_params|path_params)\b"
    r"|(?<![\w$.])event\.(?:body|queryStringParameters|pathParameters)\b"
    r"|\bsearchParams\.get\s*\("
)

SANITIZER_RE = re.compile(
    r"(?<![\w$])(?:path\.basename|os\.path\.basename|secure_filename|parseInt|parseFloat|Number|int|float|bool|"
    r"encodeURIComponent|quote|shlex\.quote|uuid\.UUID|is[A-Z_]\w*|validate\w*|sanitize\w*|allow\w*|ALLOW\w*|"
    r"\w*[sS]chema\.(?:safe)?[pP]arse|[\w$.]+\.(?:has|includes))\s*\("
)

JS_DECL_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])(.*)$")
JS_DESTRUCT_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+?)?=(?![=>])(.*)$")
JS_REASSIGN_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*\+?=(?![=>])(.*)$")
PY_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::[^=]+)?\+?=(?!=)(.*)$")
PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+\w+")


@dataclass(frozen=True)
class TaintSink:
    rule_id: str
    severity: str
    category: str
    message: str
    pattern: Pattern[str]
    first_arg_only: bool = True
    until_eol: bool = False
    require: Optional[Pattern[str]] = None
    skip_if: Optional[Pattern[str]] = None
    skip_if_raw: Optional[Pattern[str]] = None  # checked against the original (unblanked) argument text


# Redirects to a fixed same-site path ("/user/" + id) or a url_for(...) target are not open redirects.
SAME_SITE_REDIRECT_RE = re.compile(r"""^\s*(?:(?:f|F)?["'`]/(?![/\\])|url_for\s*\(|reverse\s*\()""")


JS_TAINT_SINKS: List[TaintSink] = [
    TaintSink(
        "ssrf-user-controlled-url", "Critical", "Security & API",
        "Outbound request URL comes from request input{via} (SSRF); validate scheme and host against an allowlist",
        re.compile(r"(?<![\w$.])(?:fetch|(?:got|needle|request|axios|superagent)(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request))\s*\("),
    ),
    TaintSink(
        "path-traversal-user-input", "Critical", "Security & API",
        "Filesystem path comes from request input{via}; resolve and confine it to an allowed base directory",
        re.compile(r"(?<![\w$])(?:(?:res|reply)\.(?:sendFile|download)|(?:fs\.(?:promises\.)?|fsp\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync)|path\.(?:join|resolve))\s*\("),
        first_arg_only=False,
        skip_if=re.compile(r"\broot\s*:"),
    ),
    TaintSink(
        "shell-command-interpolation", "Critical", "Security & API",
        "Shell command comes from request input{via}; use `execFile`/`spawn` with an argv array",
        re.compile(r"(?:(?<![\w$.])|\b(?:child_process|childProcess|cp)\.)exec(?:Sync)?\s*\("),
    ),
    TaintSink(
        "reflected-cors-origin", "High", "Security & API",
        "CORS header echoes the request Origin{via}; check it against an explicit allowlist first",
        re.compile(r"\.(?:setHeader|header|set)\s*\(\s*[\"'`]Access-Control-Allow-Origin[\"'`]\s*,", re.IGNORECASE),
    ),
    TaintSink(
        "open-redirect-user-input", "Medium", "Security & API",
        "Redirect target comes from request input{via} (open redirect); allow only relative paths or known hosts",
        re.compile(r"(?<![\w$])(?:res|reply|ctx)\.redirect\s*\("),
        first_arg_only=False,
        skip_if_raw=SAME_SITE_REDIRECT_RE,
    ),
]

PY_TAINT_SINKS: List[TaintSink] = [
    TaintSink(
        "ssrf-user-controlled-url", "Critical", "Security & API",
        "Outbound request URL comes from request input{via} (SSRF); validate scheme and host against an allowlist",
        re.compile(r"(?<![\w.])(?:requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|(?:urllib\.request\.)?urlopen|\w*session\.(?:get|post|put|delete|request))\s*\("),
    ),
    TaintSink(
        "path-traversal-user-input", "Critical", "Security & API",
        "Filesystem path comes from request input{via}; resolve and confine it to an allowed base directory",
        re.compile(r"(?<![\w.])(?:open|send_file|FileResponse|os\.path\.join|os\.remove|os\.unlink|os\.listdir|shutil\.\w+|Path)\s*\("),
        first_arg_only=False,
    ),
    TaintSink(
        "shell-command-interpolation", "Critical", "Security & API",
        "Shell command comes from request input{via}; pass an argv list without `shell=True`",
        re.compile(r"(?<![\w.])(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\s*\("),
        first_arg_only=False,
        require=re.compile(r"os\.(?:system|popen)|shell\s*=\s*True"),
    ),
    TaintSink(
        "reflected-cors-origin", "High", "Security & API",
        "CORS header echoes the request Origin{via}; check it against an explicit allowlist first",
        re.compile(r"\bheaders\s*\[\s*[\"']Access-Control-Allow-Origin[\"']\s*\]\s*=", re.IGNORECASE),
        until_eol=True,
    ),
    TaintSink(
        "open-redirect-user-input", "Medium", "Security & API",
        "Redirect target comes from request input{via} (open redirect); allow only relative paths or known hosts",
        re.compile(r"(?<![\w.])(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\("),
        first_arg_only=False,
        skip_if_raw=SAME_SITE_REDIRECT_RE,
    ),
]


def _blank_non_code(source: str, python: bool) -> str:
    """Blank comments and string-literal text (keeping newlines and offsets) while keeping
    the code inside JS template `${...}` and Python f-string `{...}` interpolations."""
    out = list(source)
    n = len(source)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    def skip_code(i: int, stop_brace: bool) -> int:
        depth = 0
        while i < n:
            ch = source[i]
            if stop_brace:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    if depth == 0:
                        return i
                    depth -= 1
            if python and ch == "#":
                j = source.find("\n", i)
                j = n if j == -1 else j
                blank(i, j)
                i = j
                continue
            if not python and source.startswith("//", i):
                j = source.find("\n", i)
                j = n if j == -1 else j
                blank(i, j)
                i = j
                continue
            if not python and source.startswith("/*", i):
                j = source.find("*/", i + 2)
                j = n if j == -1 else j + 2
                blank(i, j)
                i = j
                continue
            if not python and ch == "/":
                k = i - 1
                while k >= 0 and source[k] in " \t":
                    k -= 1
                if k < 0 or source[k] in "(,=:[!&|?{};\n":
                    j = i + 1
                    in_class = False
                    while j < n and source[j] != "\n":
                        if source[j] == "\\":
                            j += 2
                            continue
                        if source[j] == "[":
                            in_class = True
                        elif source[j] == "]":
                            in_class = False
                        elif source[j] == "/" and not in_class:
                            break
                        j += 1
                    if j < n and source[j] == "/":
                        blank(i + 1, j)
                        i = j + 1
                        continue
            if ch == "`" and not python:
                i = skip_string(i, "`", template=True)
                continue
            if ch in "\"'":
                fmt = False
                if python:
                    k = i - 1
                    while k >= 0 and source[k].isalpha() and i - k <= 2:
                        if source[k] in "fF":
                            fmt = True
                        k -= 1
                i = skip_string(i, ch, template=fmt)
                continue
            i += 1
        return i

    def skip_string(i: int, quote: str, template: bool) -> int:
        triple = python and source.startswith(quote * 3, i)
        closer = quote * 3 if triple else quote
        j = i + len(closer)
        start_text = j
        while j < n:
            ch = source[j]
            if ch == "\\":
                j += 2
                continue
            if source.startswith(closer, j):
                blank(start_text, j)
                return j + len(closer)
            if not triple and quote != "`" and ch == "\n":
                blank(start_text, j)
                return j
            if template and quote == "`" and source.startswith("${", j):
                blank(start_text, j)
                end = skip_code(j + 2, True)
                j = end + 1
                start_text = j
                continue
            if template and python and ch == "{":
                if source.startswith("{{", j):
                    j += 2
                    continue
                blank(start_text, j)
                end = skip_code(j + 1, True)
                j = end + 1
                start_text = j
                continue
            j += 1
        blank(start_text, n)
        return n

    skip_code(0, False)
    return "".join(out)


def _extract_args(code: str, start: int, first_arg_only: bool, until_eol: bool) -> str:
    """Return call-argument text from `start` (just after the opening paren) to the matching close."""
    depth = 0
    j = start
    limit = min(len(code), start + 800)
    while j < limit:
        ch = code[j]
        if until_eol and ch == "\n" and depth == 0:
            break
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0 and first_arg_only:
            break
        j += 1
    return code[start:j]


_NAME_RE_CACHE: Dict[str, Pattern[str]] = {}


def _name_re(name: str) -> Pattern[str]:
    pat = _NAME_RE_CACHE.get(name)
    if pat is None:
        pat = re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")
        _NAME_RE_CACHE[name] = pat
    return pat


def _split_top_level(text: str) -> List[str]:
    """Split call or parameter text on top-level commas."""
    parts: List[str] = []
    depth = 0
    cur = []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


@dataclass
class _FuncInfo:
    """One function in the file: parameters (each a list of bound names) and body line range."""

    name: str
    params: List[List[str]]
    param_labels: List[str]
    start: int  # 0-based first line of the body region
    end: int  # 0-based last line (inclusive)
    expr_body: Optional[str] = None  # JS expression-bodied arrow: the returned expression


@dataclass
class _FuncSummary:
    # param index -> [(sink, sink line 0-based, param label, inner call chain)]
    param_sinks: Dict[int, List[Tuple["TaintSink", int, str, Tuple[str, ...]]]]
    param_returns: Set[int]
    returns_source: bool


CALL_TOKEN_RE = re.compile(r"(?:(?<![\w$.])|\b(?:this|self)\.)([A-Za-z_$][\w$]*)\s*\(")
JS_FUNC_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("
)
JS_FUNC_EXPR_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(?:async\s+)?"
    r"(?:function\b[^(]*\(|\(|([A-Za-z_$][\w$]*)\s*=>)"
)
JS_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|async|readonly|override)\s+)*([A-Za-z_$][\w$]*)\s*\("
)
JS_NOT_METHODS = {"if", "for", "while", "switch", "catch", "function", "return", "with", "else", "do", "typeof", "await", "new"}


def _js_param_names(param: str) -> List[str]:
    param = param.strip()
    if not param:
        return []
    param = re.split(r"(?<![=!<>])=(?![=>])", param, maxsplit=1)[0].strip()  # drop default value
    if param.startswith(("{", "[")):
        inner = param[1:]
        inner = inner[: inner.rfind("}" if param.startswith("{") else "]")] if ("}" in inner or "]" in inner) else inner
        names = []
        for part in _split_top_level(inner):
            part = part.strip().lstrip(".").strip()
            alias = part.split(":", 1)[1] if ":" in part else part
            alias = re.split(r"=", alias, maxsplit=1)[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                names.append(alias)
        return names
    param = param.lstrip(".").strip()
    m = re.match(r"(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)", param)
    return [m.group(1)] if m else []


def _find_js_functions(code: str, code_lines: List[str], line_starts: List[int]) -> List[_FuncInfo]:
    funcs: List[_FuncInfo] = []
    for idx, ln in enumerate(code_lines):
        name = None
        paren_at = -1
        single_param = None
        m = JS_FUNC_DECL_RE.match(ln)
        if m:
            name, paren_at = m.group(1), m.end() - 1
        else:
            m = JS_FUNC_EXPR_RE.match(ln)
            if m:
                name = m.group(1)
                if m.group(2):
                    single_param = m.group(2)
                else:
                    paren_at = m.end() - 1
            else:
                m = JS_METHOD_RE.match(ln)
                if m and m.group(1) not in JS_NOT_METHODS:
                    # a method needs `{` after its parameter list, not `;` (that would be a call)
                    after = _extract_args(code, line_starts[idx] + m.end(), False, False)
                    close = line_starts[idx] + m.end() + len(after)
                    tail = code[close + 1: close + 200].lstrip()
                    if re.match(r"(?::[^{;=]+)?\{", tail):
                        name, paren_at = m.group(1), m.end() - 1
        if not name:
            continue
        abs_paren = line_starts[idx] + paren_at if paren_at >= 0 else -1
        if single_param is not None:
            params_text = single_param
            after_params = line_starts[idx] + ln.index("=>", m.start(2)) + 2
        else:
            params_text = _extract_args(code, abs_paren + 1, False, False)
            after_params = abs_paren + 1 + len(params_text) + 1
        rest = code[after_params: after_params + 400]
        arrow = re.match(r"\s*(?::[^={]+)?=>\s*", rest)
        body_pos = after_params + (arrow.end() if arrow else 0)
        lead = re.match(r"\s*(?::[^{]+?)?\s*\{", code[body_pos: body_pos + 300]) if not arrow else None
        expr_body = None
        if arrow and not code[body_pos:].lstrip().startswith("{"):
            expr_body = _extract_args(code, body_pos, False, False)
            expr_body = re.split(r";|\n\s*\n", expr_body, maxsplit=1)[0]
            end_abs = body_pos + len(expr_body)
        else:
            brace = code.find("{", body_pos) if (arrow or lead) else -1
            if brace == -1:
                continue
            end_abs = brace + 1 + len(_extract_args(code, brace + 1, False, False))
        end_line = code.count("\n", 0, end_abs)
        params = [_js_param_names(p) for p in _split_top_level(params_text)]
        labels = [p.strip().split("=")[0].split(":")[0].strip() or "?" for p in _split_top_level(params_text)]
        funcs.append(_FuncInfo(name, params, labels, idx, end_line, expr_body))
    return funcs


def _find_py_functions(content: str) -> List[_FuncInfo]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    funcs: List[_FuncInfo] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.body:
            continue
        args = [a.arg for a in node.args.posonlyargs + node.args.args]
        if args and args[0] in {"self", "cls"}:
            args = args[1:]
        args += [a.arg for a in node.args.kwonlyargs]
        end = getattr(node, "end_lineno", None) or node.body[-1].lineno
        funcs.append(_FuncInfo(node.name, [[a] for a in args], args, node.body[0].lineno - 1, end - 1))
    return funcs


def _strip_sanitized(expr: str) -> str:
    """Blank sanitizer calls (and their arguments) so values they wrap don't count as tainted."""
    if not SANITIZER_RE.search(expr):
        return expr
    out = list(expr)
    for m in SANITIZER_RE.finditer(expr):
        end = min(len(expr), m.end() + len(_extract_args(expr, m.end(), False, False)) + 1)
        for k in range(m.start(), end):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def _describe_chain(chain: Tuple[str, ...]) -> str:
    """Readable call path; long chains keep the first two and the last function."""
    if not chain:
        return ""
    names = [f"`{c}()`" for c in chain]
    if len(names) > 4:
        names = names[:2] + [f"{len(chain) - 3} more", names[-1]]
    return ", passed on through " + ", ".join(names)


def analyze_request_taint(rel: str, content: str, lines: List[str], ext: str) -> List[Finding]:
    return analyze_request_taint_full(rel, content, lines, ext)[0]


def analyze_request_taint_full(
    rel: str, content: str, lines: List[str], ext: str
) -> Tuple[List[Finding], Set[Tuple[int, str]]]:
    """Return (findings, cleared): `cleared` holds (line, rule) pairs where request input
    reaches a sink only through a sanitizer or a helper whose summary shows it does not
    flow out, so a plain pattern-rule hit there is a false positive."""
    python = ext == ".py"
    if not python and ext not in TAINT_JS_EXTS:
        return [], set()
    if not REQUEST_SOURCE_RE.search(content):
        return [], set()  # cheap pre-check on the raw text before tokenizing
    code = _blank_non_code(content, python)
    if not REQUEST_SOURCE_RE.search(code):
        return [], set()
    code_lines = code.split("\n")
    line_starts = [0]
    for ln in code_lines[:-1]:
        line_starts.append(line_starts[-1] + len(ln) + 1)
    sinks = PY_TAINT_SINKS if python else JS_TAINT_SINKS

    def rhs_from(idx: int, first: str) -> str:
        """Join continuation lines while brackets stay open (max 6 lines)."""
        text = first
        k = idx
        while k + 1 < len(code_lines) and k - idx < 6:
            opened = sum(text.count(c) for c in "([{") - sum(text.count(c) for c in ")]}")
            if text.strip() and opened <= 0 and not text.rstrip().endswith(("+", "\\", "=", "?", ":", "||", "&&", "??")):
                break
            k += 1
            text += "\n" + code_lines[k]
        return text

    funcs = (_find_py_functions(content) if python else _find_js_functions(code, code_lines, line_starts))[:2000]
    func_by_name: Dict[str, _FuncInfo] = {}
    for fn in funcs:
        func_by_name.setdefault(fn.name, fn)
    summaries: Dict[str, _FuncSummary] = {}
    def calls_in(text: str) -> Iterable[Tuple[str, re.Match]]:
        """Calls in `text` to functions defined in this file: (name, match ending at the open paren)."""
        for cm in CALL_TOKEN_RE.finditer(text):
            if cm.group(1) in func_by_name:
                yield cm.group(1), cm

    cleared: Set[Tuple[int, str]] = set()  # (1-based line, rule) the main pass proved clean

    # Taint value: (description for messages, root). root None = real request input,
    # root i = parameter i of the function being summarized.
    Taint = Tuple[str, Optional[int]]

    def run(
        start: int,
        end: int,
        initial: Dict[str, Taint],
        in_function: bool,
    ) -> Tuple[List[Tuple[TaintSink, int, str, Optional[int], Tuple[str, ...]]], Set[Optional[int]]]:
        """Analyze lines [start, end]; return (hits, roots reaching a `return`).
        A hit is (sink, line, via-text, root, call chain from this region into the sink)."""
        tainted: Dict[str, Taint] = dict(initial)
        hits: List[Tuple[TaintSink, int, str, Optional[int], Tuple[str, ...]]] = []

        returned: Set[Optional[int]] = set()

        def taints_in(expr: str, depth: int = 0) -> List[Tuple[str, Optional[int]]]:
            """All (via-text, root) pairs that make `expr` carry request input."""
            found: List[Tuple[str, Optional[int]]] = []
            expr = _strip_sanitized(expr)
            # Calls to summarized functions count only through what their summary says flows
            # out (returned parameters or returned request input); then their text is blanked.
            if depth < 3 and summaries:
                spans: List[Tuple[int, int]] = []
                for fname, cm in calls_in(expr):
                    summ = summaries.get(fname)
                    if not summ or any(a <= cm.start() < b for a, b in spans):
                        continue
                    args_text = _extract_args(expr, cm.end(), False, False)
                    spans.append((cm.start(), min(len(expr), cm.end() + len(args_text) + 1)))
                    if summ.returns_source:
                        found.append((f" via the return value of `{fname}()`", None))
                    if summ.param_returns:
                        for i, arg in enumerate(_split_top_level(args_text)):
                            if i in summ.param_returns:
                                for via, root in taints_in(arg, depth + 1):
                                    found.append((f" via `{fname}()`{via}", root))
                if spans:
                    chars = list(expr)
                    for a, b in spans:
                        for k in range(a, b):
                            if chars[k] != "\n":
                                chars[k] = " "
                    expr = "".join(chars)
            if REQUEST_SOURCE_RE.search(expr):
                found.insert(0, ("", None))
            for name, (desc, root) in tainted.items():
                if _name_re(name).search(expr):
                    found.append((f" via `{name}` ({desc})", root))
            return found

        for idx in range(start, min(end, len(code_lines) - 1) + 1):
            ln = code_lines[idx]
            if python and not in_function and PY_DEF_RE.match(ln):
                tainted.clear()
                continue
            raw = lines[idx] if idx < len(lines) else ""

            # 1) Sinks on this line, with the taint state before this line's assignment.
            for sink in sinks:
                for m in sink.pattern.finditer(raw):
                    abs_start = line_starts[idx] + m.start()
                    if abs_start >= len(code) or code[abs_start] == " ":
                        continue  # inside a comment or string literal
                    args_start = line_starts[idx] + m.end()
                    args = _extract_args(code, args_start, sink.first_arg_only, sink.until_eol)
                    if sink.require and not sink.require.search(code[abs_start:args_start] + args):
                        continue
                    if sink.skip_if and sink.skip_if.search(args):
                        continue
                    if sink.skip_if_raw and sink.skip_if_raw.search(content[args_start: args_start + len(args)]):
                        continue
                    found = taints_in(args)
                    if not found:
                        if not in_function and REQUEST_SOURCE_RE.search(args):
                            cleared.add((idx + 1, sink.rule_id))  # neutralized by a sanitizer or helper
                        continue
                    for via, root in found:
                        hits.append((sink, idx, via, root, ()))
                    break

            # 2) Calls to summarized functions whose parameters reach a sink.
            for fname, cm in calls_in(ln):
                summ = summaries.get(fname)
                if summ and summ.param_sinks:
                    if re.search(r"(?:function|def)\s*\*?\s*$", ln[: cm.start()]):
                        continue  # the definition itself
                    args_text = _extract_args(code, line_starts[idx] + cm.end(), False, False)
                    after_close = line_starts[idx] + cm.end() + len(args_text) + 1
                    if not python and re.match(r"\s*(?::[^{;=]+)?\{", code[after_close: after_close + 120]):
                        continue  # a class method definition, not a call
                    args = _split_top_level(args_text)
                    fn = func_by_name[fname]
                    bound: Dict[int, str] = {}
                    for pos, arg in enumerate(args):
                        kw = re.match(r"\s*([A-Za-z_]\w*)\s*=(?!=)(.*)$", arg, re.S) if python else None
                        if kw and kw.group(1) in fn.param_labels:
                            bound[fn.param_labels.index(kw.group(1))] = kw.group(2)
                        else:
                            bound.setdefault(pos, arg)
                    for i, arg in bound.items():
                        for sink, sink_line, label, chain in summ.param_sinks.get(i, []):
                            through = _describe_chain(chain)
                            for via, root in taints_in(arg):
                                hits.append(
                                    (
                                        sink,
                                        sink_line,
                                        f" via `{fname}()` parameter `{label}`{through}"
                                        f" (called with request input on line {idx + 1}){via}",
                                        root,
                                        (fname,) + chain,
                                    )
                                )

            # 3) Returns (for function summaries).
            if in_function:
                rm = re.match(r"^\s*return\b(.*)$", ln)
                if rm:
                    for _, root in taints_in(rhs_from(idx, rm.group(1))):
                        returned.add(root)

            # 4) Assignments: track variables that receive request input.
            targets: List[str] = []
            rhs = ""
            is_decl = False
            if python:
                m = PY_ASSIGN_RE.match(ln)
                if m and not ln.rstrip().endswith(","):  # skip keyword arguments in multi-line calls
                    targets = [t.strip() for t in m.group(1).split(",")]
                    rhs = rhs_from(idx, m.group(2))
            else:
                m = JS_DESTRUCT_RE.match(ln)
                if m:
                    for part in m.group(1).split(","):
                        part = part.strip().lstrip(".").strip()
                        if not part:
                            continue
                        alias = part.split(":", 1)[1] if ":" in part else part
                        alias = alias.split("=", 1)[0].strip()
                        if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                            targets.append(alias)
                    rhs = rhs_from(idx, m.group(2))
                    is_decl = True
                else:
                    m = JS_DECL_RE.match(ln)
                    if m:
                        targets = [m.group(1)]
                        rhs = rhs_from(idx, m.group(2))
                        is_decl = True
                    else:
                        m = JS_REASSIGN_RE.match(ln)
                        if m and m.group(1) not in {"return", "yield", "await", "typeof"}:
                            targets = [m.group(1)]
                            rhs = rhs_from(idx, m.group(2))
            if not targets:
                continue
            found_rhs = taints_in(rhs)
            for t in targets:
                if found_rhs:
                    # prefer real request input over parameter-derived taint
                    root = None if any(r is None for _, r in found_rhs) else found_rhs[0][1]
                    desc = f"assigned from request input on line {idx + 1}" if root is None else "derived from a parameter"
                    tainted[t] = (desc, root)
                elif is_decl and t in tainted:
                    del tainted[t]  # a fresh declaration with a clean value starts a new variable
        return hits, returned

    # Function summaries via a worklist: when a summary changes, its callers are re-analyzed,
    # so f -> g -> ... -> sink chains of any depth resolve. Budget caps pathological files.
    def summarize(fn: _FuncInfo) -> _FuncSummary:
        initial: Dict[str, Taint] = {}
        for i, names in enumerate(fn.params):
            for nm in names:
                initial[nm] = (f"parameter `{fn.param_labels[i]}` of `{fn.name}()`", i)
        hits, returned = run(fn.start, fn.end, initial, True)
        if fn.expr_body is not None:  # expression-bodied arrows return their expression
            for i, names in enumerate(fn.params):
                if any(_name_re(nm).search(fn.expr_body) for nm in names):
                    returned.add(i)
            if REQUEST_SOURCE_RE.search(fn.expr_body):
                returned.add(None)
        param_sinks: Dict[int, List[Tuple[TaintSink, int, str, Tuple[str, ...]]]] = {}
        for sink, line_idx, _via, root, chain in hits:
            if root is not None and fn.name not in chain:  # ignore recursion
                entry = (sink, line_idx, fn.param_labels[root], chain)
                if entry not in param_sinks.setdefault(root, []):
                    param_sinks[root].append(entry)
        return _FuncSummary(param_sinks, {r for r in returned if r is not None}, None in returned)

    def summary_key(summ: _FuncSummary) -> Tuple[object, ...]:
        return (
            tuple(sorted((i, tuple((e[0].rule_id, e[1]) for e in v)) for i, v in summ.param_sinks.items())),
            tuple(sorted(summ.param_returns)),
            summ.returns_source,
        )

    callers: Dict[str, Set[str]] = {name: set() for name in func_by_name}
    for fn in func_by_name.values():
        region = "\n".join(code_lines[fn.start: fn.end + 1])
        for name, _cm in calls_in(region):
            if name != fn.name:
                callers[name].add(fn.name)

    worklist = list(reversed(list(func_by_name)))  # later definitions are often callees
    queued = set(worklist)
    budget = 20 * len(worklist) + 50
    while worklist and budget > 0:
        budget -= 1
        name = worklist.pop(0)
        queued.discard(name)
        new_summary = summarize(func_by_name[name])
        old_summary = summaries.get(name)
        summaries[name] = new_summary
        if old_summary is None or summary_key(old_summary) != summary_key(new_summary):
            for caller in callers[name]:
                if caller not in queued:
                    worklist.append(caller)
                    queued.add(caller)

    # Main pass over the whole file: only real request input (root None) is reported.
    all_hits, _ = run(0, len(code_lines) - 1, {}, False)
    results: List[Finding] = []
    seen_keys: Set[Tuple[int, str]] = set()
    for sink, line_idx, via, root, _chain in all_hits:
        if root is not None or (line_idx, sink.rule_id) in seen_keys:
            continue
        seen_keys.add((line_idx, sink.rule_id))
        results.append(
            Finding(
                severity=sink.severity,
                category=sink.category,
                rule_id=sink.rule_id,
                file=rel,
                line=line_idx + 1,
                message=sink.message.format(via=via),
                snippet=(lines[line_idx] if line_idx < len(lines) else "").strip()[:120],
            )
        )
    reported = {(f.line, f.rule_id) for f in results}
    return results, {key for key in cleared if key not in reported}


def scan_repository(
    root: Path,
    max_findings: int = 250,
    ignore_patterns: Optional[List[str]] = None,
) -> Dict[str, object]:
    patterns = ignore_patterns or []
    metadata = detect_project_metadata(root)
    findings: List[Finding] = []
    ext_counts: Counter[str] = Counter()
    brand_hex_counts: Counter[str] = Counter()
    visited_paths: List[str] = []
    total_files = 0

    for path in iter_repo_files(root, patterns):
        rel = path.relative_to(root).as_posix()
        ext = path.suffix.lower()
        total_files += 1
        visited_paths.append(rel)
        if ext:
            ext_counts[ext] += 1

        if path.name in {
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "scan_slop.py",
            "benchmark_scanner.py",
            "verify_runtime.mjs",
        }:
            continue

        if path.name == ".env" or (
            path.name.startswith(".env.")
            and not any(path.name.endswith(s) for s in (".example", ".sample", ".template"))
        ):
            findings.append(
                Finding(
                    severity="Critical",
                    category="Security & API",
                    rule_id="committed-env-file",
                    file=rel,
                    line=1,
                    message="Environment secret file present in repository tree; confirm it is gitignored and never committed",
                    snippet=path.name,
                )
            )

        if ext in TEXT_EXTENSIONS and DUPLICATE_NAME_RE.search(path.stem):
            findings.append(
                Finding(
                    severity="Medium",
                    category="AI Slop",
                    rule_id="duplicate-filename",
                    file=rel,
                    line=1,
                    message="Suspicious versioned/backup filename; check for orphaned duplicate module",
                    snippet=path.name,
                )
            )

        if ext not in TEXT_EXTENSIONS:
            continue

        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lines = content.splitlines()
        line_count = len(lines)

        # Extract candidate brand colors from stylesheets
        if ext in STYLE_EXTENSIONS:
            for match in HEX_COLOR_RE.findall(content):
                if is_non_neutral_brand_hex(match):
                    brand_hex_counts[normalize_hex(match)] += 1

            if line_count > 450:
                findings.append(
                    Finding(
                        severity="Medium",
                        category="UI/UX & CSS",
                        rule_id="oversized-stylesheet",
                        file=rel,
                        line=1,
                        message=f"Stylesheet is {line_count} lines; inspect for dead/duplicated CSS rules",
                        snippet=f"{line_count} lines",
                    )
                )
            important_count = len(re.findall(r"!important\b", content))
            if important_count >= 5:
                findings.append(
                    Finding(
                        severity="Medium",
                        category="UI/UX & CSS",
                        rule_id="css-important-overuse",
                        file=rel,
                        line=1,
                        message=f"Found {important_count} `!important` declarations; possible CSS specificity war",
                        snippet=f"{important_count}x !important",
                    )
                )
        elif ext in UI_EXTENSIONS and line_count > 650:
            findings.append(
                Finding(
                    severity="Low",
                    category="AI Slop",
                    rule_id="monolithic-ui-file",
                    file=rel,
                    line=1,
                    message=f"UI module is {line_count} lines; review for tangled state or bloated patches",
                    snippet=f"{line_count} lines",
                )
            )

        # HTML SEO & viewport checks on entry documents
        if ext == ".html" and re.search(r"<head\b", content, re.IGNORECASE):
            if not re.search(r'<meta[^>]+name=["\']description["\']', content, re.IGNORECASE):
                findings.append(
                    Finding(
                        severity="Medium",
                        category="Performance & SEO",
                        rule_id="html-missing-meta-description",
                        file=rel,
                        line=1,
                        message="HTML document is missing `<meta name=\"description\">` for search/social previews",
                        snippet="<head>",
                    )
                )
            if not re.search(r'<meta[^>]+name=["\']viewport["\']', content, re.IGNORECASE):
                findings.append(
                    Finding(
                        severity="High",
                        category="Performance & SEO",
                        rule_id="html-missing-viewport",
                        file=rel,
                        line=1,
                        message="HTML document is missing `<meta name=\"viewport\">`; mobile layout will not scale properly",
                        snippet="<head>",
                    )
                )

        # Heuristic: fetch() calls without AbortController/signal/timeout
        # (comments and string text are blanked first so mentions of fetch() don't count)
        fetch_code = (
            _blank_non_code(content, False)
            if ext in {".ts", ".tsx", ".js", ".jsx"} and "fetch" in content
            else ""
        )
        if fetch_code and re.search(r"\bfetch\s*\(", fetch_code):
            if not re.search(r"(?:AbortController|AbortSignal|signal\s*:|timeout)", content):
                first_fetch = next(
                    (
                        idx
                        for idx, ln in enumerate(fetch_code.split("\n"), 1)
                        if re.search(r"\bfetch\s*\(", ln)
                    ),
                    1,
                )
                findings.append(
                    Finding(
                        severity="Medium",
                        category="AI Integration",
                        rule_id="fetch-without-timeout",
                        file=rel,
                        line=first_fetch,
                        message="File uses `fetch()` with no visible timeout or AbortSignal; verify request cancellation",
                        snippet=lines[first_fetch - 1].strip()[:120],
                    )
                )

        # Heuristic: LLM generation call without explicit max token cap
        if ext in CODE_EXTENSIONS and re.search(
            r"(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(",
            content,
        ):
            if not re.search(r"(?:maxOutputTokens|max_tokens|maxTokens)", content):
                first_ai = next(
                    (
                        idx
                        for idx, ln in enumerate(lines, 1)
                        if re.search(
                            r"(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(",
                            ln,
                        )
                    ),
                    1,
                )
                findings.append(
                    Finding(
                        severity="Medium",
                        category="AI Integration",
                        rule_id="ai-missing-token-cap",
                        file=rel,
                        line=first_ai,
                        message="AI model call has no visible output token cap (`maxOutputTokens`/`max_tokens`); add cost guardrails",
                        snippet=lines[first_ai - 1].strip()[:120],
                    )
                )

        # Deep Python AST & multi-line JS/TS structural checks
        ast_flagged_lines: set[int] = set()
        if ext == ".py":
            for ast_hit in analyze_python_ast(rel, content, lines):
                if len(findings) < max_findings:
                    findings.append(ast_hit)
                    ast_flagged_lines.add(ast_hit.line)
        elif ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
            for ml_hit in analyze_js_ts_multiline(rel, content, lines):
                if len(findings) < max_findings:
                    findings.append(ml_hit)
                    ast_flagged_lines.add(ml_hit.line)

        # Line-level pattern scan
        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            is_comment_line = (
                (ext == ".py" and stripped.startswith("#"))
                or (
                    ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift"}
                    and (stripped.startswith("//") or stripped.startswith("*"))
                )
            )
            for rule in LINE_RULES:
                if rule.extensions and ext not in rule.extensions:
                    continue
                if is_comment_line and rule.rule_id not in {"todo-stub", "type-escape-hatch", "secret-literal"}:
                    continue
                if line_no in ast_flagged_lines and rule.rule_id in {"command-eval-sink", "empty-catch"}:
                    continue
                if rule.pattern.search(raw_line):
                    findings.append(
                        Finding(
                            severity=rule.severity,
                            category=rule.category,
                            rule_id=rule.rule_id,
                            file=rel,
                            line=line_no,
                            message=rule.message,
                            snippet=stripped[:120],
                        )
                    )
                    if len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break

        # Request-input variable tracking (drops hits a line rule already reported)
        if len(findings) < max_findings and ext in TAINT_JS_EXTS | {".py"}:
            already = {(f.line, f.rule_id) for f in findings if f.file == rel}
            shell_lines = {f.line for f in findings if f.file == rel and f.rule_id in {"command-eval-sink", "ast-py-subprocess-shell"}}
            taint_hits, cleared = analyze_request_taint_full(rel, content, lines, ext)
            if cleared:
                findings[:] = [f for f in findings if f.file != rel or (f.line, f.rule_id) not in cleared]
                already = {(f.line, f.rule_id) for f in findings if f.file == rel}
            for taint_hit in taint_hits:
                if (taint_hit.line, taint_hit.rule_id) in already:
                    continue
                if taint_hit.rule_id == "shell-command-interpolation" and taint_hit.line in shell_lines:
                    continue
                findings.append(taint_hit)
                if len(findings) >= max_findings:
                    break
        if len(findings) >= max_findings:
            break

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line))

    metadata["domain_profile"] = detect_domain_profile(root, visited_paths)
    metadata["detected_brand_colors"] = [color for color, _ in brand_hex_counts.most_common(6)]
    metadata["ignore_patterns_loaded"] = len(patterns)

    counts = Counter(f.severity for f in findings)
    return {
        "metadata": metadata,
        "summary": {
            "files_scanned": total_files,
            "top_extensions": ext_counts.most_common(8),
            "total_findings": len(findings),
            "by_severity": {
                "Critical": counts.get("Critical", 0),
                "High": counts.get("High", 0),
                "Medium": counts.get("Medium", 0),
                "Low": counts.get("Low", 0),
            },
            "truncated": len(findings) >= max_findings,
        },
        "findings": [asdict(f) for f in findings],
    }


def format_markdown(report: Dict[str, object]) -> str:
    meta = report["metadata"]
    summary = report["summary"]
    findings = report["findings"]
    domain = meta.get("domain_profile", {})
    brand_colors = meta.get("detected_brand_colors", [])

    cues = ", ".join(domain.get("matched_cues", []))
    domain_line = domain.get("domain_name", "General / Undetermined")
    if cues:
        domain_line = f"{domain_line} (cues: {cues})"

    lines: List[str] = [
        "# slop-ui-ai-auditor Pre-Scan Report",
        "",
        "## 1. Repository & Domain Discovery",
        f"- **Root:** `{meta['root']}`",
        f"- **Detected Stack:** {', '.join(meta['detected_stacks']) or 'Unknown'}",
        f"- **Detected Domain:** {domain_line}",
        f"- **Detected CSS Brand Colors:** {', '.join(brand_colors) or 'None detected (synthesize domain palette)'}",
        f"- **Package Manager(s):** {', '.join(meta['package_managers']) or 'None detected'}",
        f"- **Deep Static/Runtime Tools on PATH:** {', '.join(meta.get('available_deep_tools', [])) or 'None detected'}",
        f"- **Repo Rules Found:** {', '.join(meta['rule_files']) or 'None'}",
        f"- **Files Scanned:** {summary['files_scanned']}",
    ]

    verify_cmds = meta["verify_commands"]
    if verify_cmds:
        lines.append("- **Detected Verify Commands:**")
        for k, cmd in verify_cmds.items():
            lines.append(f"  - `{k}`: `{cmd}`")
    else:
        lines.append("- **Detected Verify Commands:** None auto-detected (inspect manifests manually)")

    sev = summary["by_severity"]
    lines.extend(
        [
            "",
            "## 2. Lead Summary",
            f"- **Total Leads:** {summary['total_findings']} "
            f"(Critical: {sev['Critical']}, High: {sev['High']}, Medium: {sev['Medium']}, Low: {sev['Low']})",
            "",
            "## 3. Prioritized Leads",
        ]
    )

    if not findings:
        lines.append("No deterministic leads matched. Proceed with manual architectural, security, UI/UX & SEO audit.")
    else:
        lines.append("| Severity | Category | Location | Rule | Detail |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for item in findings:
            loc = f"`{item['file']}:{item['line']}`"
            detail = item["message"].replace("|", "\\|")
            lines.append(
                f"| **{item['severity']}** | {item['category']} | {loc} | `{item['rule_id']}` | {detail} |"
            )

    if summary["truncated"]:
        lines.append("")
        lines.append("> Note: Output reached `--max-findings` cap. Re-run with a higher limit after triaging.")

    return "\n".join(lines)


def exceeds_fail_threshold(by_severity: Dict[str, int], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold_rank = SEVERITY_RANK[fail_on.capitalize()]
    for sev_name, count in by_severity.items():
        if count > 0 and SEVERITY_RANK[sev_name] <= threshold_rank:
            return True
    return False


def snapshot_mtimes(root: Path, ignore_patterns: List[str]) -> Dict[str, int]:
    """Capture a lightweight {rel_path: mtime_ns} snapshot across non-ignored files."""
    snapshot: Dict[str, int] = {}
    for path in iter_repo_files(root, ignore_patterns):
        try:
            snapshot[path.relative_to(root).as_posix()] = path.stat().st_mtime_ns
        except OSError:
            continue
    return snapshot


def finding_key(item: Dict[str, object]) -> tuple[str, str, int]:
    return (str(item.get("file", "")), str(item.get("rule_id", "")), int(item.get("line", 0)))


def run_watch_loop(
    root: Path,
    *,
    output_format: str,
    max_findings: int,
    ignore_patterns: List[str],
    interval: float,
) -> int:
    poll_interval = max(0.5, interval)
    prev_snapshot = snapshot_mtimes(root, ignore_patterns)
    prev_report = scan_repository(root, max_findings=max_findings, ignore_patterns=ignore_patterns)
    prev_keys = {finding_key(item) for item in prev_report["findings"]}

    now_label = time.strftime("%H:%M:%S")
    if output_format == "json":
        print(json.dumps({"event": "initial", "timestamp": now_label, "report": prev_report}), flush=True)
    else:
        print(f"[{now_label}] Watching {root} (interval {poll_interval:.1f}s). Press Ctrl+C to stop.\n", flush=True)
        print(format_markdown(prev_report), flush=True)

    try:
        while True:
            time.sleep(poll_interval)
            current_snapshot = snapshot_mtimes(root, ignore_patterns)
            if current_snapshot == prev_snapshot:
                continue

            changed = sorted(
                path
                for path, mtime in current_snapshot.items()
                if prev_snapshot.get(path) != mtime
            )
            removed = sorted(path for path in prev_snapshot if path not in current_snapshot)
            prev_snapshot = current_snapshot

            report = scan_repository(root, max_findings=max_findings, ignore_patterns=ignore_patterns)
            current_keys = {finding_key(item) for item in report["findings"]}
            added_count = len(current_keys - prev_keys)
            resolved_count = len(prev_keys - current_keys)
            prev_keys = current_keys

            ts = time.strftime("%H:%M:%S")
            sev = report["summary"]["by_severity"]
            if output_format == "json":
                print(
                    json.dumps(
                        {
                            "event": "change",
                            "timestamp": ts,
                            "changed_files": changed,
                            "removed_files": removed,
                            "delta": {"new": added_count, "resolved": resolved_count},
                            "report": report,
                        }
                    ),
                    flush=True,
                )
            else:
                touched = changed + [f"{p} (deleted)" for p in removed]
                preview = ", ".join(touched[:5])
                if len(touched) > 5:
                    preview += f" (+{len(touched) - 5} more)"
                print(
                    f"\n[{ts}] Change detected: {preview}\n"
                    f"Delta: +{added_count} new, -{resolved_count} resolved | "
                    f"Total: {report['summary']['total_findings']} "
                    f"(Critical: {sev['Critical']}, High: {sev['High']}, Medium: {sev['Medium']}, Low: {sev['Low']})",
                    flush=True,
                )
                if report["findings"]:
                    for item in report["findings"][:20]:
                        print(
                            f"  - [{item['severity']}] {item['file']}:{item['line']} "
                            f"({item['rule_id']}): {item['message']}",
                            flush=True,
                        )
                    if len(report["findings"]) > 20:
                        print(f"  ... and {len(report['findings']) - 20} more leads", flush=True)
                else:
                    print("  Clean: 0 deterministic leads.", flush=True)
    except KeyboardInterrupt:
        if output_format != "json":
            print("\nStopped watch mode.", flush=True)
        return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic security, API vulnerability, AI-slop, performance/SEO, and UI/UX pre-scanner."
    )
    parser.add_argument("repo_root", nargs="?", default=".", help="Path to target repository root")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "critical", "high", "medium", "low"),
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (ideal for CI/CD PR gates)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob path pattern to exclude (repeatable; combined with .slopignore)",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=250,
        help="Maximum number of leads to emit (default: 250)",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously poll repository files and print live delta summaries on save",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds when --watch is active (default: 2.0, min: 0.5)",
    )
    args = parser.parse_args(argv)

    root = Path(args.repo_root).resolve()
    if not root.exists() or not root.is_dir():
        print(f"Error: target path does not exist or is not a directory: {root}", file=sys.stderr)
        return 2

    ignore_patterns = load_ignore_patterns(root, args.exclude)
    max_findings = max(1, args.max_findings)

    if args.watch:
        return run_watch_loop(
            root,
            output_format=args.format,
            max_findings=max_findings,
            ignore_patterns=ignore_patterns,
            interval=args.interval,
        )

    report = scan_repository(root, max_findings=max_findings, ignore_patterns=ignore_patterns)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report))

    if exceeds_fail_threshold(report["summary"]["by_severity"], args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
