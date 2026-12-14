#!/usr/bin/env python3
"""
Deterministic repository discovery, README domain & CSS brand detection,
security/API vulnerability, AI-slop, performance/SEO, and UI/UX pre-scanner
for the `slop-ui-ai-auditor` Agent Skill.

Zero third-party dependencies (Python 3.8+ standard library only).

Usage:
    python3 scan_slop.py --version
    python3 scan_slop.py [repo_root]
        [--format markdown|json|sarif]
        [--output <path>]
        [--fail-on none|critical|high|medium|low]
        [--exclude <glob>]...
        [--baseline <path>] [--write-baseline <path>]
        [--changed-since <git-ref>]
        [--jobs N]
        [--watch] [--interval 2.0]
        [--max-findings 250] [--include-tests]
        [--all-findings] [--group-threshold 25]
"""

from __future__ import annotations

import argparse
import ast
import base64
import concurrent.futures
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Set, Tuple

# Release version; kept equal to package.json "version" (checked by tests/test_version.py).
VERSION = "1.3.0"

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".open-next",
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
_DUPLICATE_MARKER_RE = re.compile(
    r"(?:^|[._-])(?:v2|v3|old|bak|backup|copy|legacy|temp|tmp|new|unused)(?=[._-]|$)",
    re.IGNORECASE,
)


def duplicate_original_stem(stem: str) -> str:
    """`Button-old` -> `button`, `app-v2.controller` -> `app.controller`: the name the copy shadows."""
    return _DUPLICATE_MARKER_RE.sub("", stem).strip("._-").lower()


def _split_stem(rel: str) -> Tuple[str, str]:
    folder, _, name = rel.replace("\\", "/").rpartition("/")
    dot = name.rfind(".")
    return folder, name[:dot] if dot > 0 else name


def filter_duplicate_findings(findings: List["Finding"], paths: List[str]) -> List["Finding"]:
    """Keep a duplicate-filename finding only when the file it seems to copy sits next to it."""
    stems = {(folder, stem.lower()) for folder, stem in map(_split_stem, paths)}
    kept = []
    for f in findings:
        if f.rule_id == "duplicate-filename":
            folder, stem = _split_stem(f.file)
            original = duplicate_original_stem(stem)
            if not original or (folder, original) not in stems:
                continue
        kept.append(f)
    return kept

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
SLOP_IGNORE_RE = re.compile(r"(?://|#)\s*slop-ignore:\s*([a-z0-9-]+)[ \t]+(\S.*)$", re.IGNORECASE)


def extract_inline_ignores(lines: List[str], content: str = "") -> Dict[int, Dict[str, str]]:
    """Parse `// slop-ignore: <rule-id> <reason>` and `# slop-ignore: <rule-id> <reason>` comments.
    A non-empty reason after the rule id is required; comments without a reason do not suppress."""
    if content and "slop-ignore:" not in content.lower():
        return {}
    ignores: Dict[int, Dict[str, str]] = {}
    for line_no, raw in enumerate(lines, start=1):
        if "slop-ignore:" not in raw.lower():
            continue
        m = SLOP_IGNORE_RE.search(raw)
        if not m:
            continue
        reason = m.group(2).strip()
        if not reason:
            continue
        ignores.setdefault(line_no, {})[m.group(1).lower()] = reason
    return ignores


# Test, example and fixture code: findings there are lowered to Low unless --include-tests is given.
TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|docs_src|examples?|fixtures?|testdata)/"
    r"|\.(?:spec|test)\.[A-Za-z0-9]+$|(?:^|/)test_[^/]*\.py$|_test\.(?:py|go)$",
    re.IGNORECASE,
)
TEST_CODE_NOTE = " [test or example code]"


def is_test_path(rel: str) -> bool:
    return bool(TEST_PATH_RE.search(rel.replace("\\", "/")))


@dataclass
class Finding:
    severity: str
    category: str
    rule_id: str
    file: str
    line: int
    message: str
    snippet: str
    trace: Optional[List[Dict[str, object]]] = None


def serialize_finding(f: Finding) -> Dict[str, object]:
    data = asdict(f)
    if not data.get("trace"):
        data.pop("trace", None)
    return data


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    severity: str
    category: str
    message: str
    pattern: Pattern[str]
    extensions: Optional[Tuple[str, ...]] = None


# Structural SQL statement start: kept here for Python AST SQL inspection (`PY_SQL_TEXT_RE`).
SQL_STATEMENT = (
    r"(?:SELECT\s+(?:DISTINCT\s+)?(?:\*|[\w.*()]+(?:\s+AS\s+\w+)?(?:\s*,\s*[\w.*()]+(?:\s+AS\s+\w+)?)*)\s+FROM\s"
    r"|INSERT\s+INTO\s|UPDATE\s+[\w.]+\s+SET\s|DELETE\s+FROM\s)"
)

# Where the rules live. The skill layout keeps rules/ next to scripts/; a few other layouts are
# accepted so the script still works when copied elsewhere. SLOP_RULES_JSON overrides them all.
RULES_JSON_ENV = "SLOP_RULES_JSON"
_SCRIPT_DIR = Path(__file__).resolve().parent
RULES_JSON_CANDIDATES: Tuple[Path, ...] = (
    _SCRIPT_DIR.parent / "rules" / "rules.json",
    _SCRIPT_DIR / "rules" / "rules.json",
    _SCRIPT_DIR / "rules.json",
)
RULES_JSON_PATH = RULES_JSON_CANDIDATES[0]
# Set when the rules load: the file path used, or "embedded" for the built-in copy.
RULES_SOURCE = ""


def _compile_json_regex(pattern: str, flags_str: str = "") -> Pattern[str]:
    flags = 0
    if "i" in flags_str:
        flags |= re.IGNORECASE
    if "m" in flags_str:
        flags |= re.MULTILINE
    if "s" in flags_str:
        flags |= re.DOTALL
    return re.compile(pattern, flags)


# BEGIN EMBEDDED RULES (generated by scripts/embed_rules.py from rules/rules.json; do not edit by hand)
_EMBEDDED_RULES_SHA256 = "f927aff4d1824c9118110445ebb59ec40bcdf79ef3be51ea4fd90efb85091bca"
_EMBEDDED_RULES_B64 = (
    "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"
    "H2Mp//bhb/8HJisCoQ=="
)
# END EMBEDDED RULES


def _embedded_rules_text() -> str:
    return zlib.decompress(base64.b64decode("".join(_EMBEDDED_RULES_B64))).decode("utf-8")


def _load_rules_json() -> dict:
    """Load rules.json, or the built-in copy of it when the script runs on its own.

    A file that exists but cannot be read stops the scan with a clear message instead of
    silently falling back, so edited rules are never ignored."""
    global RULES_SOURCE
    override = os.environ.get(RULES_JSON_ENV, "").strip()
    if override:
        candidates: Tuple[Path, ...] = (Path(override).expanduser(),)
        if not candidates[0].is_file():
            raise SystemExit(f"scan_slop.py: {RULES_JSON_ENV} is set to {candidates[0]}, but that file does not exist.")
    else:
        candidates = tuple(path for path in RULES_JSON_CANDIDATES if path.is_file())
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise SystemExit(
                f"scan_slop.py: could not read the rules in {path} ({exc}). "
                "Fix the file, or delete it to use the built-in rules."
            )
        if not isinstance(data, dict) or "line_rules" not in data:
            raise SystemExit(f"scan_slop.py: {path} is not a rules file (it has no \"line_rules\" list).")
        RULES_SOURCE = str(path)
        return data
    RULES_SOURCE = "embedded"
    print(
        "scan_slop.py: rules/rules.json was not found next to the script, so the built-in copy "
        "of the rules is used. Copy the whole skill folder to use or edit rules.json.",
        file=sys.stderr,
    )
    return json.loads(_embedded_rules_text())


_RULES_DATA = _load_rules_json()
_ACTIVE_RULES_PATH: Optional[Path] = (
    Path(RULES_SOURCE).resolve() if RULES_SOURCE and RULES_SOURCE != "embedded" else None
)

LINE_RULES: List[PatternRule] = []
_LINE_RULE_HINTS: Dict[str, Tuple[Tuple[str, ...], bool]] = {}

for _entry in _RULES_DATA.get("line_rules", []):
    if _entry.get("engine") == "ts":
        continue
    _exts = _entry.get("extensions")
    LINE_RULES.append(
        PatternRule(
            rule_id=_entry["rule_id"],
            severity=_entry["severity"],
            category=_entry["category"],
            message=_entry["message"],
            pattern=_compile_json_regex(_entry["pattern"], _entry.get("flags", "")),
            extensions=tuple(_exts) if _exts else None,
        )
    )
    _LINE_RULE_HINTS[_entry["rule_id"]] = (
        tuple(_entry.get("hints", [])),
        bool(_entry.get("hints_ignore_case", False)),
    )

_LINE_RULE_PRECHECKS: List[Tuple[PatternRule, Pattern[str], Tuple[str, ...], bool]] = [
    (
        rule,
        re.compile(rule.pattern.pattern, rule.pattern.flags | re.MULTILINE),
        _LINE_RULE_HINTS.get(rule.rule_id, ((), False))[0],
        _LINE_RULE_HINTS.get(rule.rule_id, ((), False))[1],
    )
    for rule in LINE_RULES
]

# ---------------------------------------------------------------------------
# Same-function request-input taint for Go, PHP, Ruby, Java and Kotlin.
# Driven by `lang_taint` in rules.json; mirrored in src/lib/langTaint.ts.
# ---------------------------------------------------------------------------


@dataclass
class _LangSink:
    rule_id: str
    severity: str
    category: str
    message: str
    pattern: Pattern[str]
    args: object  # "first", "all", "line" or a 0-based argument index
    require_raw: Optional[Pattern[str]]


@dataclass
class _LangTaint:
    name: str
    extensions: Tuple[str, ...]
    comment: Pattern[str]
    scope: Pattern[str]
    assign: List[Pattern[str]]
    param_sources: List[Pattern[str]]
    sources: Pattern[str]
    sanitizers: Pattern[str]
    blank: List[Pattern[str]]
    sinks: List[_LangSink]


def _build_lang_taint(data: Dict[str, object]) -> Dict[str, _LangTaint]:
    base: Dict[str, Dict[str, object]] = {}
    for entry in data.get("taint_sinks", {}).get("js", []):
        base.setdefault(entry["rule_id"], entry)
    out: Dict[str, _LangTaint] = {}
    for name, cfg in (data.get("lang_taint") or {}).items():
        sinks = []
        for s in cfg["sinks"]:
            ref = base[s["rule_id"]]
            sinks.append(
                _LangSink(
                    rule_id=s["rule_id"],
                    severity=s.get("severity", ref["severity"]),
                    category=ref["category"],
                    message=ref["message"],
                    pattern=re.compile(s["pattern"]),
                    args=s.get("args", "all"),
                    require_raw=re.compile(s["require_raw"]) if s.get("require_raw") else None,
                )
            )
        lt = _LangTaint(
            name=name,
            extensions=tuple(cfg["extensions"]),
            comment=re.compile(cfg["comment"]),
            scope=re.compile(cfg["scope"]),
            assign=[re.compile(p) for p in cfg["assign"]],
            param_sources=[re.compile(p) for p in cfg.get("param_sources", [])],
            sources=re.compile(cfg["sources"]),
            sanitizers=re.compile(cfg["sanitizers"]),
            blank=[re.compile(p) for p in cfg.get("blank", [])],
            sinks=sinks,
        )
        for ext in lt.extensions:
            out[ext] = lt
    return out


LANG_TAINT_BY_EXT: Dict[str, _LangTaint] = _build_lang_taint(_RULES_DATA)
_LANG_INTERP_RE = re.compile(r"#\{[^}]*\}|\$\{[^}]*\}|\$[A-Za-z_]\w*")


def _lang_blank_strings(text: str) -> str:
    """Blank string literal contents (keeping `#{...}`, `${...}` and `$name` interpolations)."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            inner = text[i + 1: min(j, n)]
            kept = [" "] * len(inner)
            for m in _LANG_INTERP_RE.finditer(inner):
                kept[m.start(): m.end()] = list(m.group(0))
            out.append(ch + "".join(kept) + (ch if j < n else ""))
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _lang_split_args(text: str, start: int) -> Tuple[List[str], int]:
    """Top-level comma-separated arguments of the call whose `(` is just before `start`, on one line."""
    args: List[str] = []
    depth, cur, i, n = 0, start, start, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append(text[cur:i])
                return args, i
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(text[cur:i])
            cur = i + 1
        i += 1
    args.append(text[cur:])
    return args, n


def _lang_strip_sanitized(expr: str, lt: _LangTaint) -> str:
    cur = expr
    for pat in lt.blank:
        cur = pat.sub(lambda m: " " * len(m.group(0)), cur)
    for _ in range(4):
        m = lt.sanitizers.search(cur)
        if not m:
            break
        _args, end = _lang_split_args(cur, m.end())
        end = min(len(cur), end + 1)
        cur = cur[: m.start()] + " " * (end - m.start()) + cur[end:]
    return cur


def _lang_taint_of(
    expr: str, lt: _LangTaint, tainted: Dict[str, Tuple[int, int]]
) -> Optional[Tuple[Optional[str], int]]:
    clean = _lang_blank_strings(_lang_strip_sanitized(expr, lt))
    if lt.sources.search(clean):
        return (None, 0)
    for name, (line_no, _indent) in tainted.items():
        if re.search(r"(?<![\w$@])" + re.escape(name) + r"(?!\w)", clean):
            return (name, line_no)
    return None


def analyze_lang_taint(rel: str, content: str, lt: _LangTaint) -> List[Finding]:
    hits: List[Finding] = []
    # name -> (line it was tainted on, indentation of that line)
    tainted: Dict[str, Tuple[int, int]] = {}
    for idx, raw_line in enumerate(content.split("\n")):
        line = raw_line.rstrip("\r")
        indent = len(line) - len(line.lstrip(" \t"))
        if lt.comment.search(line):
            continue
        if lt.scope.search(line):
            tainted = {}
        for ps in lt.param_sources:
            for m in ps.finditer(line):
                tainted[m.group(1)] = (idx + 1, indent)
        for sink in lt.sinks:
            m = sink.pattern.search(line)
            if not m:
                continue
            if sink.args == "line":
                arg_text = line
            elif m.end() > 0 and line[m.end() - 1] == "(":
                parts, _end = _lang_split_args(line, m.end())
                if sink.args == "first":
                    arg_text = parts[0]
                elif isinstance(sink.args, int):
                    arg_text = parts[sink.args] if sink.args < len(parts) else ""
                else:
                    arg_text = ",".join(parts)
            else:
                rest = line[m.end():]
                arg_text = rest.split(";", 1)[0] if sink.args != "first" else rest.split(",", 1)[0].split(";", 1)[0]
            if sink.require_raw and not sink.require_raw.search(arg_text):
                continue
            found = _lang_taint_of(arg_text, lt, tainted)
            if found is None:
                continue
            var, src_line = found
            if var is None:
                via, src_line = "", idx + 1
            else:
                via = f" via `{var}` (assigned from request input on line {src_line})"
            hits.append(
                Finding(
                    severity=sink.severity,
                    category=sink.category,
                    rule_id=sink.rule_id,
                    file=rel,
                    line=idx + 1,
                    message=sink.message.format(via=via),
                    snippet=line.strip()[:120],
                    trace=[
                        {"file": rel, "line": src_line, "role": "source", "label": "request input"},
                        {"file": rel, "line": idx + 1, "role": "sink", "label": sink.rule_id},
                    ],
                )
            )
        for pat in lt.assign:
            am = pat.match(line)
            if not am:
                continue
            found = _lang_taint_of(am.group(2), lt, tainted)
            for name in (n.strip() for n in am.group(1).split(",")):
                if not name or name == "_":
                    continue
                if found is not None:
                    prev = tainted.get(name)
                    tainted[name] = (idx + 1, indent if prev is None else min(prev[1], indent))
                elif name in tainted and indent <= tainted[name][1]:
                    # A clean value inside a deeper branch (`if x == "a" { x = "b" }`) does not clear the taint.
                    del tainted[name]
            break
    seen: Set[Tuple[int, str]] = set()
    unique: List[Finding] = []
    for f in hits:
        if (f.line, f.rule_id) not in seen:
            seen.add((f.line, f.rule_id))
            unique.append(f)
    return unique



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


_NON_NEWLINE_RE = re.compile(r"[^\n]")
_JS_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|(?<![:\\])//[^\n]*")


def _blank_slice(text: str) -> str:
    if not text:
        return ""
    if "\n" not in text:
        return " " * len(text)
    return _NON_NEWLINE_RE.sub(" ", text)


def _strip_js_comments(source: str) -> str:
    """Replace JS/TS comments with spaces while preserving line numbers."""
    return _JS_COMMENT_RE.sub(lambda match: _blank_slice(match.group(0)), source)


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


# Calls whose result is a quoted SQL identifier or a number, so interpolating it is safe.
PY_SQL_SAFE_CALL_RE = re.compile(r"(?:^|\.)(?:quote_name|quote_ident|escape_identifier|Identifier|int|float|len)$")


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        func = node.func
        parts = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if isinstance(func, ast.Name):
            parts.append(func.id)
        return ".".join(reversed(parts))
    return ""


def _py_sql_safe_names(tree: ast.AST) -> Set[str]:
    """Names only ever assigned from identifier-quoting or numeric calls (`table = quote_name(t)`)."""
    safe: Set[str] = set()
    unsafe: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if PY_SQL_SAFE_CALL_RE.search(_ast_call_name(node.value)):
                safe.add(name)
            else:
                unsafe.add(name)
    return safe - unsafe


def _py_sql_dynamic_parts(node: ast.AST) -> List[ast.AST]:
    """The non-constant values spliced into an f-string / `+` / `%` / `.format()` SQL expression."""
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod) and isinstance(node.left, (ast.Constant, ast.JoinedStr, ast.BinOp)):
            right = node.right
            vals = list(right.elts) if isinstance(right, ast.Tuple) else [right]
            return _py_sql_dynamic_parts(node.left) + [v for v in vals if not isinstance(v, ast.Constant)]
        out: List[ast.AST] = []
        for side in (node.left, node.right):
            if isinstance(side, (ast.BinOp, ast.JoinedStr)):
                out.extend(_py_sql_dynamic_parts(side))
            elif not isinstance(side, ast.Constant):
                out.append(side)
        return out
    if isinstance(node, ast.Call):
        return [a for a in list(node.args) + [k.value for k in node.keywords] if not isinstance(a, ast.Constant)]
    return []


def _py_sql_part_is_safe(part: ast.AST, safe_names: Set[str]) -> bool:
    if isinstance(part, ast.Name):
        return part.id in safe_names
    # `", ".join(["%s"] * n)`: a run of parameter placeholders.
    if (
        isinstance(part, ast.Call)
        and isinstance(part.func, ast.Attribute)
        and part.func.attr == "join"
        and len(part.args) == 1
    ):
        arg = part.args[0]
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
            arg = arg.left if isinstance(arg.left, ast.List) else arg.right
        if isinstance(arg, ast.List) and all(isinstance(e, ast.Constant) for e in arg.elts):
            return True
    return bool(PY_SQL_SAFE_CALL_RE.search(_ast_call_name(part)))


def analyze_python_ast(rel: str, content: str, lines: List[str]) -> List[Finding]:
    """Run stdlib AST checks on Python modules (ignores comments and string literals)."""
    hits: List[Finding] = []
    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError:
        return hits

    seen: Set[Tuple[str, int]] = set()
    sql_safe_names: Optional[Set[str]] = None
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
                if sql_safe_names is None:
                    sql_safe_names = _py_sql_safe_names(tree)
                parts = _py_sql_dynamic_parts(sql_node)
                if parts and all(_py_sql_part_is_safe(p, sql_safe_names) for p in parts):
                    sql_node = None
            if sql_node is not None and literal and PY_SQL_TEXT_RE.search(literal):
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


_JSX_ON_HANDLER_HINT_RE = re.compile(r"\bon[A-Z][A-Za-z]+\s*=\s*\{")


def analyze_js_ts_multiline(rel: str, content: str, lines: List[str]) -> List[Finding]:
    """Detect multi-line silent catches and no-op handlers after stripping comments."""
    has_catch = "catch" in content
    has_jsx_on = (
        "=>" in content
        and "on" in content
        and "={" in content
        and bool(_JSX_ON_HANDLER_HINT_RE.search(content))
    )
    if not has_catch and not has_jsx_on:
        return []
    hits: List[Finding] = []
    cleaned = _strip_js_comments(content) if ("//" in content or "/*" in content) else content

    if has_catch:
        for match in MULTILINE_SILENT_CATCH_RE.finditer(cleaned):
            if content[match.start(): match.end()] != match.group(0):
                continue  # the block holds a comment explaining why the error is ignored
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

    if has_jsx_on:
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
# Request-input variable tracking (lightweight, repository-wide taint engine)
# ---------------------------------------------------------------------------
# Finds variables assigned from request input (`req.query`, `request.args`, ...),
# follows them through assignments, single-line arrows, callbacks, `res.locals`,
# function parameters, class instances, return values, and cross-file imports
# (ES, CommonJS, Python, tsconfig paths, workspace packages) into 11 sink classes.

TAINT_JS_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

REQUEST_SOURCE_RE = re.compile(
    r"(?<![\w$.])(?:self\s*\.\s*request|req|request|ctx(?:\.request)?)\s*\.\s*"
    r"(?:query|params|body|headers|header|cookies|args|form|formData|values|json|files|data|GET|POST|FILES|COOKIES|META|"
    r"get_json|query_params|path_params|view_args|get|ip|originalUrl|url|nextUrl)\b"
    r"|(?<![\w$.])self\s*\.\s*kwargs\b"
    r"|(?<![\w$.])event\s*(?:\.(?:body|queryStringParameters|pathParameters|headers)\b"
    r"|\[\s*[\"'](?:body|queryStringParameters|pathParameters|headers)[\"']\s*\]"
    r"|\.get\s*\(\s*[\"'](?:body|queryStringParameters|pathParameters|headers)[\"'])"
    r"|\bsearchParams\.get\s*\("
)

PARAM_SOURCE_HINT_RE = re.compile(
    r"@(?:Query|Param|Body|Headers|Req)\s*\("
    r"|@\w*(?:app|router)\.(?:get|post|put|patch|delete|head|options|api_route)\s*\("
    r"|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
    r"|\bexport\s+default\s+(?:async\s+)?function\b[\s\S]{0,160}\b(?:params|searchParams)\b"
    r"|\bdef\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b"
)
_FAST_REQUEST_PRECHECK_RE = re.compile(
    r"\b(?:req|request|ctx(?:\.request)?)\s*\.\s*"
    r"(?:query|params|body|headers|header|cookies|args|form|formData|values|json|files|data|GET|POST|FILES|COOKIES|META|"
    r"get_json|query_params|path_params|view_args|get|ip|originalUrl|url|nextUrl)\b"
    r"|\bself\s*\.\s*kwargs\b"
    r"|\bevent\s*(?:\.(?:body|queryStringParameters|pathParameters|headers)\b|\[\s*[\"']|\.get\s*\(\s*[\"'])"
    r"|\bsearchParams\.get\s*\("
)
_FAST_JS_PARAM_HINT_RE = re.compile(
    r"@(?:Query|Param|Body|Headers|Req)\s*\("
    r"|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
    r"|\bexport\s+default\s+(?:async\s+)?function\b"
)

LAMBDA_EVENT_KEYS = {"body", "queryStringParameters", "pathParameters", "headers"}
NEST_PARAM_DECORATOR_RE = re.compile(r"@(?:Query|Param|Body|Headers|Req)\s*\(")
NEXT_ROUTE_HANDLER_RE = re.compile(r"^\s*export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
NEXT_PAGE_COMPONENT_RE = re.compile(r"^\s*export\s+default\s+(?:async\s+)?function\b")
FASTAPI_ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "api_route"}
DJANGO_HINT_RE = re.compile(
    r"\b(?:django|HttpResponse|HttpResponseRedirect|JsonResponse|render|request\.(?:GET|POST|META|body))\b"
)
FASTAPI_SKIP_PARAMS = {"self", "cls", "request", "response", "background_tasks"}
FASTAPI_SKIP_TYPES = {"Request", "Response", "BackgroundTasks", "Session", "AsyncSession", "WebSocket"}
REQ_IP_RE = re.compile(r"(?<![\w$.])(?:req|request)\.ip\b")
NON_IP_SOURCE_RE = re.compile(
    r"(?<![\w$.])(?:self\s*\.\s*request|req|request|ctx(?:\.request)?)\s*\.\s*"
    r"(?:query|params|body|headers|header|cookies|args|form|formData|values|json|files|data|GET|POST|FILES|COOKIES|META|"
    r"get_json|query_params|path_params|view_args|get|originalUrl|url|nextUrl)\b"
    r"|(?<![\w$.])self\s*\.\s*kwargs\b"
    r"|(?<![\w$.])event\s*(?:\.(?:body|queryStringParameters|pathParameters|headers)\b"
    r"|\[\s*[\"'](?:body|queryStringParameters|pathParameters|headers)[\"']\s*\]"
    r"|\.get\s*\(\s*[\"'](?:body|queryStringParameters|pathParameters|headers)[\"'])"
    r"|\bsearchParams\.get\s*\("
)


def _lower_severity(sev: str) -> str:
    if sev == "Critical":
        return "High"
    if sev == "High":
        return "Medium"
    return "Low"


SANITIZER_RE = re.compile(
    r"(?<![\w$])(?:path\.basename|os\.path\.basename|secure_filename|parseInt|parseFloat|Number|int|float|bool|"
    r"encodeURIComponent|quote|shlex\.quote|uuid\.UUID|DOMPurify\.sanitize|bleach\.clean|html\.escape|markupsafe\.escape|"
    r"(?:[\w$.]+\.)?escape(?:Html|HTML|Attr|Xml|String)?|is[A-Z_]\w*|validate\w*|sanitize\w*|allow\w*|ALLOW\w*|"
    r"\w*[sS]chema\.(?:safe)?[pP]arse|[\w$.]+\.(?:has|includes))\s*\("
)

JS_DECL_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])(.*)$")
JS_DESTRUCT_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+?)?=(?![=>])(.*)$")
JS_REASSIGN_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*\+?=(?![=>])(.*)$")
PY_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::[^=]+)?\+?=(?!=)(.*)$")
PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+\w+")
JS_CALLBACK_BIND_RE = re.compile(
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\.\s*(?:map|forEach|flatMap|filter|some|every)\s*\(\s*"
    r"(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)[^)]*\)|([A-Za-z_$][\w$]*))\s*=>"
)
# `Promise.resolve(x).then((v) => ...)` / `p.then(function (v) {...})`: the callback parameter carries the value.
JS_THEN_BIND_RE = re.compile(
    r"\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*[A-Za-z_$]?[\w$]*\s*\(\s*([A-Za-z_$][\w$]*)[^)]*\)"
    r"|\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*=>|([A-Za-z_$][\w$]*)\s*=>)"
)
# Receivers a `.then` callback binds from: `Promise.resolve(<expr>)` or a plain identifier / property chain.
JS_THEN_RECEIVER_RE = re.compile(r"(?:Promise\s*\.\s*resolve\s*\((.*)\)|([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*))\s*$", re.S)
# Express `router.param('id', (req, res, next, id) => ...)`: the fourth parameter is the route value.
JS_ROUTER_PARAM_RE = re.compile(
    r"\b(?:router|app|[A-Za-z_$][\w$]*[Rr]outer)\s*\.\s*param\s*\(\s*['\"`][^'\"`]*['\"`]\s*,\s*(?:async\s+)?"
    r"(?:function\s*[A-Za-z_$]?[\w$]*\s*)?\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*,\s*([A-Za-z_$][\w$]*)"
)
# Instance fields written from request input (`this.url = req.query.u`, `self.url = request.args['u']`).
FIELD_WRITE_RE = re.compile(r"^\s*(?:this|self)\s*\.\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=(?![=>])(.*)$")
FIELD_READ_RE = re.compile(r"(?<![\w$.])(?:this|self)\s*\.\s*([A-Za-z_$][\w$]*)")
CLASS_DECL_JS_RE = re.compile(r"(?<![\w$.])class\s+[A-Za-z_$][\w$]*[^{]*\{")
CLASS_DECL_PY_RE = re.compile(r"^(\s*)class\s+\w+")


def _class_spans(code_lines: List[str], python: bool) -> List[Tuple[int, int]]:
    """(first, last) line index of every class body, so `this.x` / `self.x` taint stays inside its class."""
    spans: List[Tuple[int, int]] = []
    if python:
        for i, ln in enumerate(code_lines):
            m = CLASS_DECL_PY_RE.match(ln)
            if not m:
                continue
            ind, end = len(m.group(1)), i
            for j in range(i + 1, len(code_lines)):
                t = code_lines[j]
                if not t.strip():
                    continue
                if len(t) - len(t.lstrip()) <= ind:
                    break
                end = j
            spans.append((i, end))
        return spans
    for i, ln in enumerate(code_lines):
        for m in CLASS_DECL_JS_RE.finditer(ln):
            depth, end, j, k = 0, -1, i, m.end() - 1
            while j < len(code_lines) and end < 0:
                row = code_lines[j]
                while k < len(row):
                    if row[k] == "{":
                        depth += 1
                    elif row[k] == "}":
                        depth -= 1
                        if depth == 0:
                            end = j
                            break
                    k += 1
                j, k = j + 1, 0
            spans.append((i, end if end >= 0 else len(code_lines) - 1))
    return spans


def _class_at(spans: List[Tuple[int, int]], idx: int) -> int:
    """Index of the innermost class span containing line `idx`, or -1 outside any class."""
    best, best_start = -1, -1
    for n, (start, end) in enumerate(spans):
        if start <= idx <= end and start >= best_start:
            best, best_start = n, start
    return best
SPREAD_RE = re.compile(r"\.\.\.(?=[A-Za-z_$])")


def _then_receiver(text: str) -> str:
    """The expression a `.then` at the end of `text` is called on (balanced parentheses, identifiers, dots)."""
    k = len(text)
    while k > 0 and text[k - 1].isspace():
        k -= 1
    end = k
    while k > 0:
        ch = text[k - 1]
        if ch == ")":
            depth = 0
            while k > 0:
                c = text[k - 1]
                depth += c == ")"
                depth -= c == "("
                k -= 1
                if depth == 0:
                    break
        elif ch.isalnum() or ch in "_$." or ch.isspace():
            if ch.isspace() and k - 1 > 0 and not (text[k - 2].isalnum() or text[k - 2] in "_$.)"):
                break
            k -= 1
        else:
            break
    return text[k:end].strip()


# Validation guards: an `if` that checks a tainted value against an allowlist, a confined base
# path, a relative-path rule or a regex, and leaves the code path when the check fails, makes
# that value safe for the rest of the block. Checks that do not exit (only log) change nothing.
JS_IF_HEAD_RE = re.compile(r"^\s*(?:\}\s*else\s+)?if\s*\(")
PY_IF_HEAD_RE = re.compile(r"^\s*(?:el)?if\s+(.+?):\s*(.*)$")
JS_EXIT_START_RE = re.compile(r"^\s*(?:return|throw|continue|break)\b")
JS_EXIT_IN_BODY_RE = re.compile(r"(?:^|[;{}\n])\s*(?:return|throw|continue|break)\b")
PY_EXIT_RE = re.compile(r"^\s*(?:return|raise|continue|break|abort\s*\(|flask\.abort\s*\(|sys\.exit\s*\()")
# Values assigned from these calls are resolved paths (safe to confine with startsWith).
RESOLVED_PATH_RE = re.compile(
    r"\b(?:path\.resolve|fs\.realpathSync(?:\.native)?|os\.path\.realpath|os\.path\.abspath|realpath)\s*\("
    r"|\)\s*\.\s*resolve\s*\(\s*\)"
)
# Pattern rules that flag the line building a value; a later exiting guard on it withdraws them.
GUARD_CLEARS_RULES = ("path-traversal-user-input", "ssrf-user-controlled-url", "open-redirect-user-input")
# `u = new URL(v)` / `p = urlparse(v)`: validating the parsed value also validates `v`.
URL_WRAPPER_RE = re.compile(r"^\s*(?:await\s+)?(?:new\s+URL|urlparse|urlsplit|urllib\.parse\.urlparse|URL)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]")


def _guard_condition_validates(cond: str, var: str, python: bool, resolved: Set[str]) -> bool:
    """True when `cond` (raw source of the if condition) is a failed-validation test for `var`."""
    v = re.escape(var)
    attr = r"(?:\s*\.\s*(?:hostname|host|origin|protocol|netloc|scheme))?"
    if python:
        if re.search(rf"\b{v}\b[^:]*?\bnot\s+in\s+[A-Za-z_][\w.]*\s*$", cond.strip()):
            return True  # `urlparse(u).hostname not in ALLOWED`, `name not in OPTIONS`
        if re.search(rf"^\s*not\s+(?:re\.(?:match|fullmatch)|[A-Za-z_][\w.]*\.(?:match|fullmatch))\s*\([^)]*,\s*{v}\s*\)", cond):
            return True
        if re.search(rf"\bnot\s+(?:os\.path\.(?:realpath|abspath)\s*\(\s*{v}\s*\)|{v})\s*\.\s*startswith\s*\(", cond):
            if var in resolved or re.search(rf"os\.path\.(?:realpath|abspath)\s*\(\s*{v}\s*\)", cond):
                return True
            if re.search(r"""startswith\s*\(\s*['"]/['"]\s*\)""", cond) and re.search(rf"""{v}\s*\.\s*startswith\s*\(\s*['"]//['"]""", cond):
                return True
        if re.search(rf"\bnot\s+{v}\s*\.\s*is_relative_to\s*\(", cond) and var in resolved:
            return True
        return False
    if re.search(rf"!\s*[\w$.\[\]'\"]+\s*\.\s*(?:has|includes)\s*\(\s*{v}{attr}\s*\)", cond):
        return True  # `!ALLOWED.has(u.hostname)`, `!['a', 'b'].includes(v)`
    if re.search(rf"!\s*(?:/(?:\\.|[^/\n])+/[a-z]*|[\w$.]+)\s*\.\s*test\s*\(\s*{v}{attr}\s*\)", cond):
        return True  # `!/^[a-z]+$/.test(v)`
    if re.search(rf"!\s*{v}\s*\.\s*match\s*\(", cond):
        return True
    if re.search(rf"!\s*{v}\s*\.\s*startsWith\s*\(", cond):
        if var in resolved:
            return True  # `!p.startsWith(BASE)` after `p = path.resolve(...)`
        if re.search(r"""startsWith\s*\(\s*['"`]/['"`]\s*\)""", cond) and re.search(rf"""{v}\s*\.\s*startsWith\s*\(\s*['"`]//['"`]""", cond):
            return True  # relative-only redirect: `!v.startsWith('/') || v.startsWith('//')`
    if re.fullmatch(rf"""\s*{v}{attr}\s*!==?\s*['"`][^'"`]*['"`](?:\s*&&\s*{v}{attr}\s*!==?\s*['"`][^'"`]*['"`])*\s*""", cond):
        return True  # `v !== 'a' && v !== 'b'`
    return False


def _guard_validated_vars(
    code: str,
    content: str,
    code_lines: List[str],
    line_starts: List[int],
    idx: int,
    python: bool,
    candidates: Iterable[str],
    resolved: Set[str],
) -> List[str]:
    """Names among `candidates` that the `if` on line `idx` validates (with an exiting body)."""
    ln = code_lines[idx]
    if python:
        m = PY_IF_HEAD_RE.match(ln)
        if not m:
            return []
        tail = m.group(2)
        exits = bool(PY_EXIT_RE.match(tail)) if tail.strip() else False
        if not tail.strip():
            indent = len(ln) - len(ln.lstrip())
            for k in range(idx + 1, min(idx + 4, len(code_lines))):
                nxt = code_lines[k]
                if not nxt.strip():
                    continue
                exits = (len(nxt) - len(nxt.lstrip())) > indent and bool(PY_EXIT_RE.match(nxt))
                break
        if not exits:
            return []
        start = line_starts[idx] + ln.index("if") + 2
        cond = content[start: line_starts[idx] + m.end(1)]
    else:
        m = JS_IF_HEAD_RE.match(ln)
        if not m:
            return []
        start = line_starts[idx] + m.end()
        cond_code = _extract_args(code, start, False, False)
        after = start + len(cond_code) + 1
        rest = code[after: after + 600]
        if rest.lstrip().startswith("{"):
            brace = after + rest.index("{")
            body = _extract_args(code, brace + 1, False, False)
            exits = bool(JS_EXIT_IN_BODY_RE.search(body))
        else:
            exits = bool(JS_EXIT_START_RE.match(rest))
        if not exits:
            return []
        cond = content[start: start + len(cond_code)]
    return [v for v in candidates if _name_re(v).search(cond) and _guard_condition_validates(cond, v, python, resolved)]


PY_FOR_LOOP_RE = re.compile(r"^\s*(?:async\s+)?for\s+([A-Za-z_]\w*)\s+in\s+(.+?)\s*:")
PY_COMP_FOR_RE = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^\]\)\}]+)")
LOCALS_WRITE_RE = re.compile(r"^\s*(?:req|res)\.locals\.([A-Za-z_$][\w$]*)\s*=(?!=)(.*)$")
LOCALS_READ_RE = re.compile(r"(?<![\w$.])(?:req|res)\.locals\.([A-Za-z_$][\w$]*)\b")
JS_NEW_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(this\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*new\s+"
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\("
)
PY_INST_ASSIGN_RE = re.compile(
    r"^\s*(self\.[A-Za-z_]\w*|[A-Za-z_]\w*)\s*(?::[^=]+?)?=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\("
)
NEW_INSTANCE_CALL_RE = re.compile(
    r"new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\([^()]*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\("
)
JS_CLASS_RE = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b")
JS_DEFAULT_CLASS_RE = re.compile(r"^\s*export\s+default\s+(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b")
JS_FIELD_NEW_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|readonly|static)\s+)*([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*new\s+"
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\("
)
JS_FIELD_TYPE_RE = re.compile(r"^\s*(?:public|private|protected|readonly)\s+([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\b")
PY_CLASS_HEAD_RE = re.compile(r"^(\s*)class\s+([A-Za-z_]\w*)\b")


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
    require_raw: Optional[Pattern[str]] = None
    skip_if: Optional[Pattern[str]] = None
    skip_if_raw: Optional[Pattern[str]] = None
    extra_sanitizer: Optional[Pattern[str]] = None
    # The sink is ignored in a file whose text matches this (for example an ORM import for `session.get`).
    skip_if_file: Optional[Pattern[str]] = None


_SHARED_PATTERNS = _RULES_DATA.get("shared_patterns", {})
NOSQL_COERCE_RE = _compile_json_regex(_SHARED_PATTERNS["nosql_coerce_js"])
PY_NOSQL_COERCE_RE = _compile_json_regex(_SHARED_PATTERNS["nosql_coerce_py"])


def _build_taint_sinks(entries: List[dict]) -> List[TaintSink]:
    sinks: List[TaintSink] = []
    for entry in entries:
        sinks.append(
            TaintSink(
                rule_id=entry["rule_id"],
                severity=entry["severity"],
                category=entry["category"],
                message=entry["message"],
                pattern=_compile_json_regex(entry["pattern"], entry.get("flags", "")),
                first_arg_only=bool(entry.get("first_arg_only", True)),
                until_eol=bool(entry.get("until_eol", False)),
                require=(
                    _compile_json_regex(entry["require"], entry.get("require_flags", ""))
                    if entry.get("require")
                    else None
                ),
                require_raw=(
                    _compile_json_regex(entry["require_raw"], entry.get("require_raw_flags", ""))
                    if entry.get("require_raw")
                    else None
                ),
                skip_if_file=(
                    _compile_json_regex(entry["skip_if_file"], entry.get("skip_if_file_flags", ""))
                    if entry.get("skip_if_file")
                    else None
                ),
                skip_if=(
                    _compile_json_regex(entry["skip_if"], entry.get("skip_if_flags", ""))
                    if entry.get("skip_if")
                    else None
                ),
                skip_if_raw=(
                    _compile_json_regex(entry["skip_if_raw"], entry.get("skip_if_raw_flags", ""))
                    if entry.get("skip_if_raw")
                    else None
                ),
                extra_sanitizer=(
                    _compile_json_regex(entry["extra_sanitizer"], entry.get("extra_sanitizer_flags", ""))
                    if entry.get("extra_sanitizer")
                    else None
                ),
            )
        )
    return sinks


JS_TAINT_SINKS: List[TaintSink] = _build_taint_sinks(_RULES_DATA.get("taint_sinks", {}).get("js", []))
PY_TAINT_SINKS: List[TaintSink] = _build_taint_sinks(_RULES_DATA.get("taint_sinks", {}).get("py", []))

# Vue / Svelte single-file components: only `<script>` blocks are code; route values are request input,
# and template HTML bindings (`v-html="x"`, `{@html x}`) are XSS sinks checked once the script has run.
SFC_EXTS = {".vue", ".svelte"}
SFC_SCRIPT_RE = re.compile(r"(<script\b[^>]*>)(.*?)(</script\s*>)", re.S | re.I)
SFC_ROUTE_SOURCE_RE = re.compile(
    r"(?<![\w$.])(?:useRoute\s*\(\s*\)|\$route|route)(?=\s*\.\s*(?:query|params)\b)"
    r"|(?<![\w$.])\$?page(?=\s*\.\s*url\s*\.\s*searchParams\b)"
)
SFC_REACTIVE_LABEL_RE = re.compile(r"(?m)(?<=^)[ \t]*\$:[ \t]*")
SFC_HTML_SINK_RE = re.compile(r"""\bv-html\s*=\s*(?:"([^"]*)"|'([^']*)')|\{@html\s+([^}]*)\}""")
SFC_XSS_SINK = TaintSink(
    rule_id="xss-user-input",
    severity="High",
    category="Security & API",
    message="Template HTML binding renders route input{via} (XSS); sanitize with `DOMPurify.sanitize()` or bind as text",
    pattern=re.compile(r"(?!x)x"),
)


def _sfc_prepare(content: str) -> Tuple[str, List[Tuple[int, str]]]:
    """Blank all but `<script>` bodies (same length and lines), mark route sources, collect template HTML sinks."""
    keep = [False] * len(content)
    for m in SFC_SCRIPT_RE.finditer(content):
        for k in range(m.start(2), m.end(2)):
            keep[k] = True
    chars = [c if keep[i] or c == "\n" else " " for i, c in enumerate(content)]
    code = "".join(chars)
    code = SFC_ROUTE_SOURCE_RE.sub(lambda m: "req".ljust(len(m.group(0))), code)
    code = SFC_REACTIVE_LABEL_RE.sub(lambda m: " " * len(m.group(0)), code)  # Svelte `$: x = ...`
    sinks: List[Tuple[int, str]] = []
    for m in SFC_HTML_SINK_RE.finditer(content):
        if keep[m.start()]:
            continue
        expr = next(g for g in m.groups() if g is not None)
        sinks.append((content.count("\n", 0, m.start()), expr))
    return code, sinks


_JS_CODE_TOKEN_RE = re.compile(r"['\"`/]")
_JS_CODE_TOKEN_BRACE_RE = re.compile(r"[{}'\"`/]")
_PY_CODE_TOKEN_RE = re.compile(r"[#'\"]")
_PY_CODE_TOKEN_BRACE_RE = re.compile(r"[{}#'\"]")
_LAMBDA_KEY_PREFIX_RE = re.compile(r"(?<![\w$.])event\s*(?:\[\s*|\.get\s*\(\s*)$")
_REGEX_BODY_RE = re.compile(r"\\[\s\S]?|[\[\]/\n]")
_STR_SCAN_CACHE: Dict[Tuple[str, bool, bool, bool], Pattern[str]] = {}


def _get_str_scan_re(quote: str, triple: bool, template: bool, python: bool) -> Pattern[str]:
    key = (quote, triple, template, python)
    pat = _STR_SCAN_CACHE.get(key)
    if pat is not None:
        return pat
    alts = [r"\\[\s\S]?"]
    if triple:
        alts.append(re.escape(quote * 3))
    else:
        alts.append(re.escape(quote))
        if quote != "`":
            alts.append(r"\n")
    if template:
        if quote == "`":
            alts.append(r"\$\{")
        elif python:
            alts.append(r"\{\{|\{")
    pat = re.compile("|".join(alts))
    _STR_SCAN_CACHE[key] = pat
    return pat


def _blank_non_code(source: str, python: bool) -> str:
    """Blank comments and string-literal text (keeping newlines and offsets) while keeping
    the code inside JS template `${...}` and Python f-string `{...}` interpolations."""
    parts: List[str] = []
    n = len(source)

    def skip_code(i: int, stop_brace: bool) -> int:
        depth = 0
        token_re = (
            (_PY_CODE_TOKEN_BRACE_RE if stop_brace else _PY_CODE_TOKEN_RE)
            if python
            else (_JS_CODE_TOKEN_BRACE_RE if stop_brace else _JS_CODE_TOKEN_RE)
        )
        while i < n:
            m = token_re.search(source, i)
            if m is None:
                parts.append(source[i:n])
                return n
            pos = m.start()
            if pos > i:
                parts.append(source[i:pos])
            i = pos
            ch = source[i]
            if stop_brace:
                if ch == "{":
                    depth += 1
                    parts.append("{")
                    i += 1
                    continue
                if ch == "}":
                    if depth == 0:
                        return i
                    depth -= 1
                    parts.append("}")
                    i += 1
                    continue
            if python and ch == "#":
                j = source.find("\n", i)
                j = n if j == -1 else j
                parts.append(" " * (j - i))
                i = j
                continue
            if not python and ch == "/":
                nxt = source[i + 1] if i + 1 < n else ""
                if nxt == "/":
                    j = source.find("\n", i + 2)
                    j = n if j == -1 else j
                    parts.append(" " * (j - i))
                    i = j
                    continue
                if nxt == "*":
                    j = source.find("*/", i + 2)
                    j = n if j == -1 else j + 2
                    parts.append(_blank_slice(source[i:j]))
                    i = j
                    continue
                k = i - 1
                while k >= 0 and source[k] in " \t":
                    k -= 1
                if k < 0 or source[k] in "(,=:[!&|?{};\n":
                    j = i + 1
                    in_class = False
                    found_end = -1
                    while j < n:
                        rm = _REGEX_BODY_RE.search(source, j)
                        if rm is None:
                            break
                        tok = rm.group(0)
                        if tok[0] == "\\":
                            j = rm.end()
                            continue
                        if tok == "\n":
                            break
                        if tok == "[":
                            in_class = True
                        elif tok == "]":
                            in_class = False
                        elif tok == "/" and not in_class:
                            found_end = rm.start()
                            break
                        j = rm.end()
                    if found_end != -1:
                        parts.append("/")
                        parts.append(_blank_slice(source[i + 1:found_end]))
                        parts.append("/")
                        i = found_end + 1
                        continue
                parts.append("/")
                i += 1
                continue
            if ch == "`" and not python:
                i = skip_string(i, "`", template=True)
                continue
            if ch == '"' or ch == "'":
                fmt = False
                if python:
                    k = i - 1
                    while k >= 0 and source[k].isalpha() and i - k <= 2:
                        if source[k] in "fF":
                            fmt = True
                        k -= 1
                i = skip_string(i, ch, template=fmt)
                continue
            parts.append(ch)
            i += 1
        return i

    def skip_string(i: int, quote: str, template: bool) -> int:
        triple = python and source.startswith(quote * 3, i)
        closer = quote * 3 if triple else quote
        parts.append(closer)
        j = i + len(closer)
        start_text = j
        scan_re = _get_str_scan_re(quote, triple, template, python)
        while j < n:
            m = scan_re.search(source, j)
            if m is None:
                parts.append(_blank_slice(source[start_text:n]))
                return n
            pos = m.start()
            tok = m.group(0)
            if tok[0] == "\\":
                j = m.end()
                continue
            if tok == closer:
                inner = source[start_text:pos]
                keep_lambda_key = (
                    not triple
                    and quote != "`"
                    and inner in LAMBDA_EVENT_KEYS
                    and bool(_LAMBDA_KEY_PREFIX_RE.search(source[max(0, i - 24):i]))
                )
                parts.append(inner if keep_lambda_key else _blank_slice(inner))
                parts.append(closer)
                return m.end()
            if tok == "\n":
                parts.append(_blank_slice(source[start_text:pos]))
                return pos
            if tok == "${":
                parts.append(_blank_slice(source[start_text:pos]))
                parts.append("${")
                end = skip_code(pos + 2, True)
                if end < n:
                    parts.append(source[end])
                    j = end + 1
                    start_text = j
                    continue
                return n
            if tok == "{{":
                j = pos + 2
                continue
            if tok == "{":
                parts.append(_blank_slice(source[start_text:pos]))
                parts.append("{")
                end = skip_code(pos + 1, True)
                if end < n:
                    parts.append(source[end])
                    j = end + 1
                    start_text = j
                    continue
                return n
            j = m.end()
        parts.append(_blank_slice(source[start_text:n]))
        return n

    skip_code(0, False)
    return "".join(parts)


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
    cur: List[str] = []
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


def _split_js_statements(ln: str) -> List[Tuple[int, str]]:
    """Split a blanked JS/TS line into `(col_offset, statement)` segments, unwrapping
    inline single-line arrow/function block bodies `{ stmt1; stmt2; }`."""
    out: List[Tuple[int, str]] = []

    def split_semi(text: str, base: int) -> None:
        depth_p = 0
        depth_b = 0
        depth_c = 0
        start = 0
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "(":
                depth_p += 1
            elif ch == ")":
                depth_p = max(0, depth_p - 1)
            elif ch == "[":
                depth_b += 1
            elif ch == "]":
                depth_b = max(0, depth_b - 1)
            elif ch == "{":
                if depth_c == 0:
                    prefix = text[start:i]
                    if re.search(r"(?:=>|\bfunction\b[^{;]*\))\s*$", prefix):
                        # Find matching closing brace on the same line
                        k = i + 1
                        sub = 1
                        while k < n and sub > 0:
                            if text[k] == "{":
                                sub += 1
                            elif text[k] == "}":
                                sub -= 1
                            k += 1
                        if sub == 0:
                            inner = text[i + 1: k - 1]
                            if ";" in inner:
                                if prefix.strip():
                                    out.append((base + start, prefix))
                                split_semi(inner, base + i + 1)
                                start = k
                                i = k
                                continue
                depth_c += 1
            elif ch == "}":
                depth_c = max(0, depth_c - 1)
            elif ch == ";" and depth_p == 0 and depth_b == 0 and depth_c == 0:
                seg = text[start:i]
                if seg.strip():
                    out.append((base + start, seg))
                start = i + 1
            i += 1
        tail = text[start:]
        if tail.strip():
            out.append((base + start, tail))

    if ";" not in ln:
        return [(0, ln)]
    split_semi(ln, 0)
    return out if out else [(0, ln)]


@dataclass
class _FuncInfo:
    """One function in the file: parameters (each a list of bound names) and body line range."""

    name: str
    params: List[List[str]]
    param_labels: List[str]
    start: int  # 0-based first line of the body region
    end: int  # 0-based last line (inclusive)
    expr_body: Optional[str] = None
    source_param_names: Set[str] = field(default_factory=set)
    class_name: Optional[str] = None


TraceStep = Tuple[str, int, str, str]  # (file, 1-based line, role, label)


@dataclass
class _FuncSummary:
    # param index -> [(sink, sink file, sink line 0-based, param label, inner call chain, inner trace steps)]
    param_sinks: Dict[int, List[Tuple["TaintSink", str, int, str, Tuple[str, ...], Tuple[TraceStep, ...]]]]
    param_returns: Set[int]
    returns_source: bool
    return_line: int = 0


JS_FUNC_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("
)
JS_FUNC_EXPR_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(?:async\s+)?"
    r"(?:function\b[^(]*\(|\(|([A-Za-z_$][\w$]*)\s*=>)"
)
JS_EXPORTS_FUNC_RE = re.compile(
    r"^\s*(?:module\.exports|(?:module\.)?exports\.([A-Za-z_$][\w$]*)|export\s+default)\s*=?\s*(?:async\s+)?"
    r"(?:function\b\s*\*?\s*[A-Za-z_$]?[\w$]*\s*\(|\(|([A-Za-z_$][\w$]*)\s*=>)"
)
JS_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|async|readonly|override)\s+)*([A-Za-z_$][\w$]*)\s*\("
)
JS_NOT_METHODS = {"if", "for", "while", "switch", "catch", "function", "return", "with", "else", "do", "typeof", "await", "new"}


def _js_param_names(param: str) -> List[str]:
    param = re.sub(r"^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+", "", param.strip()).strip()
    if not param:
        return []
    param = re.split(r"(?<![=!<>])=(?![=>])", param, maxsplit=1)[0].strip()
    if param.startswith(("{", "[")):
        open_ch = param[0]
        close_ch = "}" if open_ch == "{" else "]"
        depth = 0
        close_idx = -1
        for k, ch in enumerate(param):
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    close_idx = k
                    break
        inner = param[1:close_idx] if close_idx != -1 else param[1:]
        names: List[str] = []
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


def _find_js_functions(
    code: str, code_lines: List[str], line_starts: List[int]
) -> Tuple[List[_FuncInfo], Dict[str, str], Set[str], Optional[str]]:
    funcs: List[_FuncInfo] = []
    this_fields: Dict[str, str] = {}
    classes: Set[str] = set()
    default_class: Optional[str] = None
    class_ranges: List[Tuple[str, int, int]] = []

    for idx, ln in enumerate(code_lines):
        cm = JS_CLASS_RE.match(ln)
        if cm:
            cname = cm.group(1)
            classes.add(cname)
            if JS_DEFAULT_CLASS_RE.match(ln):
                default_class = cname
            brace = code.find("{", line_starts[idx] + cm.end())
            if brace != -1:
                end_abs = brace + 1 + len(_extract_args(code, brace + 1, False, False))
                class_ranges.append((cname, idx, code.count("\n", 0, end_abs)))
            continue
        fm = JS_FIELD_NEW_RE.match(ln)
        if fm:
            this_fields[fm.group(1)] = fm.group(2)
        else:
            ft = JS_FIELD_TYPE_RE.match(ln)
            if ft and ft.group(2)[:1].isupper():
                this_fields[ft.group(1)] = ft.group(2)

    def enclosing_class(line_idx: int) -> Optional[str]:
        for cname, cstart, cend in class_ranges:
            if cstart < line_idx <= cend:
                return cname
        return None

    for idx, ln in enumerate(code_lines):
        name = None
        paren_at = -1
        single_param = None
        m = JS_FUNC_DECL_RE.match(ln)
        if m:
            name, paren_at = m.group(1), m.end() - 1
        else:
            m = JS_FUNC_EXPR_RE.match(ln) or JS_EXPORTS_FUNC_RE.match(ln)
            if m:
                name = m.group(1) or "default"
                if m.group(2):
                    single_param = m.group(2)
                else:
                    paren_at = m.end() - 1
            else:
                m = JS_METHOD_RE.match(ln)
                if m and m.group(1) not in JS_NOT_METHODS:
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
        raw_parts = _split_top_level(params_text)
        cls_name = enclosing_class(idx)
        if name == "constructor" and cls_name:
            for raw_part in raw_parts:
                cleaned = re.sub(r"^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+", "", raw_part).strip()
                pm = re.match(
                    r"(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\b",
                    cleaned,
                )
                if pm and pm.group(2)[:1].isupper():
                    this_fields[pm.group(1)] = pm.group(2)
        params = [_js_param_names(p) for p in raw_parts]
        source_param_names: Set[str] = set()
        for raw_part, names_for_part in zip(raw_parts, params):
            if NEST_PARAM_DECORATOR_RE.search(raw_part):
                source_param_names.update(names_for_part)
        if NEXT_ROUTE_HANDLER_RE.match(ln) and len(params) >= 2:
            source_param_names.update(params[1])
        elif NEXT_PAGE_COMPONENT_RE.match(ln) and len(params) >= 1:
            for nm in params[0]:
                if nm in {"params", "searchParams"}:
                    source_param_names.add(nm)
        labels = [
            re.sub(r"^(?:@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*)+", "", p.strip()).strip().split("=")[0].split(":")[0].strip() or "?"
            for p in raw_parts
        ]
        funcs.append(_FuncInfo(name, params, labels, idx, end_line, expr_body, source_param_names, cls_name))
    return funcs, this_fields, classes, default_class


def _find_py_functions(content: str) -> Tuple[List[_FuncInfo], Dict[str, str], Set[str]]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return [], {}, set()
    is_django = bool(DJANGO_HINT_RE.search(content))
    funcs: List[_FuncInfo] = []
    this_fields: Dict[str, str] = {}
    classes: Set[str] = set()

    def attr_chain(expr: ast.expr) -> Optional[str]:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            parent = attr_chain(expr.value)
            return f"{parent}.{expr.attr}" if parent else None
        return None

    def is_fastapi_route(node: ast.AST) -> bool:
        for dec in getattr(node, "decorator_list", []):
            call = dec if isinstance(dec, ast.Call) else None
            target = call.func if call else dec
            if isinstance(target, ast.Attribute) and target.attr.lower() in FASTAPI_ROUTE_METHODS:
                owner = attr_chain(target.value) or ""
                if owner.lower().endswith(("app", "router")):
                    return True
        return False

    def is_depends_default(default_node: Optional[ast.expr]) -> bool:
        if default_node is None:
            return False
        if isinstance(default_node, ast.Call):
            fn_name = attr_chain(default_node.func) or ""
            if fn_name.split(".")[-1] == "Depends":
                return True
        return False

    def visit(node: ast.AST, cls_name: Optional[str]) -> None:
        if isinstance(node, ast.ClassDef):
            classes.add(node.name)
            for child in node.body:
                visit(child, node.name)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            if node.name == "__init__" and cls_name:
                for stmt in ast.walk(node):
                    if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                        cls_tok = attr_chain(stmt.value.func)
                        if cls_tok:
                            for tgt in stmt.targets:
                                if (
                                    isinstance(tgt, ast.Attribute)
                                    and isinstance(tgt.value, ast.Name)
                                    and tgt.value.id == "self"
                                ):
                                    this_fields[tgt.attr] = cls_tok
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            defaults = [None] * (len(pos_args) - len(node.args.defaults)) + list(node.args.defaults)
            kw_args = list(node.args.kwonlyargs)
            kw_defaults = list(node.args.kw_defaults)

            raw_all = list(zip(pos_args, defaults)) + list(zip(kw_args, kw_defaults))
            if raw_all and raw_all[0][0].arg in {"self", "cls"}:
                raw_all = raw_all[1:]

            fastapi_route = is_fastapi_route(node)
            django_view = is_django and bool(raw_all) and raw_all[0][0].arg == "request"
            source_params: Set[str] = set()
            args: List[str] = []
            for idx_p, (arg_node, def_node) in enumerate(raw_all):
                args.append(arg_node.arg)
                if fastapi_route:
                    ann_name = (attr_chain(arg_node.annotation) or "").split(".")[-1] if arg_node.annotation else ""
                    if (
                        arg_node.arg not in FASTAPI_SKIP_PARAMS
                        and ann_name not in FASTAPI_SKIP_TYPES
                        and not is_depends_default(def_node)
                    ):
                        source_params.add(arg_node.arg)
                elif django_view and idx_p >= 1:
                    source_params.add(arg_node.arg)

            end = getattr(node, "end_lineno", None) or node.body[-1].lineno
            funcs.append(
                _FuncInfo(
                    node.name,
                    [[a] for a in args],
                    args,
                    node.body[0].lineno - 1,
                    end - 1,
                    None,
                    source_params,
                    cls_name,
                )
            )
            for child in node.body:
                if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit(child, cls_name)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, cls_name)

    visit(tree, None)
    return funcs, this_fields, classes


# Unary plus coerces to a number in JS (`findOne(+id)`), so the value can no longer carry an object or a path.
UNARY_PLUS_RE = re.compile(r"(^|[(,=\[:?])(\s*\+(?!\+)\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)")


def _strip_sanitized(expr: str, extra: Optional[Pattern[str]] = None) -> str:
    """Blank sanitizer calls (and their arguments) so values they wrap do not count as tainted."""
    patterns = [SANITIZER_RE] + ([extra] if extra is not None else [])
    cur = expr
    if "+" in cur:
        cur = UNARY_PLUS_RE.sub(lambda m: m.group(1) + " " * len(m.group(2)), cur)
    for pat in patterns:
        if not pat.search(cur):
            continue
        out = list(cur)
        for m in pat.finditer(cur):
            end = min(len(cur), m.end() + len(_extract_args(cur, m.end(), False, False)) + 1)
            for k in range(m.start(), end):
                if out[k] != "\n":
                    out[k] = " "
        cur = "".join(out)
    return cur


def _describe_chain(chain: Tuple[str, ...]) -> str:
    """Readable call path; long chains keep the first two and the last function."""
    if not chain:
        return ""
    names = [f"`{c}()`" for c in chain]
    if len(names) > 4:
        names = names[:2] + [f"{len(chain) - 3} more", names[-1]]
    return ", passed on through " + ", ".join(names)


# --- Repository-wide request-input tracking (functions summarized across imports) ----------------

JS_IMPORT_FROM_RE = re.compile(r"""^\s*import\s+(?!type\b)([^'"]+?)\s+from\s+['"]([^'"]+)['"]""")
JS_REQUIRE_RE = re.compile(
    r"""^\s*(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)"""
)
JS_REEXPORT_RE = re.compile(r"""^\s*export\s+(\*|\{[^}]*\})\s+from\s+['"]([^'"]+)['"]""")
JS_DEFAULT_EXPORT_RE = re.compile(
    r"^\s*(?:export\s+default\s+(?:async\s+)?(?:function\s*\*?\s*)?|module\.exports\s*=\s*)([A-Za-z_$][\w$]*)\s*(?:[;(]|$)"
)
JS_EXPORTS_ALIAS_RE = re.compile(r"^\s*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$")
PY_FROM_IMPORT_RE = re.compile(r"^\s*from\s+(\.*[\w.]*)\s+import\s+(.+)$")
PY_IMPORT_RE = re.compile(r"^\s*import\s+(.+)$")
JS_RESOLVE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
DOTTED_CALL_RE = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\("
)

FuncKey = Tuple[str, str]  # (module path, function name or Class.method)


@dataclass
class _JsResolverConfig:
    base_url: str = ""
    paths: List[Tuple[str, str, List[str]]] = field(default_factory=list)  # (prefix, suffix, targets)
    workspaces: Dict[str, Tuple[str, str]] = field(default_factory=dict)  # pkg_name -> (pkg_dir, entry_rel)


@dataclass
class _Module:
    rel: str
    python: bool
    content: str
    lines: List[str]
    code: str = ""
    code_lines: List[str] = field(default_factory=list)
    line_starts: List[int] = field(default_factory=list)
    funcs: Dict[str, _FuncInfo] = field(default_factory=dict)
    imports: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    namespaces: Dict[str, str] = field(default_factory=dict)
    star_exports: List[str] = field(default_factory=list)
    export_alias: Dict[str, str] = field(default_factory=dict)
    this_fields: Dict[str, str] = field(default_factory=dict)
    classes: Set[str] = field(default_factory=set)
    has_source: bool = False
    sfc_sinks: List[Tuple[int, str]] = field(default_factory=list)


@dataclass
class _WatchCache:
    """In-memory incremental cache for `--watch` mode."""

    file_entries: Dict[str, Tuple[int, int, List[Finding], Dict[int, Dict[str, str]], List[str], Optional[Tuple[str, str, List[str], str]]]] = field(default_factory=dict)
    parsed_modules: Dict[str, Tuple[Tuple[int, int], _Module]] = field(default_factory=dict)
    summaries: Dict[FuncKey, _FuncSummary] = field(default_factory=dict)
    static_cache_hits: int = 0
    taint_parse_hits: int = 0
    taint_summary_hits: int = 0


def _posix_norm(path: str) -> str:
    parts: List[str] = []
    for part in path.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def _parse_jsonc(raw: str) -> Optional[Dict[str, object]]:
    """Parse JSON with `//`, `/* */` comments and trailing commas."""
    out: List[str] = []
    i = 0
    n = len(raw)
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if raw.startswith("//", i):
            j = raw.find("\n", i + 2)
            i = n if j == -1 else j
            continue
        if raw.startswith("/*", i):
            j = raw.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(ch)
        i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        return None


def _build_js_resolver_config(config_files: Dict[str, str]) -> _JsResolverConfig:
    cfg = _JsResolverConfig()
    for name in ("tsconfig.json", "jsconfig.json"):
        raw = config_files.get(name)
        if not raw:
            continue
        data = _parse_jsonc(raw)
        if not data:
            continue
        comp = data.get("compilerOptions")
        if not isinstance(comp, dict):
            continue
        base_url = comp.get("baseUrl")
        if isinstance(base_url, str):
            cfg.base_url = _posix_norm(base_url)
        paths_obj = comp.get("paths")
        if isinstance(paths_obj, dict):
            for pat, targets in paths_obj.items():
                if not isinstance(pat, str) or not isinstance(targets, list):
                    continue
                str_targets = [t for t in targets if isinstance(t, str)]
                if not str_targets:
                    continue
                if "*" in pat:
                    pre, suf = pat.split("*", 1)
                else:
                    pre, suf = pat, ""
                cfg.paths.append((pre, suf, str_targets))
        break

    root_pkg = _parse_jsonc(config_files.get("package.json", "")) if "package.json" in config_files else None
    ws_globs: List[str] = []
    if isinstance(root_pkg, dict):
        ws = root_pkg.get("workspaces")
        if isinstance(ws, list):
            ws_globs = [w for w in ws if isinstance(w, str)]
        elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
            ws_globs = [w for w in ws["packages"] if isinstance(w, str)]

    for rel, raw in config_files.items():
        if rel == "package.json" or not rel.endswith("/package.json"):
            continue
        pkg_dir = rel[: -len("/package.json")]
        if ws_globs and not any(fnmatch.fnmatch(pkg_dir, g.rstrip("/")) for g in ws_globs):
            continue
        pkg = _parse_jsonc(raw)
        if not isinstance(pkg, dict):
            continue
        pkg_name = pkg.get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            continue
        entry = ""
        exports = pkg.get("exports")
        if isinstance(exports, str):
            entry = exports
        elif isinstance(exports, dict):
            dot = exports.get(".")
            if isinstance(dot, str):
                entry = dot
            elif isinstance(dot, dict):
                for key in ("import", "default", "require", "types"):
                    val = dot.get(key)
                    if isinstance(val, str):
                        entry = val
                        break
        if not entry:
            for key in ("source", "module", "main"):
                val = pkg.get(key)
                if isinstance(val, str):
                    entry = val
                    break
        cfg.workspaces[pkg_name] = (pkg_dir, entry)

    return cfg


def _try_js_bases(bases: List[str], known: Set[str]) -> Optional[str]:
    for base in bases:
        candidates = [base] + [base + e for e in JS_RESOLVE_EXTS] + [f"{base}/index{e}" for e in JS_RESOLVE_EXTS]
        if base.endswith((".js", ".mjs", ".cjs")):
            stem = base.rsplit(".", 1)[0]
            candidates += [stem + ".ts", stem + ".tsx"]
        for cand in candidates:
            if cand in known:
                return cand
    return None


def _resolve_js_spec(importer: str, spec: str, known: Set[str], cfg: Optional[_JsResolverConfig] = None) -> Optional[str]:
    bases: List[str] = []
    if spec.startswith("."):
        bases.append(_posix_norm(str(Path(importer).parent / spec)))
    else:
        if cfg is not None:
            for pre, suf, targets in cfg.paths:
                if suf == "" and spec == pre:
                    for tgt in targets:
                        joined = f"{cfg.base_url}/{tgt}" if cfg.base_url else tgt
                        bases.append(_posix_norm(joined))
                elif spec.startswith(pre) and (not suf or spec.endswith(suf)):
                    mid = spec[len(pre): len(spec) - len(suf) if suf else len(spec)]
                    for tgt in targets:
                        replaced = tgt.replace("*", mid)
                        joined = f"{cfg.base_url}/{replaced}" if cfg.base_url else replaced
                        bases.append(_posix_norm(joined))
            for pkg_name, (pkg_dir, entry) in cfg.workspaces.items():
                if spec == pkg_name:
                    if entry:
                        bases.append(_posix_norm(f"{pkg_dir}/{entry}"))
                    bases.append(_posix_norm(f"{pkg_dir}/src/index"))
                    bases.append(_posix_norm(f"{pkg_dir}/index"))
                elif spec.startswith(pkg_name + "/"):
                    sub = spec[len(pkg_name) + 1:]
                    bases.append(_posix_norm(f"{pkg_dir}/{sub}"))
                    bases.append(_posix_norm(f"{pkg_dir}/src/{sub}"))
            if cfg.base_url and not spec.startswith("/"):
                bases.append(_posix_norm(f"{cfg.base_url}/{spec}"))
        if spec.startswith(("@/", "~/")):
            bases.extend([_posix_norm(spec[2:]), _posix_norm("src/" + spec[2:])])
        elif spec.startswith("/"):
            bases.append(_posix_norm(spec))
    if not bases:
        return None
    return _try_js_bases(bases, known)


def _resolve_py_module(importer: str, module: str, known: Set[str]) -> Optional[str]:
    if module.startswith("."):
        dots = len(module) - len(module.lstrip("."))
        base = Path(importer).parent
        for _ in range(dots - 1):
            base = base.parent
        rest = module.lstrip(".")
        roots = [str(base / rest.replace(".", "/")) if rest else str(base)]
    else:
        rel_path = module.replace(".", "/")
        roots = [rel_path]
        parent = Path(importer).parent
        while str(parent) not in ("", "."):
            roots.append(str(parent / rel_path))
            parent = parent.parent
        roots.append("src/" + rel_path)
    for root in roots:
        root = _posix_norm(root)
        for cand in (root + ".py", root + "/__init__.py"):
            if cand in known:
                return cand
    return None


def _parse_imports(mod: _Module, known: Set[str], cfg: _JsResolverConfig) -> None:
    """Fill a module's import, namespace, re-export and export-alias tables."""
    lines = mod.lines
    if mod.python:
        if "import" not in mod.content:
            return
    else:
        if "import" not in mod.content and "require" not in mod.content and "export" not in mod.content:
            return
    for idx, raw in enumerate(lines):
        if mod.python:
            if "import" not in raw:
                continue
            m = PY_FROM_IMPORT_RE.match(raw)
            if m:
                names_text = m.group(2)
                k = idx
                if "(" in names_text:
                    while ")" not in names_text and k + 1 < len(lines) and k - idx < 40:
                        k += 1
                        names_text += " " + lines[k]
                names_text = names_text.split("#", 1)[0].replace("(", " ").replace(")", " ").replace("\\", " ")
                module = m.group(1)
                target = _resolve_py_module(mod.rel, module, known)
                for part in names_text.split(","):
                    bits = part.split()
                    if not bits:
                        continue
                    if bits[0] == "*":
                        if target:
                            mod.star_exports.append(target)
                        continue
                    remote = bits[0]
                    local = bits[2] if len(bits) >= 3 and bits[1] == "as" else remote
                    sub_spec = f"{module}.{remote}" if module.strip(".") else f"{module}{remote}"
                    submodule = _resolve_py_module(mod.rel, sub_spec, known)
                    if submodule and submodule != target:
                        mod.namespaces[local] = submodule
                    elif target:
                        mod.imports[local] = (target, remote)
                continue
            m = PY_IMPORT_RE.match(raw)
            if m and not raw.lstrip().startswith("import ("):
                for part in m.group(1).split("#", 1)[0].split(","):
                    bits = part.split()
                    if not bits:
                        continue
                    target = _resolve_py_module(mod.rel, bits[0], known)
                    if target:
                        local = bits[2] if len(bits) >= 3 and bits[1] == "as" else bits[0]
                        mod.namespaces[local] = target
            continue

        if "import" not in raw and "require" not in raw and "export" not in raw:
            continue
        m = JS_IMPORT_FROM_RE.match(raw)
        if m:
            target = _resolve_js_spec(mod.rel, m.group(2), known, cfg)
            if not target:
                continue
            clause = m.group(1).strip()
            ns = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
            if ns:
                mod.namespaces[ns.group(1)] = target
            named = re.search(r"\{([^}]*)\}", clause)
            if named:
                for part in named.group(1).split(","):
                    bits = part.replace("type ", " ").split()
                    if not bits:
                        continue
                    remote = bits[0]
                    local = bits[2] if len(bits) >= 3 and bits[1] == "as" else remote
                    mod.imports[local] = (target, remote)
            default = re.match(r"([A-Za-z_$][\w$]*)\s*(?:,|$)", clause)
            if default and not clause.startswith(("{", "*")):
                mod.imports[default.group(1)] = (target, "default")
            continue
        m = JS_REQUIRE_RE.match(raw)
        if m:
            target = _resolve_js_spec(mod.rel, m.group(2), known, cfg)
            if not target:
                continue
            binding = m.group(1)
            if binding.startswith("{"):
                for part in binding.strip("{}").split(","):
                    part = part.strip()
                    if not part:
                        continue
                    remote, _, local = part.partition(":")
                    mod.imports[(local or remote).strip()] = (target, remote.strip())
            else:
                mod.namespaces[binding] = target
                mod.imports[binding] = (target, "default")
            continue
        m = JS_REEXPORT_RE.match(raw)
        if m:
            target = _resolve_js_spec(mod.rel, m.group(2), known, cfg)
            if not target:
                continue
            if m.group(1) == "*":
                mod.star_exports.append(target)
            else:
                for part in m.group(1).strip("{}").split(","):
                    bits = part.split()
                    if not bits:
                        continue
                    remote = bits[0]
                    exported = bits[2] if len(bits) >= 3 and bits[1] == "as" else remote
                    mod.imports[exported] = (target, remote)
            continue
        m = JS_DEFAULT_EXPORT_RE.match(raw)
        if m and m.group(1) not in ("function", "class", "async"):
            mod.export_alias["default"] = m.group(1)
            continue
        m = JS_EXPORTS_ALIAS_RE.match(raw)
        if m:
            mod.export_alias[m.group(1)] = m.group(2)
            continue
        m = re.match(r"^\s*module\.exports\s*=\s*\{([^}]*)\}", raw)
        if m:
            for part in m.group(1).split(","):
                key, _, val = part.partition(":")
                key, val = key.strip(), (val or key).strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", key) and re.fullmatch(r"[A-Za-z_$][\w$]*", val):
                    mod.export_alias[key] = val


def analyze_request_taint(rel: str, content: str, lines: List[str], ext: str) -> List[Finding]:
    return analyze_request_taint_full(rel, content, lines, ext)[0]


def analyze_request_taint_full(
    rel: str, content: str, lines: List[str], ext: str
) -> Tuple[List[Finding], Set[Tuple[int, str]]]:
    """Single-file entry point (the repository scan uses `analyze_repository_taint`)."""
    findings, cleared = analyze_repository_taint([(rel, content, lines, ext)])
    return [f for f in findings if f.file == rel], cleared.get(rel, set())


def analyze_repository_taint(
    files: List[Tuple[str, str, List[str], str]],
    *,
    cache: Optional[_WatchCache] = None,
    file_sigs: Optional[Dict[str, Tuple[int, int]]] = None,
    changed_files: Optional[Set[str]] = None,
) -> Tuple[List[Finding], Dict[str, Set[Tuple[int, str]]]]:
    """Track request input across functions, class instances, callbacks, locals, and files."""
    modules: Dict[str, _Module] = {}
    config_files: Dict[str, str] = {}
    for rel, content, lines, ext in files:
        norm_rel = _posix_norm(rel)
        base_name = Path(norm_rel).name
        if base_name in {"tsconfig.json", "jsconfig.json", "package.json"}:
            config_files[norm_rel] = content
            continue
        if ext == ".py" or ext in TAINT_JS_EXTS or ext in SFC_EXTS:
            if ext in SFC_EXTS:
                sfc_code, sfc_sinks = _sfc_prepare(content)
                modules[norm_rel] = _Module(rel=norm_rel, python=False, content=sfc_code, lines=lines, sfc_sinks=sfc_sinks)
            else:
                modules[norm_rel] = _Module(rel=norm_rel, python=ext == ".py", content=content, lines=lines)
    if not modules:
        return [], {}
    known = set(modules)
    resolver_cfg = _build_js_resolver_config(config_files)
    for mod in modules.values():
        _parse_imports(mod, known, resolver_cfg)

    _locals_write_re = re.compile(r"(?:req|res)\.locals\.[A-Za-z_$][\w$]*\s*=(?!=)")
    _locals_any_re = re.compile(r"(?:req|res)\.locals\.[A-Za-z_$][\w$]*")
    any_locals_writers = any(
        not m.python and ".locals." in m.content and _locals_write_re.search(m.content)
        for m in modules.values()
    )

    importers: Dict[str, Set[str]] = {}
    for rel, mod in modules.items():
        for target in {t for t, _ in mod.imports.values()} | set(mod.namespaces.values()) | set(mod.star_exports):
            importers.setdefault(target, set()).add(rel)

    seeds: Set[str] = set()
    stack: List[str] = []
    for rel, mod in modules.items():
        c = mod.content
        if _FAST_REQUEST_PRECHECK_RE.search(c) and REQUEST_SOURCE_RE.search(c):
            stack.append(rel)
        elif mod.python:
            if ("@" in c or "def " in c) and PARAM_SOURCE_HINT_RE.search(c):
                stack.append(rel)
        elif (
            (
                "@" in c
                and ("@Query" in c or "@Param" in c or "@Body" in c or "@Headers" in c or "@Req" in c)
            )
            or (
                "export " in c
                and "function" in c
                and (
                    "params" in c
                    or "searchParams" in c
                    or "GET" in c
                    or "POST" in c
                    or "PUT" in c
                    or "PATCH" in c
                    or "DELETE" in c
                    or "HEAD" in c
                    or "OPTIONS" in c
                )
            )
        ) and _FAST_JS_PARAM_HINT_RE.search(c) and PARAM_SOURCE_HINT_RE.search(c):
            stack.append(rel)
        elif any_locals_writers and ".locals." in c and _locals_any_re.search(c):
            stack.append(rel)
        elif not mod.python and ".param" in c and JS_ROUTER_PARAM_RE.search(c):
            stack.append(rel)
    while stack:
        rel = stack.pop()
        if rel in seeds:
            continue
        seeds.add(rel)
        stack.extend(importers.get(rel, ()))
    relevant: Set[str] = set()
    stack = list(seeds)
    while stack:
        rel = stack.pop()
        if rel in relevant:
            continue
        relevant.add(rel)
        mod = modules[rel]
        stack.extend(t for t, _ in mod.imports.values())
        stack.extend(mod.namespaces.values())
        stack.extend(mod.star_exports)
    if not relevant:
        return [], {}

    def is_known_class_token(mod: _Module, cls_token: str) -> bool:
        head = cls_token.split(".", 1)[0]
        tail = cls_token.rsplit(".", 1)[-1]
        return head in mod.classes or head in mod.imports or head in mod.namespaces or tail[:1].isupper()

    # Reuse cached module parses when file (mtime_ns, size) is unchanged
    sig_map = file_sigs or {}
    norm_changed = {_posix_norm(p) for p in changed_files} if changed_files is not None else None
    config_changed = bool(
        norm_changed
        and any(Path(p).name in {"tsconfig.json", "jsconfig.json", "package.json"} for p in norm_changed)
    )

    for rel in relevant:
        mod = modules[rel]
        sig = sig_map.get(rel)
        cached_pair = cache.parsed_modules.get(rel) if (cache is not None and sig is not None) else None
        if cached_pair is not None and cached_pair[0] == sig and not config_changed:
            prev_mod = cached_pair[1]
            mod.code = prev_mod.code
            mod.code_lines = prev_mod.code_lines
            mod.line_starts = prev_mod.line_starts
            mod.funcs = prev_mod.funcs
            mod.this_fields = prev_mod.this_fields
            mod.classes = prev_mod.classes
            mod.export_alias.update(prev_mod.export_alias)
            mod.has_source = prev_mod.has_source
            if cache is not None:
                cache.taint_parse_hits += 1
            continue

        mod.code = _blank_non_code(mod.content, mod.python)
        mod.code_lines = mod.code.split("\n")
        starts = [0]
        for ln in mod.code_lines[:-1]:
            starts.append(starts[-1] + len(ln) + 1)
        mod.line_starts = starts
        if mod.python:
            found, fields, classes = _find_py_functions(mod.content)
            default_cls = None
        else:
            found, fields, classes, default_cls = _find_js_functions(mod.code, mod.code_lines, starts)
        mod.this_fields = fields
        mod.classes = classes
        if default_cls:
            mod.export_alias["default"] = default_cls
        for fn in found[:2000]:
            if fn.class_name:
                mod.funcs.setdefault(f"{fn.class_name}.{fn.name}", fn)
            mod.funcs.setdefault(fn.name, fn)
        mod.has_source = (
            bool(REQUEST_SOURCE_RE.search(mod.code))
            or any(bool(fn.source_param_names) for fn in found)
            or (not mod.python and ".param" in mod.code and bool(JS_ROUTER_PARAM_RE.search(mod.code)))
        )
        if cache is not None and sig is not None:
            cache.parsed_modules[rel] = (sig, mod)

    if cache is not None:
        for stale in list(cache.parsed_modules):
            if stale not in modules:
                del cache.parsed_modules[stale]

    def resolve_export(rel: str, name: str, depth: int = 0) -> Optional[FuncKey]:
        mod = modules.get(rel)
        if mod is None or rel not in relevant or depth > 6:
            return None
        name = mod.export_alias.get(name, name)
        if name in mod.funcs:
            return (rel, name)
        if name in mod.imports:
            target, remote = mod.imports[name]
            hit = resolve_export(target, remote, depth + 1)
            if hit:
                return hit
        for star in mod.star_exports:
            hit = resolve_export(star, name, depth + 1)
            if hit:
                return hit
        return None

    def resolve_class_export(rel: str, cls_name: str, depth: int = 0) -> Optional[Tuple[str, str]]:
        mod = modules.get(rel)
        if mod is None or rel not in relevant or depth > 6:
            return None
        cls_name = mod.export_alias.get(cls_name, cls_name)
        if cls_name in mod.classes:
            return (rel, cls_name)
        if cls_name in mod.imports:
            target, remote = mod.imports[cls_name]
            hit = resolve_class_export(target, remote, depth + 1)
            if hit:
                return hit
        for star in mod.star_exports:
            hit = resolve_class_export(star, cls_name, depth + 1)
            if hit:
                return hit
        return None

    def resolve_class_method(mod: _Module, cls_token: str, method: str) -> Optional[FuncKey]:
        parts = cls_token.split(".")
        target_cls: Optional[Tuple[str, str]] = None
        if len(parts) == 1:
            target_cls = resolve_class_export(mod.rel, parts[0])
        else:
            for cut in range(len(parts) - 1, 0, -1):
                prefix = ".".join(parts[:cut])
                if prefix in mod.namespaces and cut == len(parts) - 1:
                    target_cls = resolve_class_export(mod.namespaces[prefix], parts[-1])
                    if target_cls:
                        break
        if not target_cls:
            return None
        t_rel, t_cls = target_cls
        t_mod = modules.get(t_rel)
        if t_mod and f"{t_cls}.{method}" in t_mod.funcs:
            return (t_rel, f"{t_cls}.{method}")
        return None

    def resolve_call(
        mod: _Module, token: str, instances: Optional[Dict[str, str]] = None
    ) -> Optional[FuncKey]:
        if "." not in token:
            if token in mod.funcs:
                return (mod.rel, token)
            if token in mod.imports:
                return resolve_export(*mod.imports[token])
            return None
        parts = token.split(".")
        if parts[0] in ("this", "self") and len(parts) == 2:
            return (mod.rel, parts[1]) if parts[1] in mod.funcs else None
        if parts[0] in ("this", "self") and len(parts) == 3:
            cls_tok = (instances or {}).get(f"{parts[0]}.{parts[1]}") or mod.this_fields.get(parts[1])
            if cls_tok:
                hit = resolve_class_method(mod, cls_tok, parts[2])
                if hit:
                    return hit
        if len(parts) == 2:
            cls_tok = (instances or {}).get(parts[0])
            if cls_tok:
                hit = resolve_class_method(mod, cls_tok, parts[1])
                if hit:
                    return hit
            hit = resolve_class_method(mod, parts[0], parts[1])
            if hit:
                return hit
        for cut in range(len(parts) - 1, 0, -1):
            prefix = ".".join(parts[:cut])
            if prefix in mod.namespaces and cut == len(parts) - 1:
                return resolve_export(mod.namespaces[prefix], parts[-1])
        return None

    def calls_in(
        mod: _Module, text: str, instances: Optional[Dict[str, str]] = None
    ) -> Iterable[Tuple[FuncKey, str, int, int]]:
        for cm in NEW_INSTANCE_CALL_RE.finditer(text):
            key = resolve_class_method(mod, cm.group(1), cm.group(2))
            if key:
                yield key, cm.group(2), cm.start(), cm.end()
        for cm in DOTTED_CALL_RE.finditer(text):
            key = resolve_call(mod, cm.group(1), instances)
            if key:
                yield key, cm.group(1).split(".")[-1], cm.start(), cm.end()

    # Collect repository-wide `req.locals.<k>` / `res.locals.<k>` writers receiving request input
    tainted_locals: Dict[str, Tuple[str, int]] = {}
    if any_locals_writers:
        for rel in sorted(relevant):
            mod = modules[rel]
            if mod.python or ".locals." not in mod.code:
                continue
            local_vars: Set[str] = set()
            for idx, ln in enumerate(mod.code_lines):
                for _col, stmt in _split_js_statements(ln):
                    lm = LOCALS_WRITE_RE.match(stmt)
                    if lm:
                        rhs = _strip_sanitized(lm.group(2))
                        if REQUEST_SOURCE_RE.search(rhs) or any(_name_re(v).search(rhs) for v in local_vars):
                            tainted_locals.setdefault(lm.group(1), (rel, idx + 1))
                        continue
                    dm = JS_DECL_RE.match(stmt) or JS_REASSIGN_RE.match(stmt)
                    if dm:
                        rhs = _strip_sanitized(dm.group(2))
                        if REQUEST_SOURCE_RE.search(rhs) or any(_name_re(v).search(rhs) for v in local_vars):
                            local_vars.add(dm.group(1))
                    else:
                        dsm = JS_DESTRUCT_RE.match(stmt)
                        if dsm:
                            rhs = _strip_sanitized(dsm.group(2))
                            if REQUEST_SOURCE_RE.search(rhs) or any(_name_re(v).search(rhs) for v in local_vars):
                                for part in dsm.group(1).split(","):
                                    alias = (part.split(":", 1)[1] if ":" in part else part).split("=", 1)[0].strip().lstrip(".").strip()
                                    if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                                        local_vars.add(alias)

    summaries: Dict[FuncKey, _FuncSummary] = {}
    cleared: Dict[str, Set[Tuple[int, str]]] = {}
    # Per module: tainted fields keyed "<class index>:<field>", and the class spans used for the index.
    fields_by_rel: Dict[str, Tuple[Dict[str, int], List[Tuple[int, int]]]] = {}
    # Taint entry: (desc, root, source_trace_steps, is_ip_only)
    Taint = Tuple[str, Optional[int], Tuple[TraceStep, ...], bool]
    Hit = Tuple[TaintSink, str, int, str, Optional[int], Tuple[str, ...], Tuple[TraceStep, ...], bool]

    def run(
        mod: _Module,
        start: int,
        end: int,
        initial: Dict[str, Taint],
        in_function: bool,
    ) -> Tuple[List[Hit], Set[Optional[int]], int]:
        python = mod.python
        code, code_lines, line_starts, lines, content = mod.code, mod.code_lines, mod.line_starts, mod.lines, mod.content
        sinks = [
            sk for sk in (PY_TAINT_SINKS if python else JS_TAINT_SINKS)
            if sk.skip_if_file is None or not sk.skip_if_file.search(content)
        ]
        tainted: Dict[str, Taint] = dict(initial)
        nosql_safe_vars: Set[str] = set()
        resolved_vars: Set[str] = set()
        wrapper_of: Dict[str, str] = {}
        validated_vars: Set[str] = set()
        source_line_of: Dict[str, int] = {}
        # Line of the assignment that last built each tainted value (`resolved = path.resolve(base, f)`).
        built_line_of: Dict[str, int] = {}
        field_entry = fields_by_rel.get(mod.rel)
        if field_entry is None:
            tainted_fields: Dict[str, int] = {}
            class_spans: List[Tuple[int, int]] = []
            if "this" in mod.code or "self" in mod.code:
                for f_idx, f_ln in enumerate(mod.code_lines):
                    for _c, f_stmt in ([(0, f_ln)] if mod.python else _split_js_statements(f_ln)):
                        fwm = FIELD_WRITE_RE.match(f_stmt)
                        if fwm and REQUEST_SOURCE_RE.search(_strip_sanitized(fwm.group(2))):
                            if not class_spans and not tainted_fields:
                                class_spans = _class_spans(mod.code_lines, mod.python)
                            tainted_fields.setdefault(f"{_class_at(class_spans, f_idx)}:{fwm.group(1)}", f_idx + 1)
            field_entry = (tainted_fields, class_spans)
            fields_by_rel[mod.rel] = field_entry
        tainted_fields, class_spans = field_entry
        instances: Dict[str, str] = {}
        hits: List[Hit] = []
        returned: Set[Optional[int]] = set()
        return_line = 0

        def rhs_from(idx: int, first: str) -> str:
            text = first
            k = idx
            while k + 1 < len(code_lines) and k - idx < 6:
                opened = sum(text.count(c) for c in "([{") - sum(text.count(c) for c in ")]}")
                if text.strip() and opened <= 0 and not text.rstrip().endswith(("+", "\\", "=", "?", ":", "||", "&&", "??")):
                    break
                k += 1
                text += "\n" + code_lines[k]
            return text

        def taints_in(
            expr: str,
            cur_line: int,
            depth: int = 0,
            extra_san: Optional[Pattern[str]] = None,
        ) -> List[Tuple[str, Optional[int], Tuple[TraceStep, ...], bool]]:
            found: List[Tuple[str, Optional[int], Tuple[TraceStep, ...], bool]] = []
            expr = _strip_sanitized(expr, extra_san)
            if "..." in expr:
                expr = SPREAD_RE.sub("   ", expr)
            if depth < 3 and summaries:
                spans: List[Tuple[int, int]] = []
                for key, short, cstart, cend in calls_in(mod, expr, instances):
                    summ = summaries.get(key)
                    if not summ or any(a <= cstart < b for a, b in spans):
                        continue
                    args_text = _extract_args(expr, cend, False, False)
                    spans.append((cstart, min(len(expr), cend + len(args_text) + 1)))
                    if summ.returns_source:
                        ret_ln = summ.return_line or (modules[key[0]].funcs[key[1]].start + 1)
                        steps: Tuple[TraceStep, ...] = ((key[0], ret_ln, "return", f"return from {short}()"),)
                        found.append((f" via the return value of `{short}()`", None, steps, False))
                    if summ.param_returns:
                        for i, arg in enumerate(_split_top_level(args_text)):
                            if i in summ.param_returns:
                                for via, root, src_steps, ip_only in taints_in(arg, cur_line, depth + 1, extra_san):
                                    ret_ln = summ.return_line or (modules[key[0]].funcs[key[1]].start + 1)
                                    hop: TraceStep = (key[0], ret_ln, "return", f"return from {short}()")
                                    found.append((f" via `{short}()`{via}", root, src_steps + (hop,), ip_only))
                if spans:
                    chars = list(expr)
                    for a, b in spans:
                        for k in range(a, b):
                            if chars[k] != "\n":
                                chars[k] = " "
                    expr = "".join(chars)
            if REQUEST_SOURCE_RE.search(expr):
                ip_only = bool(REQ_IP_RE.search(expr)) and not bool(NON_IP_SOURCE_RE.search(expr))
                src_step: TraceStep = (mod.rel, cur_line, "source", "request input")
                found.insert(0, ("", None, (src_step,), ip_only))
            if not python and tainted_locals and ".locals." in expr:
                for lm in LOCALS_READ_RE.finditer(expr):
                    loc_key = lm.group(1)
                    if loc_key in tainted_locals:
                        w_file, w_line = tainted_locals[loc_key]
                        src_step = (w_file, w_line, "source", f"res.locals.{loc_key}")
                        found.append((f" via `res.locals.{loc_key}` (set in `{w_file}` on line {w_line})", None, (src_step,), False))
            if tainted_fields and ("this" in expr or "self" in expr):
                cls_here = _class_at(class_spans, cur_line - 1)
                for fm in FIELD_READ_RE.finditer(expr):
                    f_key = f"{cls_here}:{fm.group(1)}"
                    if f_key in tainted_fields:
                        f_line = tainted_fields[f_key]
                        src_step = (mod.rel, f_line, "source", f"field {fm.group(1)}")
                        found.append((f" via field `{fm.group(1)}` (set from request input on line {f_line})", None, (src_step,), False))
            for name, (desc, root, src_steps, ip_only) in tainted.items():
                if extra_san is not None and name in nosql_safe_vars:
                    continue
                if _name_re(name).search(expr):
                    found.append((f" via `{name}` ({desc})", root, src_steps, ip_only))
            return found

        # Pre-seed function-level source parameters in main pass when entering a handler line
        fn_source_by_start: Dict[int, _FuncInfo] = {}
        if not in_function:
            for fn in mod.funcs.values():
                if fn.source_param_names:
                    fn_source_by_start[fn.start] = fn

        for idx in range(start, min(end, len(code_lines) - 1) + 1):
            ln = code_lines[idx]
            cur_line = idx + 1
            if not in_function and idx in fn_source_by_start:
                fn_s = fn_source_by_start[idx]
                for sp in fn_s.source_param_names:
                    tainted[sp] = (
                        f"framework source parameter `{sp}` of `{fn_s.name}()`",
                        None,
                        ((mod.rel, cur_line, "source", f"parameter {sp}"),),
                        False,
                    )
            if python and not in_function and PY_DEF_RE.match(ln):
                if idx not in fn_source_by_start:
                    tainted.clear()
                    nosql_safe_vars.clear()
                    continue
            raw = lines[idx] if idx < len(lines) else ""

            # Validation guards (`if (!ALLOWED.has(u.hostname)) return;`, regex, confinement checks)
            if tainted and ("if" in ln):
                for gv in _guard_validated_vars(
                    code, content, code_lines, line_starts, idx, python, list(tainted), resolved_vars
                ):
                    for name in (gv, wrapper_of.get(gv)):
                        if name and name in tainted:
                            del tainted[name]
                            nosql_safe_vars.discard(name)
                            validated_vars.add(name)
                            # The pattern rules flag the line that built the value; it is checked now.
                            # A sink inside the expression that built the value (`p = path.resolve(.., req.query.f)`)
                            # is covered by the check too, also when the value was built from a variable or a
                            # parameter holding the input (`p = path.resolve(base, f)`).
                            for built in sorted({ln_ for ln_ in (source_line_of.get(name), built_line_of.get(name)) if ln_ is not None}):
                                hits[:] = [
                                    h for h in hits
                                    if not (h[1] == mod.rel and h[2] + 1 == built and h[0].rule_id in GUARD_CLEARS_RULES)
                                ]
                                if not in_function:
                                    for rid in GUARD_CLEARS_RULES:
                                        cleared.setdefault(mod.rel, set()).add((built, rid))

            # Track inline Python comprehension / for-loop iteration over tainted collections
            if python:
                flm = PY_FOR_LOOP_RE.match(ln)
                if flm:
                    iter_hits = taints_in(flm.group(2), cur_line)
                    if iter_hits:
                        root = None if any(r is None for _, r, _, _ in iter_hits) else iter_hits[0][1]
                        tainted[flm.group(1)] = (
                            f"iterated from request input on line {cur_line}" if root is None else "derived from a parameter",
                            root,
                            iter_hits[0][2],
                            all(ip for _, _, _, ip in iter_hits),
                        )

            # Statement-level processing for JS/TS (tracks single-line arrows and `;`-chained statements)
            stmts = [(0, ln)] if python else _split_js_statements(ln)
            for col_offset, stmt in stmts:
                # Track class instance assignments (`const svc = new UserService()`, `this.svc = new ...`, `svc = UserService()`)
                if python:
                    im = PY_INST_ASSIGN_RE.match(stmt)
                    if im and is_known_class_token(mod, im.group(2)):
                        instances[im.group(1)] = im.group(2)
                else:
                    im = JS_NEW_ASSIGN_RE.match(stmt)
                    if im:
                        instances[im.group(1)] = im.group(2)

                # Track callback bindings (`taintedItems.map((item) => fetch(item))`)
                temp_bound: List[Tuple[str, Optional[Taint]]] = []
                if not python:
                    if not in_function:
                        rpm = JS_ROUTER_PARAM_RE.search(stmt)
                        if rpm:
                            tainted[rpm.group(1)] = (
                                f"route parameter callback value on line {cur_line}",
                                None,
                                ((mod.rel, cur_line, "source", f"router.param {rpm.group(1)}"),),
                                False,
                            )
                    if ".then" in stmt:
                        for thm in JS_THEN_BIND_RE.finditer(stmt):
                            th_param = thm.group(1) or thm.group(2) or thm.group(3)
                            rcv = JS_THEN_RECEIVER_RE.search(_then_receiver(stmt[: thm.start()]))
                            if not th_param or not rcv:
                                continue
                            th_hits = taints_in(rcv.group(1) if rcv.group(1) is not None else rcv.group(2), cur_line)
                            if th_hits:
                                root = None if any(r is None for _, r, _, _ in th_hits) else th_hits[0][1]
                                temp_bound.append((th_param, tainted.get(th_param)))
                                tainted[th_param] = (
                                    f"promise value from request input on line {cur_line}" if root is None else "derived from a parameter",
                                    root,
                                    th_hits[0][2],
                                    all(ip for _, _, _, ip in th_hits),
                                )
                    cbm = JS_CALLBACK_BIND_RE.search(stmt)
                    if cbm:
                        coll_expr = cbm.group(1)
                        cb_param = cbm.group(2) or cbm.group(3)
                        if cb_param:
                            coll_hits = taints_in(coll_expr, cur_line)
                            if coll_hits:
                                root = None if any(r is None for _, r, _, _ in coll_hits) else coll_hits[0][1]
                                temp_bound.append((cb_param, tainted.get(cb_param)))
                                tainted[cb_param] = (
                                    f"callback item from request input on line {cur_line}" if root is None else "derived from a parameter",
                                    root,
                                    coll_hits[0][2],
                                    all(ip for _, _, _, ip in coll_hits),
                                )
                else:
                    comp_m = PY_COMP_FOR_RE.search(stmt)
                    if comp_m:
                        comp_hits = taints_in(comp_m.group(2), cur_line)
                        if comp_hits:
                            root = None if any(r is None for _, r, _, _ in comp_hits) else comp_hits[0][1]
                            temp_bound.append((comp_m.group(1), tainted.get(comp_m.group(1))))
                            tainted[comp_m.group(1)] = (
                                f"comprehension item from request input on line {cur_line}" if root is None else "derived from a parameter",
                                root,
                                comp_hits[0][2],
                                all(ip for _, _, _, ip in comp_hits),
                            )

                stmt_raw = raw[col_offset: col_offset + len(stmt)] if col_offset < len(raw) else ""

                # 1) Sinks on this statement
                for sink in sinks:
                    for m in sink.pattern.finditer(stmt_raw):
                        abs_start = line_starts[idx] + col_offset + m.start()
                        if abs_start >= len(code) or code[abs_start] == " ":
                            continue
                        args_start = line_starts[idx] + col_offset + m.end()
                        args = _extract_args(code, args_start, sink.first_arg_only, sink.until_eol)
                        if not python and len(stmts) > 1 and ";" in args:
                            args = args.split(";", 1)[0]
                        raw_args = content[args_start: args_start + len(args)]
                        if sink.require and not sink.require.search(code[abs_start:args_start] + args):
                            continue
                        if sink.require_raw and not sink.require_raw.search(raw_args):
                            continue
                        if sink.skip_if and sink.skip_if.search(args):
                            continue
                        if sink.skip_if_raw and sink.skip_if_raw.search(raw_args):
                            continue
                        found = taints_in(args, cur_line, 0, sink.extra_sanitizer)
                        if not found:
                            if not in_function and (
                                REQUEST_SOURCE_RE.search(args)
                                or any(_name_re(v).search(args) for v in validated_vars)
                            ):
                                cleared.setdefault(mod.rel, set()).add((cur_line, sink.rule_id))
                            continue
                        for via, root, src_steps, ip_only in found:
                            sink_step: TraceStep = (mod.rel, cur_line, "sink", sink.rule_id)
                            hits.append((sink, mod.rel, idx, via, root, (), src_steps + (sink_step,), ip_only))
                        break

                # 2) Calls to summarized functions (local, imported, or class instance methods)
                for key, short, cstart, cend in calls_in(mod, stmt, instances):
                    summ = summaries.get(key)
                    if not summ or not summ.param_sinks:
                        continue
                    if re.search(r"(?:function|def)\s*\*?\s*$", stmt[:cstart]):
                        continue
                    args_text = _extract_args(code, line_starts[idx] + col_offset + cend, False, False)
                    after_close = line_starts[idx] + col_offset + cend + len(args_text) + 1
                    if not python and re.match(r"\s*(?::[^{;=]+)?\{", code[after_close: after_close + 120]):
                        continue
                    fn = modules[key[0]].funcs[key[1]]
                    bound: Dict[int, str] = {}
                    for pos, arg in enumerate(_split_top_level(args_text)):
                        kw = re.match(r"\s*([A-Za-z_]\w*)\s*=(?!=)(.*)$", arg, re.S) if python else None
                        if kw and kw.group(1) in fn.param_labels:
                            bound[fn.param_labels.index(kw.group(1))] = kw.group(2)
                        else:
                            bound.setdefault(pos, arg)
                    where = f"on line {cur_line}"
                    for i, arg in bound.items():
                        for sink, sink_file, sink_line, label, chain, inner_trace in summ.param_sinks.get(i, []):
                            place = where if sink_file == mod.rel else f"in `{mod.rel}` {where}"
                            for via, root, src_steps, ip_only in taints_in(arg, cur_line, 0, sink.extra_sanitizer):
                                call_step: TraceStep = (mod.rel, cur_line, "call", f"{short}({label})")
                                full_trace = src_steps + (call_step,) + inner_trace
                                hits.append(
                                    (
                                        sink,
                                        sink_file,
                                        sink_line,
                                        f" via `{short}()` parameter `{label}`{_describe_chain(chain)}"
                                        f" (called with request input {place}){via}",
                                        root,
                                        (short,) + chain,
                                        full_trace,
                                        ip_only,
                                    )
                                )

                # 3) Returns (for function summaries)
                if in_function:
                    rm = re.match(r"^\s*return\b(.*)$", stmt)
                    if rm:
                        ret_expr = rm.group(1) if len(stmts) > 1 else rhs_from(idx, rm.group(1))
                        ret_hits = taints_in(ret_expr, cur_line)
                        if ret_hits:
                            return_line = return_line or cur_line
                            for _, root, _, _ in ret_hits:
                                returned.add(root)

                # 4) Assignments: track variables receiving request input
                targets: List[str] = []
                rhs = ""
                is_decl = False
                if python:
                    m = PY_ASSIGN_RE.match(stmt)
                    if m and not stmt.rstrip().endswith(","):
                        targets = [t.strip() for t in m.group(1).split(",")]
                        rhs = rhs_from(idx, m.group(2))
                else:
                    m = JS_DESTRUCT_RE.match(stmt)
                    if m:
                        for part in m.group(1).split(","):
                            part = part.strip().lstrip(".").strip()
                            if not part:
                                continue
                            alias = part.split(":", 1)[1] if ":" in part else part
                            alias = alias.split("=", 1)[0].strip()
                            if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                                targets.append(alias)
                        rhs = m.group(2) if len(stmts) > 1 else rhs_from(idx, m.group(2))
                        is_decl = True
                    else:
                        m = JS_DECL_RE.match(stmt)
                        if m:
                            targets = [m.group(1)]
                            rhs = m.group(2) if len(stmts) > 1 else rhs_from(idx, m.group(2))
                            is_decl = True
                        else:
                            m = JS_REASSIGN_RE.match(stmt)
                            if m and m.group(1) not in {"return", "yield", "await", "typeof"}:
                                targets = [m.group(1)]
                                rhs = m.group(2) if len(stmts) > 1 else rhs_from(idx, m.group(2))
                if targets:
                    for t in targets:
                        validated_vars.discard(t)
                        if REQUEST_SOURCE_RE.search(rhs):
                            source_line_of[t] = cur_line
                        elif t in source_line_of and not any(_name_re(o).search(rhs) for o in source_line_of if o != t):
                            del source_line_of[t]
                        else:
                            for o in list(source_line_of):
                                if o != t and _name_re(o).search(rhs):
                                    source_line_of[t] = source_line_of[o]
                                    break
                        if REQUEST_SOURCE_RE.search(rhs) or any(o != t and _name_re(o).search(rhs) for o in tainted):
                            built_line_of[t] = cur_line
                        else:
                            built_line_of.pop(t, None)
                        if RESOLVED_PATH_RE.search(rhs):
                            resolved_vars.add(t)
                        else:
                            resolved_vars.discard(t)
                        wm = URL_WRAPPER_RE.match(rhs)
                        if wm and wm.group(1) in tainted:
                            wrapper_of[t] = wm.group(1)
                        else:
                            wrapper_of.pop(t, None)
                    found_rhs = taints_in(rhs, cur_line)
                    coerce_pat = PY_NOSQL_COERCE_RE if python else NOSQL_COERCE_RE
                    coerced_rhs = bool(found_rhs) and not taints_in(rhs, cur_line, 0, coerce_pat)
                    for t in targets:
                        if found_rhs:
                            root = None if any(r is None for _, r, _, _ in found_rhs) else found_rhs[0][1]
                            desc = f"assigned from request input on line {cur_line}" if root is None else "derived from a parameter"
                            src_steps = found_rhs[0][2]
                            ip_only = all(ip for _, _, _, ip in found_rhs)
                            tainted[t] = (desc, root, src_steps, ip_only)
                            if coerced_rhs:
                                nosql_safe_vars.add(t)
                            else:
                                nosql_safe_vars.discard(t)
                        elif is_decl and t in tainted:
                            del tainted[t]
                            nosql_safe_vars.discard(t)

                # Restore temporary inline callback/comprehension bindings unless the callback body spans multiple lines
                if temp_bound and (python or (stmt.count("{") <= stmt.count("}"))):
                    for nm, prev in temp_bound:
                        if prev is None:
                            tainted.pop(nm, None)
                        else:
                            tainted[nm] = prev

        # Template HTML bindings of a single-file component see the script's final top-level state.
        if not in_function and mod.sfc_sinks:
            for s_idx, s_expr in mod.sfc_sinks:
                for via, root, src_steps, ip_only in taints_in(s_expr, s_idx + 1):
                    sink_step = (mod.rel, s_idx + 1, "sink", SFC_XSS_SINK.rule_id)
                    hits.append((SFC_XSS_SINK, mod.rel, s_idx, via, root, (), src_steps + (sink_step,), ip_only))
                    break

        return hits, returned, return_line

    def summarize(key: FuncKey) -> _FuncSummary:
        mod = modules[key[0]]
        fn = mod.funcs[key[1]]
        initial: Dict[str, Taint] = {}
        for i, names in enumerate(fn.params):
            for nm in names:
                if nm in fn.source_param_names:
                    initial[nm] = (
                        f"framework source parameter `{nm}` of `{fn.name}()`",
                        None,
                        ((mod.rel, fn.start + 1, "source", f"parameter {nm}"),),
                        False,
                    )
                else:
                    initial[nm] = (f"parameter `{fn.param_labels[i]}` of `{fn.name}()`", i, (), False)
        hits, returned, ret_line = run(mod, fn.start, fn.end, initial, True)
        if fn.expr_body is not None:
            for i, names in enumerate(fn.params):
                if any(_name_re(nm).search(fn.expr_body) for nm in names):
                    if any(nm in fn.source_param_names for nm in names):
                        returned.add(None)
                    else:
                        returned.add(i)
            if REQUEST_SOURCE_RE.search(fn.expr_body):
                returned.add(None)
            ret_line = ret_line or (fn.start + 1)
        param_sinks: Dict[int, List[Tuple[TaintSink, str, int, str, Tuple[str, ...], Tuple[TraceStep, ...]]]] = {}
        for sink, sink_file, line_idx, _via, root, chain, trace, _ip in hits:
            if root is not None and fn.name not in chain:
                entry = (sink, sink_file, line_idx, fn.param_labels[root], chain, trace)
                if not any(
                    e[0].rule_id == entry[0].rule_id and e[1] == entry[1] and e[2] == entry[2]
                    for e in param_sinks.setdefault(root, [])
                ):
                    param_sinks[root].append(entry)
        return _FuncSummary(param_sinks, {r for r in returned if r is not None}, None in returned, ret_line)

    def summary_key(summ: _FuncSummary) -> Tuple[object, ...]:
        return (
            tuple(sorted((i, tuple((e[0].rule_id, e[1], e[2]) for e in v)) for i, v in summ.param_sinks.items())),
            tuple(sorted(summ.param_returns)),
            summ.returns_source,
        )

    all_keys: List[FuncKey] = [(rel, name) for rel in sorted(relevant) for name in modules[rel].funcs]
    callers: Dict[FuncKey, Set[FuncKey]] = {key: set() for key in all_keys}
    for key in all_keys:
        mod = modules[key[0]]
        fn = mod.funcs[key[1]]
        region = "\n".join(mod.code_lines[fn.start: fn.end + 1])
        for callee, _short, _s, _e in calls_in(mod, region):
            if callee != key and callee in callers:
                callers[callee].add(key)

    # Incremental watch-mode summary invalidation via reverse importer graph
    invalidated_mods: Optional[Set[str]] = None
    if cache is not None and norm_changed is not None and not config_changed:
        invalidated_mods = set()
        inv_stack = [r for r in norm_changed if r in modules]
        while inv_stack:
            cur = inv_stack.pop()
            if cur in invalidated_mods:
                continue
            invalidated_mods.add(cur)
            inv_stack.extend(importers.get(cur, ()))
        for key in all_keys:
            if key[0] not in invalidated_mods and key in cache.summaries:
                summaries[key] = cache.summaries[key]
                cache.taint_summary_hits += 1

    if invalidated_mods is not None:
        worklist = [k for k in reversed(all_keys) if k[0] in invalidated_mods or k not in summaries]
    else:
        worklist = list(reversed(all_keys))
    queued = set(worklist)
    budget = 20 * len(worklist) + 50
    while worklist and budget > 0:
        budget -= 1
        key = worklist.pop(0)
        queued.discard(key)
        new_summary = summarize(key)
        old_summary = summaries.get(key)
        summaries[key] = new_summary
        if old_summary is None or summary_key(old_summary) != summary_key(new_summary):
            for caller in callers[key]:
                if caller not in queued:
                    worklist.append(caller)
                    queued.add(caller)

    if cache is not None:
        for k, v in summaries.items():
            cache.summaries[k] = v
        for k in list(cache.summaries):
            if k[0] not in modules:
                del cache.summaries[k]

    def _dedup_trace(steps: Tuple[TraceStep, ...]) -> List[Dict[str, object]]:
        deduped: List[Dict[str, object]] = []
        seen_t: Set[Tuple[str, int, str]] = set()
        for f_path, ln_no, role, label in steps:
            k = (f_path, ln_no, role)
            if k in seen_t:
                continue
            seen_t.add(k)
            deduped.append({"file": f_path, "line": ln_no, "role": role, "label": label})
        return deduped

    results: List[Finding] = []
    seen_keys: Set[Tuple[str, int, str]] = set()
    for rel in sorted(relevant):
        mod = modules[rel]
        has_locals_read = bool(tainted_locals) and not mod.python and ".locals." in mod.code
        if not mod.has_source and not has_locals_read and not any(
            summaries.get(key) and summaries[key].returns_source for key, _s, _a, _b in calls_in(mod, mod.code)
        ):
            continue
        hits, _, _ = run(mod, 0, len(mod.code_lines) - 1, {}, False)
        for sink, sink_file, line_idx, via, root, _chain, trace, ip_only in hits:
            if root is not None or (sink_file, line_idx, sink.rule_id) in seen_keys:
                continue
            seen_keys.add((sink_file, line_idx, sink.rule_id))
            sink_lines = modules[sink_file].lines
            sev = _lower_severity(sink.severity) if ip_only else sink.severity
            results.append(
                Finding(
                    severity=sev,
                    category=sink.category,
                    rule_id=sink.rule_id,
                    file=sink_file,
                    line=line_idx + 1,
                    message=sink.message.format(via=via),
                    snippet=(sink_lines[line_idx] if line_idx < len(sink_lines) else "").strip()[:120],
                    trace=_dedup_trace(trace),
                )
            )
    reported = {(f.file, f.line, f.rule_id) for f in results}
    return results, {
        rel: {k for k in keys if (rel, k[0], k[1]) not in reported} for rel, keys in cleared.items()
    }


_SKIPPED_BASENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "scan_slop.py",
    "benchmark_scanner.py",
    "verify_runtime.mjs",
}


def _scan_single_file_worker(
    task: Tuple[str, str, str, int, int, int]
) -> Tuple[
    str,
    int,
    int,
    List[Finding],
    Dict[int, Dict[str, str]],
    List[str],
    Optional[Tuple[str, str, List[str], str]],
]:
    """Top-level picklable worker for scanning one file (used by `--jobs N`)."""
    path_str, rel, ext, mtime_ns, size, max_findings = task
    path = Path(path_str)
    file_findings: List[Finding] = []
    file_ignores: Dict[int, Dict[str, str]] = {}
    brand_hexes: List[str] = []
    taint_input: Optional[Tuple[str, str, List[str], str]] = None

    if path.name == ".env" or (
        path.name.startswith(".env.")
        and not any(path.name.endswith(s) for s in (".example", ".sample", ".template"))
    ):
        file_findings.append(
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
        file_findings.append(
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

    if ext not in TEXT_EXTENSIONS or size > MAX_FILE_BYTES:
        return (rel, mtime_ns, size, file_findings, file_ignores, brand_hexes, taint_input)

    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return (rel, mtime_ns, size, file_findings, file_ignores, brand_hexes, taint_input)

    lines = content.splitlines()
    line_count = len(lines)
    file_ignores = extract_inline_ignores(lines, content)

    if ext in STYLE_EXTENSIONS:
        for match in HEX_COLOR_RE.findall(content):
            if is_non_neutral_brand_hex(match):
                brand_hexes.append(normalize_hex(match))

        if line_count > 450:
            file_findings.append(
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
            file_findings.append(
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
        file_findings.append(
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

    if ext == ".html" and re.search(r"<head\b", content, re.IGNORECASE):
        if not re.search(r'<meta[^>]+name=["\']description["\']', content, re.IGNORECASE):
            file_findings.append(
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
            file_findings.append(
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

    if (
        ext in {".ts", ".tsx", ".js", ".jsx"}
        and "fetch" in content
        and re.search(r"\bfetch\s*\(", content)
        and not re.search(r"(?:AbortController|AbortSignal|signal\s*:|timeout)", content)
    ):
        fetch_code = _blank_non_code(content, False)
        if re.search(r"\bfetch\s*\(", fetch_code):
            first_fetch = next(
                (
                    idx
                    for idx, ln in enumerate(fetch_code.split("\n"), 1)
                    if re.search(r"\bfetch\s*\(", ln)
                ),
                1,
            )
            file_findings.append(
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
            file_findings.append(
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

    ast_flagged_lines: Set[int] = set()
    if ext == ".py":
        for ast_hit in analyze_python_ast(rel, content, lines):
            if len(file_findings) < max_findings:
                file_findings.append(ast_hit)
                ast_flagged_lines.add(ast_hit.line)
    elif ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
        for ml_hit in analyze_js_ts_multiline(rel, content, lines):
            if len(file_findings) < max_findings:
                file_findings.append(ml_hit)
                ast_flagged_lines.add(ml_hit.line)

    # Line-level pattern scan (literal hint + whole-file precheck + per-line hint check)
    precheck_content = "\n".join(lines) if "\r" in content else content
    precheck_lower: Optional[str] = None
    applicable_rules: List[Tuple[PatternRule, Tuple[str, ...], bool, int]] = []
    for rule, precheck, hints, ci in _LINE_RULE_PRECHECKS:
        if rule.extensions and ext not in rule.extensions:
            continue
        if hints:
            if ci:
                if precheck_lower is None:
                    precheck_lower = precheck_content.lower()
                hay = precheck_lower
            else:
                hay = precheck_content
            matched_hint = False
            for h in hints:
                if h in hay:
                    matched_hint = True
                    break
            if not matched_hint:
                continue
        if rule.rule_id == "reflected-cors-origin":
            if precheck_lower is None:
                precheck_lower = precheck_content.lower()
            if (
                "access-control-allow-origin" not in precheck_lower
                and "supports_credentials" not in precheck_lower
                and "=>" not in precheck_content
            ):
                continue
        pm = precheck.search(precheck_content)
        if pm is not None:
            first_ln = precheck_content.count("\n", 0, pm.start()) + 1
            applicable_rules.append((rule, hints, ci, first_ln))

    if applicable_rules and len(file_findings) < max_findings:
        is_c_comment_ext = ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift"}
        min_first_ln = min(item[3] for item in applicable_rules)
        for line_no, raw_line in enumerate(lines[min_first_ln - 1:], start=min_first_ln):
            stripped = raw_line.strip()
            if not stripped:
                continue
            is_comment_line = (
                (ext == ".py" and stripped.startswith("#"))
                or (is_c_comment_ext and (stripped.startswith("//") or stripped.startswith("*")))
            )
            line_lower: Optional[str] = None
            for rule, hints, ci, first_ln in applicable_rules:
                if line_no < first_ln:
                    continue
                if is_comment_line and rule.rule_id not in {"todo-stub", "type-escape-hatch", "secret-literal"}:
                    continue
                if line_no in ast_flagged_lines and rule.rule_id in {"command-eval-sink", "empty-catch"}:
                    continue
                if hints:
                    if ci:
                        if line_lower is None:
                            line_lower = raw_line.lower()
                        lhay = line_lower
                    else:
                        lhay = raw_line
                    line_has_hint = False
                    for h in hints:
                        if h in lhay:
                            line_has_hint = True
                            break
                    if not line_has_hint:
                        continue
                if rule.pattern.search(raw_line):
                    if rule.rule_id == "focus-outline-removed" and _focus_ring_nearby(lines, line_no):
                        continue
                    file_findings.append(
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
                    if len(file_findings) >= max_findings:
                        break
            if len(file_findings) >= max_findings:
                break

    lang = LANG_TAINT_BY_EXT.get(ext)
    if lang is not None:
        have = {(f.line, f.rule_id) for f in file_findings}
        for lang_hit in analyze_lang_taint(rel, content, lang):
            if len(file_findings) >= max_findings:
                break
            if (lang_hit.line, lang_hit.rule_id) not in have:
                file_findings.append(lang_hit)

    if ext in TAINT_JS_EXTS or ext in SFC_EXTS or ext == ".py" or path.name in {"tsconfig.json", "jsconfig.json", "package.json"}:
        taint_input = (rel, content, lines, ext)

    return (rel, mtime_ns, size, file_findings, file_ignores, brand_hexes, taint_input)


# Class lists split over several lines (`cn("... outline-none ...", "focus-visible:ring-2 ...")`)
# often put the focus ring on a neighbouring line of the same expression.
FOCUS_RING_RE = re.compile(r"focus-visible:|focus:ring|focus-within:ring")
FOCUS_RING_WINDOW = 3


def _focus_ring_nearby(lines: List[str], line_no: int) -> bool:
    """True when a focus ring class sits within FOCUS_RING_WINDOW lines of `line_no` (1-based)."""
    lo = max(0, line_no - 1 - FOCUS_RING_WINDOW)
    hi = min(len(lines), line_no + FOCUS_RING_WINDOW)
    return any(FOCUS_RING_RE.search(lines[i]) for i in range(lo, hi) if i != line_no - 1)


def baseline_fingerprint(item: Dict[str, object]) -> Tuple[str, str, str]:
    snippet = str(item.get("snippet", "")).strip()
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()[:16]
    return (str(item.get("rule_id", "")), str(item.get("file", "")), digest)


def load_baseline(path: Path) -> Set[Tuple[str, str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("entries", []) if isinstance(data, dict) else []
    fps: Set[Tuple[str, str, str]] = set()
    for e in entries:
        if isinstance(e, dict):
            fps.add((str(e.get("rule_id", "")), str(e.get("file", "")), str(e.get("snippet_hash", ""))))
    return fps


def write_baseline(path: Path, findings: List[Dict[str, object]]) -> None:
    entries = []
    seen: Set[Tuple[str, str, str]] = set()
    for item in findings:
        fp = baseline_fingerprint(item)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append({"rule_id": fp[0], "file": fp[1], "snippet_hash": fp[2]})
    entries.sort(key=lambda e: (e["file"], e["rule_id"], e["snippet_hash"]))
    payload = {"version": 1, "entries": entries}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _recount(report: Dict[str, object], kept: List[Dict[str, object]]) -> None:
    report["findings"] = kept
    counts = Counter(str(item["severity"]) for item in kept)
    summary = report["summary"]
    summary["total_findings"] = len(kept)
    summary["by_severity"] = {
        "Critical": counts.get("Critical", 0),
        "High": counts.get("High", 0),
        "Medium": counts.get("Medium", 0),
        "Low": counts.get("Low", 0),
    }
    if not summary.get("truncated"):
        summary["total_before_truncation"] = len(kept)
        summary["by_rule"] = dict(
            sorted(Counter(str(item["rule_id"]) for item in kept).items(), key=lambda kv: (-kv[1], kv[0]))
        )


def apply_baseline_filter(report: Dict[str, object], baseline_fps: Set[Tuple[str, str, str]]) -> int:
    kept = [item for item in report["findings"] if baseline_fingerprint(item) not in baseline_fps]
    suppressed = len(report["findings"]) - len(kept)
    _recount(report, kept)
    report["summary"]["baseline_suppressed"] = suppressed
    return suppressed


def changed_files_since(root: Path, ref: str) -> Set[str]:
    """Files (relative to `root`, POSIX style) changed between `ref` and HEAD. Raises RuntimeError with a message."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "--relative", f"{ref}...HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"git is not available ({exc}); --changed-since needs git on PATH") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else f"exit code {proc.returncode}"
        raise RuntimeError(f"cannot diff against `{ref}`: {detail} (is the ref fetched? try `git fetch origin {ref}`)")
    return {_posix_norm(line.strip()) for line in proc.stdout.splitlines() if line.strip()}


def apply_changed_filter(report: Dict[str, object], changed: Set[str], ref: str) -> int:
    """Keep findings in changed files. A taint finding is also kept when any step of its trace (source, call,
    return) is in a changed file, so a new call from changed code into an unchanged helper is still reported.
    The analysis itself always reads the whole tree."""

    def touched(item: Dict[str, object]) -> bool:
        if _posix_norm(str(item["file"])) in changed:
            return True
        return any(_posix_norm(str(step.get("file", ""))) in changed for step in (item.get("trace") or []))

    kept = [item for item in report["findings"] if touched(item)]
    dropped = len(report["findings"]) - len(kept)
    _recount(report, kept)
    report["summary"]["changed_since"] = {"ref": ref, "changed_files": len(changed), "unchanged_suppressed": dropped}
    return dropped


# Low-impact quality rules that flood reports on large, mature codebases. When one of them fires more
# than the group threshold in a single scan, the report keeps a few examples and summarizes the rest.
# Security rules are never grouped.
NOISY_RULES = frozenset({
    "todo-stub",
    "placeholder-copy",
    "type-escape-hatch",
    "empty-catch",
    "multiline-silent-catch",
    "ast-py-silent-except",
    "render-blocking-script",
    "html-missing-meta-description",
    "html-missing-viewport",
    "img-missing-alt",
    "css-important-overuse",
    "browser-alert-dialog",
})
GROUP_EXAMPLES = 5


def apply_noise_grouping(report: Dict[str, object], threshold: int, examples: int = GROUP_EXAMPLES) -> Dict[str, Dict[str, int]]:
    findings = report["findings"]
    counts = Counter(str(item["rule_id"]) for item in findings if item["rule_id"] in NOISY_RULES)
    noisy = {rule for rule, n in counts.items() if n > threshold}
    if not noisy:
        return {}
    files: Dict[str, Set[str]] = {rule: set() for rule in noisy}
    shown: Counter[str] = Counter()
    kept = []
    for item in findings:
        rule = str(item["rule_id"])
        if rule in noisy:
            files[rule].add(str(item["file"]))
            shown[rule] += 1
            if shown[rule] > examples:
                continue
        kept.append(item)
    grouped = {
        rule: {"total": counts[rule], "shown": min(examples, counts[rule]), "files": len(files[rule])}
        for rule in sorted(noisy, key=lambda r: (-counts[r], r))
    }
    _recount(report, kept)
    report["summary"]["grouped"] = grouped
    return grouped


def apply_findings_cap(report: Dict[str, object], max_findings: int) -> None:
    findings = report["findings"]
    summary = report["summary"]
    summary["truncated"] = False
    _recount(report, findings)
    if len(findings) > max_findings:
        summary["truncated"] = True
        report["findings"] = findings[:max_findings]
        counts = Counter(str(item["severity"]) for item in report["findings"])
        summary["total_findings"] = len(report["findings"])
        summary["by_severity"] = {sev: counts.get(sev, 0) for sev in ("Critical", "High", "Medium", "Low")}


def scan_repository(
    root: Path,
    max_findings: int = 250,
    ignore_patterns: Optional[List[str]] = None,
    jobs: int = 1,
    cache: Optional[_WatchCache] = None,
    include_tests: bool = False,
) -> Dict[str, object]:
    patterns = ignore_patterns or []
    metadata = detect_project_metadata(root)
    findings: List[Finding] = []
    ext_counts: Counter[str] = Counter()
    brand_hex_counts: Counter[str] = Counter()
    visited_paths: List[str] = []
    taint_inputs: List[Tuple[str, str, List[str], str]] = []
    inline_ignores: Dict[str, Dict[int, Dict[str, str]]] = {}
    total_files = 0

    ordered_rels: List[str] = []
    active_rels: Set[str] = set()
    changed_rels: Set[str] = set()
    file_sigs: Dict[str, Tuple[int, int]] = {}
    cached_results: Dict[
        str,
        Tuple[
            List[Finding],
            Dict[int, Dict[str, str]],
            List[str],
            Optional[Tuple[str, str, List[str], str]],
        ],
    ] = {}
    uncached_tasks: List[Tuple[str, str, str, int, int, int]] = []

    for path in iter_repo_files(root, patterns):
        rel = path.relative_to(root).as_posix()
        ext = path.suffix.lower()
        total_files += 1
        visited_paths.append(rel)
        if ext:
            ext_counts[ext] += 1

        if (
            path.name in _SKIPPED_BASENAMES
            or rel == "rules/rules.json"
            or rel.endswith("/rules/rules.json")
            or (_ACTIVE_RULES_PATH is not None and path.name == _ACTIVE_RULES_PATH.name and path.resolve() == _ACTIVE_RULES_PATH)
        ):
            continue

        try:
            st = path.stat()
            mtime_ns, size = st.st_mtime_ns, st.st_size
        except OSError:
            continue

        ordered_rels.append(rel)
        active_rels.add(rel)
        file_sigs[_posix_norm(rel)] = (mtime_ns, size)

        if cache is not None and rel in cache.file_entries:
            entry = cache.file_entries[rel]
            if entry[0] == mtime_ns and entry[1] == size:
                cached_results[rel] = (entry[2], entry[3], entry[4], entry[5])
                cache.static_cache_hits += 1
                continue

        changed_rels.add(rel)
        uncached_tasks.append((str(path), rel, ext, mtime_ns, size, max_findings))

    if cache is not None:
        removed_rels = set(cache.file_entries) - active_rels
        for rem in removed_rels:
            del cache.file_entries[rem]
        changed_rels |= removed_rels

    if uncached_tasks:
        worker_count = max(1, jobs)
        if worker_count > 1 and len(uncached_tasks) >= 16:
            chunk = max(1, len(uncached_tasks) // (worker_count * 4))
            with concurrent.futures.ProcessPoolExecutor(max_workers=worker_count) as pool:
                worker_outputs = list(pool.map(_scan_single_file_worker, uncached_tasks, chunksize=chunk))
        else:
            worker_outputs = [_scan_single_file_worker(t) for t in uncached_tasks]

        for rel, mtime_ns, size, f_hits, f_ig, f_hexes, f_taint in worker_outputs:
            cached_results[rel] = (f_hits, f_ig, f_hexes, f_taint)
            if cache is not None:
                cache.file_entries[rel] = (mtime_ns, size, f_hits, f_ig, f_hexes, f_taint)

    for rel in ordered_rels:
        res = cached_results.get(rel)
        if res is None:
            continue
        f_hits, f_ig, f_hexes, f_taint = res
        if f_ig:
            inline_ignores[rel] = f_ig
        for hx in f_hexes:
            brand_hex_counts[hx] += 1
        if f_hits:
            findings.extend(f_hits)
        if f_taint is not None:
            taint_inputs.append(f_taint)

    if taint_inputs:
        taint_hits, cleared_by_file = analyze_repository_taint(
            taint_inputs,
            cache=cache,
            file_sigs=file_sigs,
            changed_files=changed_rels if cache is not None else None,
        )
        if cleared_by_file:
            findings[:] = [
                f for f in findings
                if (f.line, f.rule_id) not in cleared_by_file.get(f.file, set())
                and not (f.rule_id == "dangerous-html" and (f.line, "xss-user-input") in cleared_by_file.get(f.file, set()))
            ]
        already = {(f.file, f.line, f.rule_id) for f in findings}
        shell_lines = {
            (f.file, f.line) for f in findings if f.rule_id in {"command-eval-sink", "ast-py-subprocess-shell"}
        }
        for taint_hit in taint_hits:
            if (taint_hit.file, taint_hit.line, taint_hit.rule_id) in already:
                continue
            if taint_hit.rule_id == "shell-command-interpolation" and (taint_hit.file, taint_hit.line) in shell_lines:
                continue
            findings.append(taint_hit)

    if not include_tests:
        for f in findings:
            if is_test_path(f.file) and not f.message.endswith(TEST_CODE_NOTE):
                f.severity = "Low"
                f.message += TEST_CODE_NOTE

    suppressions: List[Dict[str, object]] = []
    if inline_ignores:
        kept_findings: List[Finding] = []
        for f in findings:
            file_ig = inline_ignores.get(f.file)
            reason = None
            if file_ig:
                same_line = file_ig.get(f.line, {})
                prev_line = file_ig.get(f.line - 1, {})
                reason = same_line.get(f.rule_id) or prev_line.get(f.rule_id)
            if reason:
                suppressions.append(
                    {
                        "file": f.file,
                        "line": f.line,
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "reason": reason,
                    }
                )
            else:
                kept_findings.append(f)
        findings = kept_findings

    findings = filter_duplicate_findings(findings, visited_paths)
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line, f.rule_id))
    truncated = len(findings) > max_findings
    total_before_truncation = len(findings)
    by_rule = dict(sorted(Counter(f.rule_id for f in findings).items(), key=lambda kv: (-kv[1], kv[0])))
    if len(findings) > max_findings:
        findings = findings[:max_findings]

    metadata["domain_profile"] = detect_domain_profile(root, visited_paths)
    metadata["detected_brand_colors"] = [color for color, _ in brand_hex_counts.most_common(6)]
    metadata["ignore_patterns_loaded"] = len(patterns)
    metadata["rules_source"] = "embedded" if RULES_SOURCE == "embedded" else "rules.json"

    counts = Counter(f.severity for f in findings)
    return {
        "metadata": metadata,
        "summary": {
            "files_scanned": total_files,
            "top_extensions": ext_counts.most_common(8),
            "total_findings": len(findings),
            "suppressed_count": len(suppressions),
            "by_severity": {
                "Critical": counts.get("Critical", 0),
                "High": counts.get("High", 0),
                "Medium": counts.get("Medium", 0),
                "Low": counts.get("Low", 0),
            },
            "truncated": truncated,
            "total_before_truncation": total_before_truncation,
            "by_rule": by_rule,
        },
        "findings": [serialize_finding(f) for f in findings],
        "suppressions": suppressions,
    }


def _sarif_level(severity: str) -> str:
    if severity in ("Critical", "High"):
        return "error"
    if severity == "Medium":
        return "warning"
    return "note"


def format_sarif(report: Dict[str, object]) -> str:
    """Format scan findings as SARIF 2.1.0 with `codeFlows` for taint traces."""
    findings = report.get("findings", [])
    rules_map: Dict[str, Dict[str, object]] = {}
    results: List[Dict[str, object]] = []

    for item in findings:
        rule_id = str(item["rule_id"])
        sev = str(item["severity"])
        level = _sarif_level(sev)
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"{item['category']}: {rule_id}"},
                "defaultConfiguration": {"level": level},
                "properties": {"category": item["category"], "severity": sev},
            }
        entry: Dict[str, object] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": str(item["message"])},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(item["file"])},
                        "region": {"startLine": max(1, int(item["line"]))},
                    }
                }
            ],
        }
        trace = item.get("trace")
        if isinstance(trace, list) and trace:
            thread_locations = []
            for step in trace:
                thread_locations.append(
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(step["file"])},
                                "region": {"startLine": max(1, int(step["line"]))},
                            },
                            "message": {"text": f"[{step['role']}] {step['label']}"},
                        }
                    }
                )
            entry["codeFlows"] = [{"threadFlows": [{"locations": thread_locations}]}]
        results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "slop-ui-ai-auditor",
                        "informationUri": "https://github.com/rauell1/Slop-UI-AI-Auditor-Skill",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_markdown(report: Dict[str, object]) -> str:
    meta = report["metadata"]
    summary = report["summary"]
    findings = report["findings"]
    suppressions = report.get("suppressions", [])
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
        ]
    )
    if summary.get("suppressed_count", 0):
        lines.append(f"- **Inline Suppressions:** {summary['suppressed_count']}")
    if summary.get("baseline_suppressed", 0):
        lines.append(f"- **Baseline Suppressed:** {summary['baseline_suppressed']}")
    if summary.get("changed_since"):
        cs = summary["changed_since"]
        lines.append(
            f"- **Changed Since `{cs['ref']}`:** {cs['changed_files']} files changed, "
            f"{cs['unchanged_suppressed']} findings in unchanged files hidden"
        )
    lines.extend(["", "## 3. Prioritized Leads"])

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

    if suppressions:
        lines.extend(["", "## 4. Inline Suppressions", ""])
        for sup in suppressions:
            lines.append(f"- `{sup['file']}:{sup['line']}` (`{sup['rule_id']}`): {sup['reason']}")

    grouped = summary.get("grouped") or {}
    if grouped:
        lines.extend(["", "## Grouped Low-Impact Findings", ""])
        lines.append(
            "These quality rules fired many times, which is common in large or mature codebases. "
            "The table above keeps a few examples of each; re-run with `--all-findings` to list every one."
        )
        lines.append("")
        for rid, g in grouped.items():
            lines.append(f"- `{rid}`: {g['total']} findings in {g['files']} files ({g['shown']} shown)")

    if summary["truncated"]:
        cut = int(summary.get("total_before_truncation", 0)) - int(summary["total_findings"])
        lines.append("")
        lines.append(
            f"> Note: {cut} more findings were cut by the `--max-findings` cap of {summary['total_findings']}. "
            f"Re-run with `--max-findings {summary.get('total_before_truncation', 0)}` to see them all."
        )
        by_rule = summary.get("by_rule") or {}
        if by_rule:
            lines.extend(["", "Findings per rule before the cap:", ""])
            for rid, n in by_rule.items():
                lines.append(f"- `{rid}`: {n}")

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


def finding_key(item: Dict[str, object]) -> Tuple[str, str, int]:
    return (str(item.get("file", "")), str(item.get("rule_id", "")), int(item.get("line", 0)))


def run_watch_loop(
    root: Path,
    *,
    output_format: str,
    max_findings: int,
    ignore_patterns: List[str],
    interval: float,
    jobs: int = 1,
    baseline_fps: Optional[Set[Tuple[str, str, str]]] = None,
    include_tests: bool = False,
) -> int:
    poll_interval = max(0.5, interval)
    watch_cache = _WatchCache()
    prev_snapshot = snapshot_mtimes(root, ignore_patterns)
    prev_report = scan_repository(
        root, max_findings=max_findings, ignore_patterns=ignore_patterns, jobs=jobs, cache=watch_cache,
        include_tests=include_tests,
    )
    if baseline_fps:
        apply_baseline_filter(prev_report, baseline_fps)
    prev_keys = {finding_key(item) for item in prev_report["findings"]}

    now_label = time.strftime("%H:%M:%S")
    if output_format == "json":
        print(json.dumps({"event": "initial", "timestamp": now_label, "report": prev_report}), flush=True)
    elif output_format == "sarif":
        print(format_sarif(prev_report), flush=True)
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

            report = scan_repository(
                root, max_findings=max_findings, ignore_patterns=ignore_patterns, jobs=jobs, cache=watch_cache,
                include_tests=include_tests,
            )
            if baseline_fps:
                apply_baseline_filter(report, baseline_fps)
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
            elif output_format == "sarif":
                print(format_sarif(report), flush=True)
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
        if output_format not in ("json", "sarif"):
            print("\nStopped watch mode.", flush=True)
        return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic security, API vulnerability, AI-slop, performance/SEO, and UI/UX pre-scanner."
    )
    parser.add_argument("--version", action="version", version=f"slop-ui-ai-auditor scan_slop.py {VERSION}")
    parser.add_argument("repo_root", nargs="?", default=".", help="Path to target repository root")
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional file path to write the rendered report instead of stdout",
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
        "--baseline",
        default="",
        help="Path to a baseline JSON file created by --write-baseline to suppress known leads",
    )
    parser.add_argument(
        "--write-baseline",
        default="",
        help="Write current findings to a baseline JSON file keyed by (rule_id, file, snippet hash)",
    )
    parser.add_argument(
        "--changed-since",
        default="",
        metavar="GIT_REF",
        help="Only report findings in files changed between GIT_REF and HEAD (git diff GIT_REF...HEAD); "
        "the analysis still reads the whole repository",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="Number of worker processes for per-file scanning (default: 1; taint pass stays single-process)",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=250,
        help="Maximum number of leads to emit (default: 250)",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Keep full severity for findings in test, example and fixture code (lowered to Low by default)",
    )
    parser.add_argument(
        "--all-findings",
        action="store_true",
        help="Report every finding: do not group low-impact quality rules that fire many times",
    )
    parser.add_argument(
        "--group-threshold",
        type=int,
        default=25,
        help="Group a low-impact quality rule (TODOs, silent excepts, missing meta tags and similar) "
        "when it fires more than this many times, keeping a few examples (default: 25)",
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
    jobs = max(1, args.jobs)
    baseline_fps: Optional[Set[Tuple[str, str, str]]] = None
    if args.baseline:
        bp = Path(args.baseline)
        if not bp.exists():
            print(f"Error: baseline file does not exist: {bp}", file=sys.stderr)
            return 2
        baseline_fps = load_baseline(bp)

    changed: Optional[Set[str]] = None
    if args.changed_since:
        if args.watch:
            print("Error: --changed-since cannot be combined with --watch", file=sys.stderr)
            return 2
        try:
            changed = changed_files_since(root, args.changed_since)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.watch:
        return run_watch_loop(
            root,
            output_format=args.format,
            max_findings=max_findings,
            ignore_patterns=ignore_patterns,
            interval=args.interval,
            jobs=jobs,
            baseline_fps=baseline_fps,
            include_tests=args.include_tests,
        )

    grouping = not args.all_findings
    report = scan_repository(
        root,
        max_findings=10 ** 7 if grouping else max_findings,
        ignore_patterns=ignore_patterns,
        jobs=jobs,
        include_tests=args.include_tests,
    )
    if args.write_baseline:
        write_baseline(Path(args.write_baseline), report["findings"])
    if baseline_fps is not None:
        apply_baseline_filter(report, baseline_fps)
    if changed is not None:
        apply_changed_filter(report, changed, args.changed_since)
    # The --fail-on gate counts every finding, including ones that grouping hides from the report.
    gate_by_severity = dict(report["summary"]["by_severity"])
    if grouping:
        apply_noise_grouping(report, max(0, args.group_threshold))
        apply_findings_cap(report, max_findings)

    if args.format == "json":
        rendered = json.dumps(report, indent=2)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_markdown(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if exceeds_fail_threshold(gate_by_severity, args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
