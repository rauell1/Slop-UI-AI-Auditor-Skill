import skillMdRaw from '../../skills/slop-ui-ai-auditor/SKILL.md?raw';
import aiSlopRefRaw from '../../skills/slop-ui-ai-auditor/references/ai-and-slop-audit.md?raw';
import securityApiRefRaw from '../../skills/slop-ui-ai-auditor/references/security-and-api-audit.md?raw';
import uiUxRefRaw from '../../skills/slop-ui-ai-auditor/references/ui-ux-audit.md?raw';
import domainBlueprintsRefRaw from '../../skills/slop-ui-ai-auditor/references/domain-design-blueprints.md?raw';
import perfSeoRefRaw from '../../skills/slop-ui-ai-auditor/references/performance-and-seo-audit.md?raw';
import scanScriptRaw from '../../skills/slop-ui-ai-auditor/scripts/scan_slop.py?raw';
import benchmarkScriptRaw from '../../skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py?raw';
import runtimeVerifierRaw from '../../skills/slop-ui-ai-auditor/scripts/verify_runtime.mjs?raw';

export type SkillFileRole = 'Entrypoint' | 'Reference' | 'Script';
export type ChecklistDomain = 'Security & APIs' | '21st-C UI/UX' | 'Performance & SEO' | 'AI & Slop';

export interface SkillFile {
  id: string;
  relativePath: string;
  bundlePath: string;
  title: string;
  role: SkillFileRole;
  language: 'markdown' | 'python' | 'javascript';
  summary: string;
  content: string;
  lines: number;
  bytes: number;
}

export interface ChecklistItem {
  id: string;
  domain: ChecklistDomain;
  section: string;
  title: string;
  detail: string;
  sourceFile: string;
}

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

function lineCount(text: string): number {
  return text.replace(/\n$/, '').split('\n').length;
}

export const SKILL_NAME = 'slop-ui-ai-auditor';

export const SKILL_FILES: SkillFile[] = [
  {
    id: 'skill-md',
    relativePath: 'SKILL.md',
    bundlePath: `${SKILL_NAME}/SKILL.md`,
    title: 'Core Skill Specification',
    role: 'Entrypoint',
    language: 'markdown',
    summary:
      '5-phase workflow covering stack discovery, README-first domain & brand profiling, progressive disclosure across 5 playbooks, CI gates, and mandatory verification.',
    content: skillMdRaw,
    lines: lineCount(skillMdRaw),
    bytes: byteLength(skillMdRaw),
  },
  {
    id: 'ref-security-api',
    relativePath: 'references/security-and-api-audit.md',
    bundlePath: `${SKILL_NAME}/references/security-and-api-audit.md`,
    title: 'Full-Stack Security & API Hardening Checklist',
    role: 'Reference',
    language: 'markdown',
    summary:
      'Deep checklist across auth & access control, SQL/NoSQL/command injection, XSS/CSRF, path confinement, SSRF, secrets/CORS/headers/rate limits, AI prompt safety, and dependency audits.',
    content: securityApiRefRaw,
    lines: lineCount(securityApiRefRaw),
    bytes: byteLength(securityApiRefRaw),
  },
  {
    id: 'ref-domain-blueprints',
    relativePath: 'references/domain-design-blueprints.md',
    bundlePath: `${SKILL_NAME}/references/domain-design-blueprints.md`,
    title: 'Domain-Adaptive Redesign Blueprints',
    role: 'Reference',
    language: 'markdown',
    summary:
      'README-first discovery gate, brand preservation rule, and 5 concrete industry blueprints (Healthcare/Hospitals, Marketing/SaaS, Energy/Climate, E-Commerce/FinTech/Hospitality, Education/Gov/DevTools).',
    content: domainBlueprintsRefRaw,
    lines: lineCount(domainBlueprintsRefRaw),
    bytes: byteLength(domainBlueprintsRefRaw),
  },
  {
    id: 'ref-ui-ux',
    relativePath: 'references/ui-ux-audit.md',
    bundlePath: `${SKILL_NAME}/references/ui-ux-audit.md`,
    title: '21st-Century UI/UX & Design System Playbook',
    role: 'Reference',
    language: 'markdown',
    summary:
      'Universal 21st-century design craft, typography & 60-30-10 restraint, single-elevation depth, responsive overflow safety, async state completeness, and WCAG AA accessibility.',
    content: uiUxRefRaw,
    lines: lineCount(uiUxRefRaw),
    bytes: byteLength(uiUxRefRaw),
  },
  {
    id: 'ref-perf-seo',
    relativePath: 'references/performance-and-seo-audit.md',
    bundlePath: `${SKILL_NAME}/references/performance-and-seo-audit.md`,
    title: 'Performance, SEO & Core Web Vitals Checklist',
    role: 'Reference',
    language: 'markdown',
    summary:
      'Focused audit checklist for LCP/CLS/INP responsiveness, image/font optimization, non-blocking scripts, bundle pruning, metadata/OG tags, and semantic crawlability.',
    content: perfSeoRefRaw,
    lines: lineCount(perfSeoRefRaw),
    bytes: byteLength(perfSeoRefRaw),
  },
  {
    id: 'ref-ai-slop',
    relativePath: 'references/ai-and-slop-audit.md',
    bundlePath: `${SKILL_NAME}/references/ai-and-slop-audit.md`,
    title: 'AI Slop & Async Integration Checklist',
    role: 'Reference',
    language: 'markdown',
    summary:
      'Deep checklist for dead/duplicate fixes, no-op handlers, timeouts/retries, runtime output validation, stale model IDs, token budgets, and caller graph checks.',
    content: aiSlopRefRaw,
    lines: lineCount(aiSlopRefRaw),
    bytes: byteLength(aiSlopRefRaw),
  },
  {
    id: 'script-scan',
    relativePath: 'scripts/scan_slop.py',
    bundlePath: `${SKILL_NAME}/scripts/scan_slop.py`,
    title: 'Deterministic Pre-Scanner (Python AST + Multi-Line + CI)',
    role: 'Script',
    language: 'python',
    summary:
      'Zero-dependency Python 3.8+ CLI with stdlib AST checks, 11-sink cross-file taint tracking, SARIF 2.1.0, --baseline, inline slop-ignore, incremental --watch cache, --jobs N, --fail-on, and .slopignore.',
    content: scanScriptRaw,
    lines: lineCount(scanScriptRaw),
    bytes: byteLength(scanScriptRaw),
  },
  {
    id: 'script-benchmark',
    relativePath: 'scripts/benchmark_scanner.py',
    bundlePath: `${SKILL_NAME}/scripts/benchmark_scanner.py`,
    title: 'Rule Accuracy & Scale Benchmark Suite (Python 3)',
    role: 'Script',
    language: 'python',
    summary:
      'Zero-dependency evaluation harness measuring Precision, Recall, and F1 across 126 must-catch/must-ignore fixtures plus synthetic 500-file and 3,000-file import-graph throughput benchmarking.',
    content: benchmarkScriptRaw,
    lines: lineCount(benchmarkScriptRaw),
    bytes: byteLength(benchmarkScriptRaw),
  },
  {
    id: 'script-runtime-verify',
    relativePath: 'scripts/verify_runtime.mjs',
    bundlePath: `${SKILL_NAME}/scripts/verify_runtime.mjs`,
    title: 'Live Runtime Headers, SEO & Overflow Verifier (Node 18+)',
    role: 'Script',
    language: 'javascript',
    summary:
      'Zero-dependency Node ESM probe checking live URLs for HTTP security headers, TTFB latency, HTML SEO/alt/viewport tags, and optional Playwright 360px/768px/1440px overflow checks.',
    content: runtimeVerifierRaw,
    lines: lineCount(runtimeVerifierRaw),
    bytes: byteLength(runtimeVerifierRaw),
  },
];

function parseChecklistMarkdown(
  markdown: string,
  domain: ChecklistDomain,
  prefix: string,
  sourceFile: string,
): ChecklistItem[] {
  const lines = markdown.split('\n');
  const items: ChecklistItem[] = [];
  let currentSection: string = domain;
  let activeItem: ChecklistItem | null = null;
  let counter = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (trimmed.startsWith('## ') || trimmed.startsWith('### ')) {
      currentSection = trimmed
        .replace(/^#{2,3}\s+/, '')
        .replace(/^\d+(?:\.\d+)?\.?\s+/, '');
      activeItem = null;
      continue;
    }

    const checkboxMatch = rawLine.match(/^- \[ \] \*\*(.+?)\*\*:?\s*(.*)$/);
    if (checkboxMatch) {
      counter += 1;
      activeItem = {
        id: `${prefix}-${counter}`,
        domain,
        section: currentSection,
        title: checkboxMatch[1].replace(/:$/, '').trim(),
        detail: checkboxMatch[2].trim(),
        sourceFile,
      };
      items.push(activeItem);
      continue;
    }

    if (activeItem && rawLine.startsWith('  ') && trimmed.length > 0 && !trimmed.startsWith('-')) {
      activeItem.detail = `${activeItem.detail} ${trimmed}`.trim();
    } else if (trimmed === '') {
      activeItem = null;
    }
  }

  return items;
}

export const AUDIT_CHECKLIST_ITEMS: ChecklistItem[] = [
  ...parseChecklistMarkdown(
    securityApiRefRaw,
    'Security & APIs',
    'sec',
    'references/security-and-api-audit.md',
  ),
  ...parseChecklistMarkdown(
    uiUxRefRaw,
    '21st-C UI/UX',
    'ui',
    'references/ui-ux-audit.md',
  ),
  ...parseChecklistMarkdown(
    perfSeoRefRaw,
    'Performance & SEO',
    'perf',
    'references/performance-and-seo-audit.md',
  ),
  ...parseChecklistMarkdown(
    aiSlopRefRaw,
    'AI & Slop',
    'ai',
    'references/ai-and-slop-audit.md',
  ),
];

export interface AgentInstallTarget {
  id: string;
  agentName: string;
  projectPath: string;
  globalPath: string;
  notes: string;
}

export const AGENT_INSTALL_TARGETS: AgentInstallTarget[] = [
  {
    id: 'repo-standard',
    agentName: 'Repository-Shared (Open Standard)',
    projectPath: '.agents/skills/slop-ui-ai-auditor/',
    globalPath: '~/.agents/skills/slop-ui-ai-auditor/',
    notes: 'Commit directly to a repository so teammates, agents, and GitHub Actions CI share all 7 files.',
  },
  {
    id: 'claude-code',
    agentName: 'Claude Code',
    projectPath: '.claude/skills/slop-ui-ai-auditor/',
    globalPath: '~/.claude/skills/slop-ui-ai-auditor/',
    notes: 'Discovered via YAML frontmatter; reads README domain context and pulls targeted security, SEO & UI playbooks.',
  },
  {
    id: 'codex-cli',
    agentName: 'Codex CLI',
    projectPath: '.agents/skills/slop-ui-ai-auditor/',
    globalPath: '~/.codex/skills/slop-ui-ai-auditor/',
    notes: 'Supports the full folder hierarchy including references/ and executable scripts/scan_slop.py.',
  },
  {
    id: 'gemini-cli',
    agentName: 'Gemini CLI & Antigravity',
    projectPath: '.gemini/skills/slop-ui-ai-auditor/',
    globalPath: '~/.gemini/skills/slop-ui-ai-auditor/',
    notes: 'Progressive disclosure keeps SKILL.md lean while pulling domain blueprints, security, and perf checklists as needed.',
  },
  {
    id: 'cursor',
    agentName: 'Cursor',
    projectPath: '.cursor/skills/slop-ui-ai-auditor/',
    globalPath: '~/.cursor/skills/slop-ui-ai-auditor/',
    notes: 'Works alongside project .cursorrules or AGENTS.md without overwriting repository conventions.',
  },
];
