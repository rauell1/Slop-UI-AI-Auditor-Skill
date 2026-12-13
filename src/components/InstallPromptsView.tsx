import { useMemo, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { DOMAIN_BLUEPRINTS } from '../lib/domainBlueprints';
import { AGENT_INSTALL_TARGETS, SKILL_FILES_META } from '../lib/skillBundle';

interface InstallPromptsViewProps {
  selectedDomainPreset: string;
  onChangeDomainPreset: (domainId: string) => void;
  onDownloadBundle: () => void | Promise<void>;
  downloadingBundle?: boolean;
}

type AuditMode = 'full-fix' | 'security-focus' | 'ui-redesign' | 'perf-seo' | 'ai-focus' | 'report-only';
type CiThreshold = 'high' | 'critical';

const STACK_OPTIONS = [
  'Auto-detect any repository',
  'React / Next.js / Vite Frontend',
  'Node / Express / Cloudflare Workers API',
  'Python / FastAPI / AI Pipeline',
  'Mobile (React Native / Flutter / Swift / Kotlin)',
];

const SLOPIGNORE_SAMPLE = `# Ignore generated artifacts, vendor fixtures, and intentional test samples
src/test/fixtures/*
**/*.generated.ts
docs/legacy-examples/*
`;

export function InstallPromptsView({
  selectedDomainPreset,
  onChangeDomainPreset,
  onDownloadBundle,
  downloadingBundle = false,
}: InstallPromptsViewProps) {
  const [auditMode, setAuditMode] = useState<AuditMode>('full-fix');
  const [stackHint, setStackHint] = useState<string>(STACK_OPTIONS[0]);
  const [focusPath, setFocusPath] = useState<string>('');
  const [ciFailOn, setCiFailOn] = useState<CiThreshold>('high');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const activeBlueprint = DOMAIN_BLUEPRINTS.find((b) => b.id === selectedDomainPreset);

  const generatedPrompt = useMemo(() => {
    const modeInstruction: Record<AuditMode, string> = {
      'full-fix':
        'Run all 5 phases autonomously: fix Critical and High security/API vulnerabilities first, clean dead AI slop, apply domain-tailored 21st-century UI/UX + Performance/SEO upgrades, and re-run typecheck, lint, lockfile security audits, tests, and build.',
      'security-focus':
        'Prioritize Phase 3 (`references/security-and-api-audit.md`): audit and harden auth & resource ownership, injection/XSS/CSRF/SSRF/path confinement, secrets/CORS/headers/rate limits, AI prompt safety & cost caps, and lockfile dependency audits, then re-verify.',
      'ui-redesign':
        'Prioritize Phase 4 (`references/ui-ux-audit.md` + `references/domain-design-blueprints.md`): elevate weak or generic screens into a modern, domain-authentic 21st-century design system with full responsive, async-state, and WCAG AA polish, then re-verify.',
      'perf-seo':
        'Prioritize Core Web Vitals, Performance & SEO (`references/performance-and-seo-audit.md`): fix LCP/CLS/INP blockers, image alt & lazy loading, font swap, non-blocking scripts, bundle bloat, and page title/meta/OG/landmark structure, then re-verify.',
      'ai-focus':
        'Prioritize Phase 2 (`references/ai-and-slop-audit.md`) and AI security boundaries: remove dead/duplicate fixes and no-op handlers, add timeouts/retries/fallbacks, validate model outputs with runtime schemas, enforce token/cost caps, and update stale model IDs.',
      'report-only':
        'Run in report-only mode (do not edit files yet). Deliver the Discovery & Domain Brief, prioritized Critical-to-Low findings across security, AI slop, Performance/SEO, and domain UI/UX with exact file paths, and a concrete fix & redesign plan.',
    };

    const domainLine = activeBlueprint
      ? `Domain Blueprint: ${activeBlueprint.name}. First verify README.md and existing brand assets (preserve existing logos/brand colors if present; otherwise apply the domain palette). ${activeBlueprint.promptDirective}`
      : 'Domain Discovery: Read `README.md`, app metadata, routes, and existing brand assets first to determine the exact industry (e.g., hospital, marketing agency, energy platform, storefront, fintech, dev tool). Preserve real brand colors/logos if present, else apply the matching industry blueprint in `references/domain-design-blueprints.md`.';

    const scopeLine = focusPath.trim()
      ? `Pay special attention to \`${focusPath.trim()}\` while still auditing callers, API trust boundaries, and shared contracts across the repo.`
      : 'Audit the entire repository while ignoring generated/cache directories and `.slopignore` patterns.';

    const stackLine =
      stackHint === STACK_OPTIONS[0]
        ? 'Auto-detect the stack, repo rules (AGENTS.md / CLAUDE.md / GEMINI.md / README.md), and real verification + lockfile audit commands first.'
        : `Target stack context: ${stackHint}. Still verify actual manifests, repo rules, and real verification + lockfile audit commands first.`;

    return [
      'Use the `slop-ui-ai-auditor` skill on this repository.',
      '',
      `1. ${stackLine}`,
      `2. ${domainLine}`,
      '3. Run `scripts/scan_slop.py` first for deterministic leads (including README domain & CSS brand detection), then load the relevant playbooks (`references/security-and-api-audit.md`, `references/ai-and-slop-audit.md`, `references/ui-ux-audit.md`, `references/domain-design-blueprints.md`, and `references/performance-and-seo-audit.md`).',
      `4. ${scopeLine}`,
      `5. ${modeInstruction[auditMode]}`,
      '6. Finish with the Verification Matrix explicitly separating Verified vs. Unverified checks.',
    ].join('\n');
  }, [activeBlueprint, auditMode, stackHint, focusPath]);

  const githubWorkflowYaml = useMemo(
    () => `name: Slop, Security & SEO Pre-Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  slop-security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run deterministic pre-scanner (fail on ${ciFailOn}+)
        run: |
          python3 .agents/skills/slop-ui-ai-auditor/scripts/scan_slop.py . \\
            --format markdown \\
            --fail-on ${ciFailOn} > scan-report.md
          cat scan-report.md >> "$GITHUB_STEP_SUMMARY"
`,
    [ciFailOn],
  );

  const cliCommand = `python3 .agents/skills/slop-ui-ai-auditor/scripts/scan_slop.py . --format markdown --fail-on ${ciFailOn}`;
  const watchCliCommand =
    'python3 .agents/skills/slop-ui-ai-auditor/scripts/scan_slop.py . --watch --interval 2';

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch (err) {
      console.warn('Clipboard copy unavailable:', err);
    }
  };

  return (
    <div className="space-y-8">
      {/* Prompt Builder */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Domain-Aware Audit &amp; Redesign Prompt Builder
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Combine security hardening, Performance/SEO, AI-slop cleanup, and README-first
              industry redesign into a ready-to-run prompt.
            </p>
          </div>
          <button
            type="button"
            onClick={() => copyText('prompt', generatedPrompt)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            {copiedKey === 'prompt' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400 dark:text-emerald-600" aria-hidden="true" />
                <span>Prompt Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Prompt</span>
              </>
            )}
          </button>
        </div>

        <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-4">
            <div>
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                Audit posture
              </span>
              <div className="grid grid-cols-2 gap-1.5 p-1 bg-slate-100 dark:bg-slate-800 rounded-md">
                {(
                  [
                    { id: 'full-fix', label: 'Full Audit + Fix' },
                    { id: 'security-focus', label: 'Security & APIs' },
                    { id: 'ui-redesign', label: 'Domain UI Upgrade' },
                    { id: 'perf-seo', label: 'Perf & SEO' },
                    { id: 'ai-focus', label: 'AI & Slop Focus' },
                    { id: 'report-only', label: 'Report Only' },
                  ] as const
                ).map((mode) => (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setAuditMode(mode.id)}
                    className={`px-3 py-2 text-xs font-medium rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                      auditMode === mode.id
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label
                htmlFor="domain-preset"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Industry redesign blueprint
              </label>
              <select
                id="domain-preset"
                value={selectedDomainPreset}
                onChange={(e) => onChangeDomainPreset(e.target.value)}
                className="w-full px-3 py-2 text-xs text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
              >
                <option value="auto">Auto-detect from README.md (Recommended)</option>
                {DOMAIN_BLUEPRINTS.map((blueprint) => (
                  <option key={blueprint.id} value={blueprint.id}>
                    {blueprint.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="stack-hint"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Target stack context
              </label>
              <select
                id="stack-hint"
                value={stackHint}
                onChange={(e) => setStackHint(e.target.value)}
                className="w-full px-3 py-2 text-xs text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
              >
                {STACK_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="focus-path"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Optional focus directory or route
              </label>
              <input
                id="focus-path"
                type="text"
                value={focusPath}
                onChange={(e) => setFocusPath(e.target.value)}
                placeholder="e.g. server/api, src/pages/appointments, workers/ai"
                className="w-full px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
              />
            </div>
          </div>

          <div className="lg:col-span-7 flex flex-col">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Generated agent prompt
            </span>
            <pre className="flex-1 p-4 bg-slate-950 text-slate-100 rounded-lg text-xs leading-6 font-mono whitespace-pre-wrap overflow-x-auto border border-slate-800">
              {generatedPrompt}
            </pre>
          </div>
        </div>
      </section>

      {/* CI/CD Pull Request Gate (GitHub Actions + .slopignore) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              GitHub Actions Pull Request Gate &amp; .slopignore
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Commit the skill into <code className="font-mono">.agents/skills/slop-ui-ai-auditor/</code> and block PRs that introduce severe security or slop regressions.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="flex items-center p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md">
              {(['high', 'critical'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setCiFailOn(level)}
                  className={`px-2.5 py-1.5 text-xs font-mono rounded transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                    ciFailOn === level
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  --fail-on {level}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => copyText('gh-actions', githubWorkflowYaml)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              {copiedKey === 'gh-actions' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied YAML</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Workflow</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 space-y-2">
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
              .github/workflows/slop-security-audit.yml
            </div>
            <pre className="p-4 bg-slate-950 text-slate-100 rounded-lg text-xs leading-6 font-mono overflow-x-auto border border-slate-800">
              {githubWorkflowYaml}
            </pre>
          </div>

          <div className="lg:col-span-4 space-y-2 flex flex-col">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">.slopignore</span>
              <button
                type="button"
                onClick={() => copyText('slopignore', SLOPIGNORE_SAMPLE)}
                className="text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
              >
                {copiedKey === 'slopignore' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="flex-1 p-4 bg-slate-950 text-slate-100 rounded-lg text-xs leading-6 font-mono overflow-x-auto border border-slate-800">
              {SLOPIGNORE_SAMPLE}
            </pre>
          </div>
        </div>
      </section>

      {/* Where to Place the Skill */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Drop-In Placement Across Agents
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Install via Claude Code marketplace, skills.sh, or unzip the {SKILL_FILES_META.length}-file
              bundle into a repository-level or global skills folder.
            </p>
          </div>
          <button
            type="button"
            onClick={onDownloadBundle}
            disabled={downloadingBundle}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{downloadingBundle ? 'Preparing .zip...' : 'Download .zip Bundle'}</span>
          </button>
        </div>

        <div className="px-6 py-4 bg-slate-50/70 dark:bg-slate-950/40 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="flex items-start justify-between gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Cross-Agent CLI (Antigravity, Codex, Copilot, Cursor, Gemini, Claude)
              </div>
              <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto whitespace-pre">
                {'npx skills add rauell1/Slop-UI-AI-Auditor-Skill'}
              </code>
            </div>
            <button
              type="button"
              onClick={() => copyText('skills-sh', 'npx skills add rauell1/Slop-UI-AI-Auditor-Skill')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              {copiedKey === 'skills-sh' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          <div className="flex items-start justify-between gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Claude Code Plugin Marketplace
              </div>
              <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto whitespace-pre">
                {'/plugin marketplace add rauell1/Slop-UI-AI-Auditor-Skill\n/plugin install slop-ui-ai-auditor@slop-ui-ai-auditor'}
              </code>
            </div>
            <button
              type="button"
              onClick={() =>
                copyText(
                  'claude-plugin',
                  '/plugin marketplace add rauell1/Slop-UI-AI-Auditor-Skill\n/plugin install slop-ui-ai-auditor@slop-ui-ai-auditor',
                )
              }
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              {copiedKey === 'claude-plugin' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
              <tr>
                <th className="px-6 py-3 font-semibold">Agent / Ecosystem</th>
                <th className="px-6 py-3 font-semibold">Project-Local Path</th>
                <th className="px-6 py-3 font-semibold">Global User Path</th>
                <th className="px-6 py-3 font-semibold">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {AGENT_INSTALL_TARGETS.map((target) => (
                <tr key={target.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-6 py-3.5 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {target.agentName}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {target.projectPath}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {target.globalPath}
                  </td>
                  <td className="px-6 py-3.5 text-slate-600 dark:text-slate-400 max-w-md leading-relaxed">
                    {target.notes}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="px-6 py-4 bg-slate-50 dark:bg-slate-950/60 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                Run the deterministic pre-scanner with CI exit gating
              </div>
              <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto">
                {cliCommand}
              </code>
            </div>
            <button
              type="button"
              onClick={() => copyText('cli', cliCommand)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              {copiedKey === 'cli' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied Command</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy CLI</span>
                </>
              )}
            </button>
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                Run in real-time watch mode (live +new / -resolved deltas on save)
              </div>
              <code className="mt-1 block text-xs font-mono text-slate-600 dark:text-slate-400 overflow-x-auto">
                {watchCliCommand}
              </code>
            </div>
            <button
              type="button"
              onClick={() => copyText('cli-watch', watchCliCommand)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              {copiedKey === 'cli-watch' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied Watch CLI</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Watch CLI</span>
                </>
              )}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
