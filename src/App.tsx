/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { lazy, Suspense, useEffect, useState } from 'react';
import {
  CheckSquare,
  Compass,
  Download,
  FileCode2,
  FileText,
  FolderTree,
  Gauge,
  Menu,
  Moon,
  ScanSearch,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import { DOMAIN_BLUEPRINTS } from './lib/domainBlueprints';
import {
  AUDIT_CHECKLIST_ITEMS,
  loadSkillFiles,
  SKILL_FILES_META,
  SKILL_NAME,
} from './lib/skillBundle';
import { createZipBlob, triggerDownload } from './lib/zip';

// Each section loads on demand so the first paint only ships the shell.
const BenchmarkView = lazy(() =>
  import('./components/BenchmarkView').then((m) => ({ default: m.BenchmarkView })),
);
const ChecklistView = lazy(() =>
  import('./components/ChecklistView').then((m) => ({ default: m.ChecklistView })),
);
const DomainBlueprintsView = lazy(() =>
  import('./components/DomainBlueprintsView').then((m) => ({ default: m.DomainBlueprintsView })),
);
const FileExplorerView = lazy(() =>
  import('./components/FileExplorerView').then((m) => ({ default: m.FileExplorerView })),
);
const InstallPromptsView = lazy(() =>
  import('./components/InstallPromptsView').then((m) => ({ default: m.InstallPromptsView })),
);
const ScannerSandboxView = lazy(() =>
  import('./components/ScannerSandboxView').then((m) => ({ default: m.ScannerSandboxView })),
);

type WorkspaceSection = 'files' | 'domains' | 'checklist' | 'scanner' | 'benchmarks' | 'install';
type ThemeMode = 'light' | 'dark';

const THEME_STORAGE_KEY = 'slop-ui-ai-auditor:theme';

const NAV_ITEMS: Array<{
  id: WorkspaceSection;
  label: string;
  breadcrumb: string;
  icon: typeof FolderTree;
}> = [
  { id: 'files', label: 'Skill Package', breadcrumb: 'Skill Package', icon: FolderTree },
  { id: 'domains', label: 'Domain Blueprints', breadcrumb: 'Domain Blueprints', icon: Compass },
  { id: 'checklist', label: 'Audit Checklist', breadcrumb: 'Audit Checklist', icon: CheckSquare },
  {
    id: 'scanner',
    label: 'Security & Slop Scanner',
    breadcrumb: 'Security & Slop Scanner',
    icon: ScanSearch,
  },
  { id: 'benchmarks', label: 'Benchmarks & Eval', breadcrumb: 'Benchmarks & Eval', icon: Gauge },
  { id: 'install', label: 'Install, CI & Prompts', breadcrumb: 'Install, CI & Prompts', icon: Terminal },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<WorkspaceSection>('files');
  const [selectedFileId, setSelectedFileId] = useState<string>(SKILL_FILES_META[0].id);
  const [selectedDomainPreset, setSelectedDomainPreset] = useState<string>('auto');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [downloadingBundle, setDownloadingBundle] = useState(false);
  const [downloadedNotice, setDownloadedNotice] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      return window.localStorage.getItem(THEME_STORAGE_KEY) === 'dark' ? 'dark' : 'light';
    } catch {
      return 'light';
    }
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (err) {
      console.warn('Unable to persist theme preference:', err);
    }
  }, [theme]);

  const handleDownloadBundle = async () => {
    if (downloadingBundle) return;
    setDownloadingBundle(true);
    try {
      const files = await loadSkillFiles();
      const zipBlob = createZipBlob(
        files.map((file) => ({
          path: file.bundlePath,
          content: file.content,
        })),
      );
      triggerDownload(zipBlob, `${SKILL_NAME}.zip`);
      setDownloadedNotice(true);
      setTimeout(() => setDownloadedNotice(false), 2000);
    } finally {
      setDownloadingBundle(false);
    }
  };

  const handleQuickSelectFile = (fileId: string) => {
    setSelectedFileId(fileId);
    setActiveSection('files');
    setMobileMenuOpen(false);
  };

  const handleSelectSection = (section: WorkspaceSection) => {
    setActiveSection(section);
    setMobileMenuOpen(false);
  };

  const handleUseBlueprintInPrompt = (blueprintId: string) => {
    setSelectedDomainPreset(blueprintId);
    setActiveSection('install');
    setMobileMenuOpen(false);
  };

  const handleOpenDetectedDomain = (blueprintId: string) => {
    setSelectedDomainPreset(blueprintId);
    setActiveSection('domains');
    setMobileMenuOpen(false);
  };

  const currentNav = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];
  const activeFile = SKILL_FILES_META.find((f) => f.id === selectedFileId) ?? SKILL_FILES_META[0];

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <span className="font-mono text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
          {SKILL_NAME}
        </span>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <nav aria-label="Workspace sections" className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            const countBadge =
              item.id === 'checklist'
                ? AUDIT_CHECKLIST_ITEMS.length
                : item.id === 'domains'
                  ? DOMAIN_BLUEPRINTS.length
                  : null;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectSection(item.id)}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2 text-sm font-medium rounded-md transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  isActive
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {countBadge !== null && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      isActive ? 'text-slate-300 dark:text-slate-600' : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {countBadge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
          <div className="px-3 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
            Bundle Files ({SKILL_FILES_META.length})
          </div>
          <ul className="space-y-0.5">
            {SKILL_FILES_META.map((file) => {
              const isSelected = activeSection === 'files' && selectedFileId === file.id;
              const Icon = file.language !== 'markdown' ? FileCode2 : FileText;
              return (
                <li key={file.id}>
                  <button
                    type="button"
                    onClick={() => handleQuickSelectFile(file.id)}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-xs transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                      isSelected
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100 font-medium'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <Icon className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" aria-hidden="true" />
                      <span className="font-mono truncate">{file.relativePath}</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                      {file.lines}L
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      </div>

      {/* Sidebar footer: Standard metadata + Light/Dark theme switch */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Appearance</span>
          <div
            className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md"
            role="group"
            aria-label="Color theme"
          >
            <button
              type="button"
              onClick={() => setTheme('light')}
              aria-pressed={theme === 'light'}
              className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                theme === 'light'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Sun className="w-3 h-3" aria-hidden="true" />
              <span>Light</span>
            </button>
            <button
              type="button"
              onClick={() => setTheme('dark')}
              aria-pressed={theme === 'dark'}
              className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                theme === 'dark'
                  ? 'bg-slate-900 text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              <Moon className="w-3 h-3" aria-hidden="true" />
              <span>Dark</span>
            </button>
          </div>
        </div>
        <div className="text-xs text-slate-500 dark:text-slate-400">
          Open SKILL.md · {SKILL_FILES_META.length} files · Zero deps
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[264px] shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/50 dark:bg-black/70"
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 w-[280px] max-w-[85vw] bg-white dark:bg-slate-900 h-full border-r border-slate-200 dark:border-slate-800">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb left, 1 primary action right */}
        <header className="h-14 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <Menu className="w-5 h-5" aria-hidden="true" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="font-mono font-medium text-slate-500 dark:text-slate-400 hidden sm:inline truncate">
                {SKILL_NAME}
              </span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                {currentNav.breadcrumb}
              </span>
              {activeSection === 'files' && (
                <>
                  <span className="text-slate-300 dark:text-slate-700 hidden md:inline" aria-hidden="true">
                    /
                  </span>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400 hidden md:inline truncate">
                    {activeFile.relativePath}
                  </span>
                </>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={handleDownloadBundle}
            disabled={downloadingBundle}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {downloadingBundle
                ? 'Preparing Bundle...'
                : downloadedNotice
                  ? 'Bundle Downloaded'
                  : 'Download Skill (.zip)'}
            </span>
          </button>
        </header>

        {/* Main Content Viewport */}
        <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
          <Suspense
            fallback={
              <p role="status" className="py-12 text-center text-sm opacity-70">
                Loading section…
              </p>
            }
          >
          {activeSection === 'files' && (
            <>
              <div className="space-y-2 max-w-3xl">
                <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  Domain-Adaptive 21st-Century UI/UX, Full-Stack Security &amp; AI Slop Auditor
                </h1>
                <p className="text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed">
                  Drop{' '}
                  <code className="font-mono text-xs sm:text-sm text-slate-800 dark:text-slate-200">
                    slop-ui-ai-auditor
                  </code>{' '}
                  into any web, API, mobile, or AI codebase. It reads{' '}
                  <code className="font-mono text-xs sm:text-sm text-slate-800 dark:text-slate-200">
                    README.md
                  </code>{' '}
                  and CSS brand tokens first to tailor 21st-century UI redesigns to the real
                  industry, audits Performance &amp; SEO, hunts AI slop, and enforces security
                  gates locally or in CI.
                </p>
              </div>
              <FileExplorerView
                selectedFileId={selectedFileId}
                onSelectFile={setSelectedFileId}
              />
            </>
          )}

          {activeSection === 'domains' && (
            <DomainBlueprintsView
              initialBlueprintId={selectedDomainPreset === 'auto' ? undefined : selectedDomainPreset}
              onUseInPromptBuilder={handleUseBlueprintInPrompt}
              onOpenReferenceFile={() => handleQuickSelectFile('ref-domain-blueprints')}
            />
          )}

          {activeSection === 'checklist' && <ChecklistView />}
          {activeSection === 'scanner' && (
            <ScannerSandboxView onApplyDetectedDomain={handleOpenDetectedDomain} />
          )}
          {activeSection === 'benchmarks' && <BenchmarkView />}
          {activeSection === 'install' && (
            <InstallPromptsView
              selectedDomainPreset={selectedDomainPreset}
              onChangeDomainPreset={setSelectedDomainPreset}
              onDownloadBundle={handleDownloadBundle}
              downloadingBundle={downloadingBundle}
            />
          )}
          </Suspense>
        </main>
      </div>
    </div>
  );
}
