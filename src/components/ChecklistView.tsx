import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, RotateCcw, Search } from 'lucide-react';
import { AUDIT_CHECKLIST_ITEMS, type ChecklistDomain } from '../lib/skillBundle';

const STORAGE_KEY = 'slop-ui-ai-auditor:checked-items';

type DomainFilter = 'All' | ChecklistDomain;

export function ChecklistView() {
  const [domainFilter, setDomainFilter] = useState<DomainFilter>('All');
  const [query, setQuery] = useState('');
  const [checkedIds, setCheckedIds] = useState<Record<string, boolean>>(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      return raw ? (JSON.parse(raw) as Record<string, boolean>) : {};
    } catch {
      return {};
    }
  });
  const [copiedReport, setCopiedReport] = useState(false);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(checkedIds));
    } catch (err) {
      console.warn('Unable to persist checklist progress:', err);
    }
  }, [checkedIds]);

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    return AUDIT_CHECKLIST_ITEMS.filter((item) => {
      if (domainFilter !== 'All' && item.domain !== domainFilter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.detail.toLowerCase().includes(q) ||
        item.section.toLowerCase().includes(q)
      );
    });
  }, [domainFilter, query]);

  const totalCount = AUDIT_CHECKLIST_ITEMS.length;
  const verifiedCount = AUDIT_CHECKLIST_ITEMS.filter((item) => checkedIds[item.id]).length;
  const secTotal = AUDIT_CHECKLIST_ITEMS.filter((i) => i.domain === 'Security & APIs').length;
  const uiTotal = AUDIT_CHECKLIST_ITEMS.filter((i) => i.domain === '21st-C UI/UX').length;
  const perfTotal = AUDIT_CHECKLIST_ITEMS.filter((i) => i.domain === 'Performance & SEO').length;
  const aiTotal = AUDIT_CHECKLIST_ITEMS.filter((i) => i.domain === 'AI & Slop').length;

  const toggleItem = (id: string) => {
    setCheckedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleReset = () => {
    setCheckedIds({});
  };

  const handleCopyMarkdown = async () => {
    const lines = [
      '# slop-ui-ai-auditor Verification Checklist',
      '',
      `Verified: ${verifiedCount}/${totalCount}`,
      '',
      ...AUDIT_CHECKLIST_ITEMS.map(
        (item) =>
          `- [${checkedIds[item.id] ? 'x' : ' '}] **${item.title}** (${item.domain} / ${item.section})`,
      ),
    ];
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopiedReport(true);
      setTimeout(() => setCopiedReport(false), 1800);
    } catch (err) {
      console.warn('Unable to copy checklist report:', err);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Interactive 4-Domain Audit Checklists
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Parsed directly from the skill&apos;s security, 21st-century UI/UX, Performance &amp;
            SEO, and AI-slop playbooks. Track verified controls and export a Markdown sign-off.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            {copiedReport ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Copied Markdown</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export Checklist</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleReset}
            disabled={verifiedCount === 0}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <div
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md"
              role="tablist"
              aria-label="Checklist domain"
            >
              {(
                [
                  { id: 'All', label: `All (${totalCount})` },
                  { id: 'Security & APIs', label: `Security (${secTotal})` },
                  { id: '21st-C UI/UX', label: `21st-C UI/UX (${uiTotal})` },
                  { id: 'Performance & SEO', label: `Perf & SEO (${perfTotal})` },
                  { id: 'AI & Slop', label: `AI & Slop (${aiTotal})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={domainFilter === tab.id}
                  onClick={() => setDomainFilter(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                    domainFilter === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums font-mono">
              {verifiedCount} / {totalCount} verified
            </div>
          </div>

          <div className="relative w-full xl:w-64">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter checks (CORS, LCP, SQL...)"
              aria-label="Filter audit checklist items"
              className="w-full pl-9 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:bg-white dark:focus:bg-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
            />
          </div>
        </div>

        {filteredItems.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              No checklist items match your filter.
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Try a broader search term or switch back to all audit domains.
            </p>
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setDomainFilter('All');
              }}
              className="mt-4 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              Clear Filters
            </button>
          </div>
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredItems.map((item) => {
              const checked = Boolean(checkedIds[item.id]);
              return (
                <li
                  key={item.id}
                  className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <label className="flex items-start gap-3.5 px-5 py-3.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(item.id)}
                      className="mt-1 h-4 w-4 rounded border-slate-300 dark:border-slate-600 text-slate-900 focus:ring-slate-900 dark:focus:ring-slate-100 cursor-pointer shrink-0"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span
                          className={`text-sm font-medium ${
                            checked
                              ? 'line-through text-slate-400 dark:text-slate-500'
                              : 'text-slate-900 dark:text-slate-100'
                          }`}
                        >
                          {item.title}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                          {item.domain} <span aria-hidden="true">·</span> {item.section}
                        </span>
                      </div>
                      <p
                        className={`mt-1 text-xs leading-relaxed ${
                          checked
                            ? 'text-slate-400 dark:text-slate-500'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {item.detail}
                      </p>
                    </div>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
