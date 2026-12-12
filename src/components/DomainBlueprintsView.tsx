import { type ChangeEvent, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, BookOpen, Upload } from 'lucide-react';
import {
  detectDomainFromText,
  DOMAIN_BLUEPRINTS,
  type DomainBlueprint,
} from '../lib/domainBlueprints';

interface DomainBlueprintsViewProps {
  initialBlueprintId?: string;
  onUseInPromptBuilder: (blueprintId: string) => void;
  onOpenReferenceFile: () => void;
}

export function DomainBlueprintsView({
  initialBlueprintId,
  onUseInPromptBuilder,
  onOpenReferenceFile,
}: DomainBlueprintsViewProps) {
  const [selectedId, setSelectedId] = useState<string>(
    initialBlueprintId && DOMAIN_BLUEPRINTS.some((b) => b.id === initialBlueprintId)
      ? initialBlueprintId
      : DOMAIN_BLUEPRINTS[0].id,
  );
  const [readmeDraft, setReadmeDraft] = useState('');
  const [uploadedName, setUploadedName] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (initialBlueprintId && DOMAIN_BLUEPRINTS.some((b) => b.id === initialBlueprintId)) {
      setSelectedId(initialBlueprintId);
    }
  }, [initialBlueprintId]);

  const detection = useMemo(() => {
    if (!readmeDraft.trim()) return null;
    return detectDomainFromText(readmeDraft);
  }, [readmeDraft]);

  useEffect(() => {
    if (detection?.blueprint) {
      setSelectedId(detection.blueprint.id);
    }
  }, [detection]);

  const handleReadmeUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) return;
    try {
      const text = await file.text();
      setUploadedName(file.name);
      setReadmeDraft(text);
    } catch (err) {
      console.warn('Unable to read uploaded README file:', err);
    } finally {
      event.target.value = '';
    }
  };

  const active: DomainBlueprint =
    DOMAIN_BLUEPRINTS.find((item) => item.id === selectedId) ?? DOMAIN_BLUEPRINTS[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Domain-Adaptive 21st-Century Redesign Blueprints
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Before redesigning any interface, the skill reads{' '}
            <code className="font-mono text-xs text-slate-800 dark:text-slate-200">README.md</code>,
            routes, and existing brand assets to match the project&apos;s real industry, preserving
            established brand colors when present and generating a domain-native system when absent.
          </p>
        </div>

        <button
          type="button"
          onClick={onOpenReferenceFile}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
        >
          <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Open Blueprint Reference</span>
        </button>
      </div>

      {/* Interactive README Auto-Detector */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Auto-Detect Industry from README.md
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Paste or upload a project&apos;s README (or CSS tokens) to automatically select the
              matching redesign blueprint and extract brand colors.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".md,.txt,.html,.css,.json"
              onChange={handleReadmeUpload}
              className="hidden"
              aria-label="Upload README file for domain auto-detection"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Upload README</span>
            </button>
            {readmeDraft && (
              <button
                type="button"
                onClick={() => {
                  setReadmeDraft('');
                  setUploadedName(null);
                }}
                className="px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        <div className="p-5 space-y-3">
          <label htmlFor="readme-detector-input" className="sr-only">
            Paste project README text
          </label>
          <textarea
            id="readme-detector-input"
            value={readmeDraft}
            onChange={(e) => setReadmeDraft(e.target.value)}
            rows={3}
            placeholder="Paste your README.md summary here (e.g. 'St. Mercy Regional Hospital: patient appointment portal, cardiology & urgent care triage, brand color #0F766E')..."
            className="w-full px-3.5 py-2.5 text-xs leading-relaxed text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:bg-white dark:focus:bg-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-100"
          />

          {detection && (
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs">
              <div className="flex flex-wrap items-center gap-2 text-slate-600 dark:text-slate-300">
                {uploadedName && (
                  <>
                    <span className="font-mono text-slate-500 dark:text-slate-400">{uploadedName}</span>
                    <span aria-hidden="true">·</span>
                  </>
                )}
                {detection.blueprint ? (
                  <>
                    <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                      Matched: {detection.blueprint.name}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>Cues: {detection.matchedKeywords.join(', ')}</span>
                  </>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">
                    No strong industry keywords matched yet: select a blueprint manually below.
                  </span>
                )}
              </div>

              {detection.extractedColors.length > 0 && (
                <div className="flex items-center gap-2">
                  <span className="text-slate-500 dark:text-slate-400">Extracted brand colors:</span>
                  <div className="flex items-center gap-1.5">
                    {detection.extractedColors.map((hex) => (
                      <span key={hex} className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <span
                          className="w-3 h-3 rounded-xs border border-slate-300 dark:border-slate-700 inline-block"
                          style={{ backgroundColor: hex }}
                          aria-hidden="true"
                        />
                        {hex}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Mandatory 3-step README-First Gate strip */}
      <section className="grid grid-cols-1 md:grid-cols-3 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            01. Read README &amp; Copy First
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Inspect <code className="font-mono text-[11px]">README.md</code>, metadata, routes, and
            domain terms to identify the real business sector and user tasks.
          </p>
        </div>
        <div className="p-4">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            02. Preserve Real Brand Assets
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Keep existing logos and brand colors if present, harmonizing them into a WCAG AA 60-30-10
            token scale. Synthesize a fallback palette only when none exists.
          </p>
        </div>
        <div className="p-4">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            03. Apply Industry Blueprint
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Elevate typography, layout structures, and trust signals specific to that industry, so a
            hospital never looks like a generic startup template.
          </p>
        </div>
      </section>

      {/* Blueprint selector + detail sheet */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div
          className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-4 pt-3 flex items-center gap-1 overflow-x-auto"
          role="tablist"
          aria-label="Industry redesign blueprints"
        >
          {DOMAIN_BLUEPRINTS.map((blueprint) => {
            const isActive = blueprint.id === active.id;
            return (
              <button
                key={blueprint.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => setSelectedId(blueprint.id)}
                className={`px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  isActive
                    ? 'border-slate-900 dark:border-slate-100 text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-900 rounded-t-md'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {blueprint.name}
              </button>
            );
          })}
        </div>

        <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="min-w-0">
            <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">{active.name}</h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{active.industries}</p>
          </div>
          <button
            type="button"
            onClick={() => onUseInPromptBuilder(active.id)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <span>Use in Prompt Builder</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                README &amp; Route Discovery Cues
              </div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {active.readmeCues.join(' · ')}
              </p>
            </div>
            <div className="lg:col-span-7">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                21st-Century Visual Posture
              </div>
              <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {active.visualPosture}
              </p>
            </div>
          </div>

          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 space-y-2.5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Typography Pairing (2+1 Rule)
              </div>
              <dl className="space-y-1.5 text-xs">
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 shrink-0">Display</dt>
                  <dd className="text-slate-800 dark:text-slate-200 font-medium text-right">
                    {active.typography.display}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 shrink-0">Body</dt>
                  <dd className="text-slate-800 dark:text-slate-200 font-medium text-right">
                    {active.typography.body}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 shrink-0">Data / Mono</dt>
                  <dd className="text-slate-800 dark:text-slate-200 font-mono text-right">
                    {active.typography.mono}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="lg:col-span-7 space-y-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Fallback 60-30-10 Palette
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  Used only if project has no existing brand palette
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {active.fallbackPalette.map((swatch) => (
                  <div
                    key={swatch.role}
                    className="border border-slate-200 dark:border-slate-800 rounded-md p-2.5 bg-white dark:bg-slate-950/60"
                  >
                    <div
                      className="h-7 w-full rounded border border-slate-200/80 dark:border-slate-700"
                      style={{ backgroundColor: swatch.hex }}
                      aria-hidden="true"
                    />
                    <div className="mt-2 text-xs font-medium text-slate-800 dark:text-slate-200 truncate">
                      {swatch.role}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {swatch.hex}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Essential Layout &amp; User Journey Structures
              </div>
              <ul className="mt-2.5 space-y-2 list-disc pl-5 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {active.essentialStructures.map((point, index) => (
                  <li key={index}>{point}</li>
                ))}
              </ul>
            </div>

            <div className="lg:col-span-5">
              <div className="text-xs font-semibold text-red-700 dark:text-red-400">
                Domain Anti-Patterns to Eliminate
              </div>
              <ul className="mt-2.5 space-y-2 list-disc pl-5 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {active.antiPatterns.map((point, index) => (
                  <li key={index}>{point}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
