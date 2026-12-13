import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, FileText } from 'lucide-react';
import {
  loadSkillFiles,
  SKILL_FILES_META,
  type SkillFile,
  type SkillFileMeta,
} from '../lib/skillBundle';
import { triggerDownload } from '../lib/zip';

interface FileExplorerViewProps {
  selectedFileId: string;
  onSelectFile: (id: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function renderInlineMarkdown(text: string) {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code
          key={idx}
          className="px-1 py-0.5 text-[0.85em] bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 rounded font-mono"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**') && part.endsWith('**')) {
      return (
        <strong key={idx} className="font-semibold text-slate-900 dark:text-slate-100">
          {part.slice(2, -2)}
        </strong>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

function MarkdownPreview({ content }: { content: string }) {
  let body = content;
  const frontmatter: Array<{ key: string; value: string }> = [];

  if (content.startsWith('---\n')) {
    const endIdx = content.indexOf('\n---\n', 4);
    if (endIdx !== -1) {
      const fmRaw = content.slice(4, endIdx);
      body = content.slice(endIdx + 5).trimStart();
      const fmLines = fmRaw.split('\n');
      let i = 0;
      while (i < fmLines.length) {
        const line = fmLines[i];
        const keyMatch = line.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!keyMatch) {
          i += 1;
          continue;
        }
        const key = keyMatch[1];
        const rest = keyMatch[2].trim();
        if (rest === '>' || rest === '|') {
          const folded: string[] = [];
          i += 1;
          while (i < fmLines.length && (fmLines[i].startsWith('  ') || fmLines[i].trim() === '')) {
            if (fmLines[i].trim()) folded.push(fmLines[i].trim());
            i += 1;
          }
          frontmatter.push({ key, value: folded.join(' ') });
        } else if (rest === '') {
          const nested: string[] = [];
          i += 1;
          while (i < fmLines.length && fmLines[i].startsWith('  ')) {
            const sub = fmLines[i].trim();
            if (sub) nested.push(sub.replace(/^([^:]+):\s*"?(.*?)"?$/, '$1: $2'));
            i += 1;
          }
          if (nested.length > 0) {
            frontmatter.push({ key, value: nested.join(' | ') });
          }
        } else {
          frontmatter.push({ key, value: rest.replace(/^"(.*)"$/, '$1') });
          i += 1;
        }
      }
    }
  }

  const lines = body.split('\n');
  const blocks: Array<
    | { type: 'h1' | 'h2' | 'h3'; text: string }
    | { type: 'p'; text: string }
    | { type: 'ul'; items: string[] }
    | { type: 'ol'; items: string[] }
    | { type: 'code'; lang: string; code: string }
    | { type: 'table'; headers: string[]; rows: string[][] }
    | { type: 'hr' }
  > = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    if (trimmed === '---') {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      blocks.push({ type: 'code', lang, code: codeLines.join('\n') });
      continue;
    }

    if (trimmed.startsWith('# ')) {
      blocks.push({ type: 'h1', text: trimmed.slice(2) });
      i += 1;
      continue;
    }
    if (trimmed.startsWith('## ')) {
      blocks.push({ type: 'h2', text: trimmed.slice(3) });
      i += 1;
      continue;
    }
    if (trimmed.startsWith('### ')) {
      blocks.push({ type: 'h3', text: trimmed.slice(4) });
      i += 1;
      continue;
    }

    if (trimmed.startsWith('|') && i + 1 < lines.length && lines[i + 1].trim().startsWith('| :')) {
      const headers = trimmed
        .split('|')
        .slice(1, -1)
        .map((c) => c.trim());
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(
          lines[i]
            .trim()
            .split('|')
            .slice(1, -1)
            .map((c) => c.trim()),
        );
        i += 1;
      }
      blocks.push({ type: 'table', headers, rows });
      continue;
    }

    if (trimmed.startsWith('- ')) {
      const items: string[] = [];
      while (i < lines.length) {
        const cur = lines[i];
        const curTrim = cur.trim();
        if (curTrim.startsWith('- ')) {
          items.push(curTrim.replace(/^- (?:\[ \] )?/, ''));
          i += 1;
        } else if (cur.startsWith('  ') && curTrim.length > 0 && items.length > 0) {
          items[items.length - 1] = `${items[items.length - 1]} ${curTrim}`;
          i += 1;
        } else {
          break;
        }
      }
      blocks.push({ type: 'ul', items });
      continue;
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length) {
        const cur = lines[i];
        const curTrim = cur.trim();
        if (/^\d+\.\s+/.test(curTrim)) {
          items.push(curTrim.replace(/^\d+\.\s+/, ''));
          i += 1;
        } else if (cur.startsWith('   ') && curTrim.length > 0 && items.length > 0) {
          items[items.length - 1] = `${items[items.length - 1]} ${curTrim}`;
          i += 1;
        } else {
          break;
        }
      }
      blocks.push({ type: 'ol', items });
      continue;
    }

    const paraLines: string[] = [trimmed];
    i += 1;
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].trim().startsWith('#') &&
      !lines[i].trim().startsWith('- ') &&
      !lines[i].trim().startsWith('```') &&
      !lines[i].trim().startsWith('|') &&
      !/^\d+\.\s+/.test(lines[i].trim()) &&
      lines[i].trim() !== '---'
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    blocks.push({ type: 'p', text: paraLines.join(' ') });
  }

  return (
    <div className="space-y-5 max-w-3xl">
      {frontmatter.length > 0 && (
        <dl className="grid grid-cols-1 gap-3 pb-5 border-b border-slate-200 dark:border-slate-800 text-sm">
          {frontmatter.map((entry) => (
            <div key={entry.key} className="grid grid-cols-1 sm:grid-cols-[110px_1fr] gap-1 sm:gap-4">
              <dt className="font-mono text-xs text-slate-500 dark:text-slate-400 pt-0.5">
                {entry.key}
              </dt>
              <dd className="text-slate-800 dark:text-slate-200 leading-relaxed">{entry.value}</dd>
            </div>
          ))}
        </dl>
      )}

      {blocks.map((block, index) => {
        switch (block.type) {
          case 'hr':
            return <hr key={index} className="border-slate-200 dark:border-slate-800" />;
          case 'h1':
            return (
              <h2
                key={index}
                className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100"
              >
                {block.text}
              </h2>
            );
          case 'h2':
            return (
              <h3
                key={index}
                className="text-lg font-semibold text-slate-900 dark:text-slate-100 pt-2"
              >
                {block.text}
              </h3>
            );
          case 'h3':
            return (
              <h4
                key={index}
                className="text-sm font-semibold text-slate-900 dark:text-slate-100 pt-1"
              >
                {block.text}
              </h4>
            );
          case 'p':
            return (
              <p key={index} className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {renderInlineMarkdown(block.text)}
              </p>
            );
          case 'ul':
            return (
              <ul
                key={index}
                className="space-y-2 pl-5 list-disc text-sm text-slate-600 dark:text-slate-300 leading-relaxed"
              >
                {block.items.map((item, idx) => (
                  <li key={idx}>{renderInlineMarkdown(item)}</li>
                ))}
              </ul>
            );
          case 'ol':
            return (
              <ol
                key={index}
                className="space-y-2 pl-5 list-decimal text-sm text-slate-600 dark:text-slate-300 leading-relaxed"
              >
                {block.items.map((item, idx) => (
                  <li key={idx}>{renderInlineMarkdown(item)}</li>
                ))}
              </ol>
            );
          case 'code':
            return (
              <pre
                key={index}
                className="p-4 bg-slate-900 dark:bg-slate-950 text-slate-100 rounded-lg border border-slate-800 overflow-x-auto text-xs leading-relaxed font-mono"
              >
                <code>{block.code}</code>
              </pre>
            );
          case 'table':
            return (
              <div
                key={index}
                className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg"
              >
                <table className="w-full text-left text-sm border-collapse">
                  <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      {block.headers.map((header, idx) => (
                        <th
                          key={idx}
                          className="px-4 py-2.5 text-xs font-semibold text-slate-700 dark:text-slate-200"
                        >
                          {header}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 bg-white dark:bg-slate-900">
                    {block.rows.map((row, rIdx) => (
                      <tr key={rIdx}>
                        {row.map((cell, cIdx) => (
                          <td
                            key={cIdx}
                            className="px-4 py-2.5 text-sm text-slate-600 dark:text-slate-300 align-top"
                          >
                            {renderInlineMarkdown(cell)}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
        }
      })}
    </div>
  );
}

function RawSourceView({ content }: { content: string }) {
  const lines = content.replace(/\n$/, '').split('\n');
  return (
    <div className="overflow-x-auto bg-slate-950 text-slate-100 rounded-lg border border-slate-800">
      <table className="w-full border-collapse font-mono text-xs leading-6">
        <tbody>
          {lines.map((line, index) => (
            <tr key={index} className="hover:bg-slate-900/70">
              <td className="select-none text-right pr-4 pl-4 text-slate-500 tabular-nums w-12 align-top border-r border-slate-800/80">
                {index + 1}
              </td>
              <td className="pl-4 pr-6 whitespace-pre text-slate-200">{line || ' '}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function FileExplorerView({ selectedFileId, onSelectFile }: FileExplorerViewProps) {
  const [viewMode, setViewMode] = useState<'rendered' | 'raw'>('rendered');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [loadedFiles, setLoadedFiles] = useState<SkillFile[] | null>(null);

  useEffect(() => {
    let active = true;
    loadSkillFiles().then((files) => {
      if (active) setLoadedFiles(files);
    });
    return () => {
      active = false;
    };
  }, []);

  const fileList: SkillFileMeta[] = loadedFiles ?? SKILL_FILES_META;
  const activeMeta: SkillFileMeta =
    fileList.find((file) => file.id === selectedFileId) ?? fileList[0];
  const activeContent = loadedFiles?.find((file) => file.id === activeMeta.id)?.content ?? null;

  const effectiveMode = activeMeta.language !== 'markdown' ? 'raw' : viewMode;

  const handleCopy = async () => {
    if (activeContent === null) return;
    try {
      await navigator.clipboard.writeText(activeContent);
      setCopiedId(activeMeta.id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch (err) {
      console.warn('Clipboard copy unavailable:', err);
    }
  };

  const handleDownloadFile = () => {
    if (activeContent === null) return;
    const filename = activeMeta.relativePath.split('/').pop() ?? 'file.txt';
    const mime =
      activeMeta.language === 'python'
        ? 'text/x-python'
        : activeMeta.language === 'javascript'
          ? 'text/javascript'
          : activeMeta.language === 'json'
            ? 'application/json'
            : activeMeta.language === 'text'
              ? 'text/plain'
              : 'text/markdown';
    triggerDownload(new Blob([activeContent], { type: mime }), filename);
  };

  const totalLines = fileList.reduce((sum, f) => sum + f.lines, 0);
  const totalBytes = fileList.reduce((sum, f) => sum + f.bytes, 0);
  const specCount = fileList.filter((f) => f.role === 'Entrypoint').length;
  const refCount = fileList.filter((f) => f.role === 'Reference').length;
  const scriptCount = fileList.filter((f) => f.role === 'Script').length;
  const rulesCount = fileList.filter((f) => f.role === 'Rules').length;
  const licenseCount = fileList.filter((f) => f.role === 'License').length;

  return (
    <div className="space-y-8">
      {/* Package summary strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Package Files</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums font-mono">
            {fileList.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {specCount} spec · {refCount} playbooks · {scriptCount} scripts
            {rulesCount > 0 ? ` · ${rulesCount} rules` : ''}
            {licenseCount > 0 ? ` · ${licenseCount} license` : ''}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">SKILL.md Budget</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums font-mono">
            {fileList[0].lines} lines
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Progressive disclosure compliant
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Corpus</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums font-mono">
            {totalLines} lines
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {formatBytes(totalBytes)} uncompressed
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Scanner Runtime</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono">
            Python 3.8+
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Zero deps · CI `--fail-on` ready
          </div>
        </div>
      </section>

      {/* File selector tabs + Document viewer */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-4 pt-3 flex items-center gap-1 overflow-x-auto">
          {fileList.map((file) => {
            const isActive = file.id === activeMeta.id;
            const Icon = file.language !== 'markdown' ? FileCode2 : FileText;
            return (
              <button
                key={file.id}
                type="button"
                onClick={() => onSelectFile(file.id)}
                className={`flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                  isActive
                    ? 'border-slate-900 dark:border-slate-100 text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-900 rounded-t-md'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span className="font-mono">{file.relativePath}</span>
              </button>
            );
          })}
        </div>

        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              {activeMeta.title}
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{activeMeta.role}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{activeMeta.lines} lines</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatBytes(activeMeta.bytes)}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono truncate">{activeMeta.bundlePath}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {activeMeta.language === 'markdown' && (
              <div
                className="flex items-center p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md"
                role="tablist"
                aria-label="File view mode"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={effectiveMode === 'rendered'}
                  onClick={() => setViewMode('rendered')}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                    effectiveMode === 'rendered'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  Preview
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={effectiveMode === 'raw'}
                  onClick={() => setViewMode('raw')}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100 ${
                    effectiveMode === 'raw'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  Raw Source
                </button>
              </div>
            )}

            <button
              type="button"
              onClick={handleCopy}
              disabled={activeContent === null}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              {copiedId === activeMeta.id ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy File</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleDownloadFile}
              disabled={activeContent === null}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Save File</span>
            </button>
          </div>
        </div>

        <div className="px-6 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
          {activeMeta.summary}
        </div>

        <div className="p-6">
          {activeContent === null ? (
            <p role="status" className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
              Loading file contents...
            </p>
          ) : effectiveMode === 'rendered' ? (
            <MarkdownPreview content={activeContent} />
          ) : (
            <RawSourceView content={activeContent} />
          )}
        </div>
      </section>
    </div>
  );
}
