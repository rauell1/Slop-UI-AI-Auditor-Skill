/**
 * Client-side File System Access API helper for live local folder watching.
 * Recursively traverses non-ignored source files and builds an mtime signature
 * so the workbench can auto-re-scan whenever files are saved in an editor.
 */

import { shouldScanUploadedPath, type UploadedSourceFile } from './slopScanner';

export interface FileSystemEntryHandleLike {
  kind: 'file' | 'directory';
  name: string;
}

export interface FileHandleLike extends FileSystemEntryHandleLike {
  kind: 'file';
  getFile(): Promise<File>;
}

export interface DirectoryHandleLike extends FileSystemEntryHandleLike {
  kind: 'directory';
  values(): AsyncIterable<FileHandleLike | DirectoryHandleLike>;
}

interface WindowWithDirectoryPicker extends Window {
  showDirectoryPicker?: (options?: {
    mode?: 'read' | 'readwrite';
  }) => Promise<DirectoryHandleLike>;
}

export interface DirectoryReadResult {
  files: UploadedSourceFile[];
  skipped: number;
  signature: Map<string, number>;
}

const SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.open-next',
  '.nuxt',
  '.svelte-kit',
  '.wrangler',
  '.turbo',
  '.vercel',
  '.cache',
  'coverage',
  'venv',
  '.venv',
  '__pycache__',
  'target',
  'vendor',
  'Pods',
  '.gradle',
]);

const MAX_WATCHED_FILES = 400;

export function supportsLiveFolderWatch(): boolean {
  if (typeof window === 'undefined') return false;
  return typeof (window as WindowWithDirectoryPicker).showDirectoryPicker === 'function';
}

export async function pickLocalDirectoryHandle(): Promise<DirectoryHandleLike> {
  const picker = (window as WindowWithDirectoryPicker).showDirectoryPicker;
  if (!picker) {
    throw new Error(
      'Live Folder Watch requires a Chromium desktop browser (Chrome or Edge). Use "Select Folder" below for one-shot folder scanning, or run `python3 scripts/scan_slop.py . --watch` locally.',
    );
  }
  return picker({ mode: 'read' });
}

export async function readDirectoryTree(
  rootHandle: DirectoryHandleLike,
): Promise<DirectoryReadResult> {
  const files: UploadedSourceFile[] = [];
  const signature = new Map<string, number>();
  let skipped = 0;

  async function walk(dirHandle: DirectoryHandleLike, prefix: string): Promise<void> {
    for await (const entry of dirHandle.values()) {
      if (files.length >= MAX_WATCHED_FILES) {
        skipped += 1;
        continue;
      }

      if (entry.kind === 'directory') {
        if (SKIP_DIRS.has(entry.name)) {
          skipped += 1;
          continue;
        }
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        await walk(entry, nextPrefix);
        continue;
      }

      const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      try {
        const file = await entry.getFile();
        if (!shouldScanUploadedPath(relPath, file.size)) {
          skipped += 1;
          continue;
        }
        const text = await file.text();
        if (text.includes('\u0000')) {
          skipped += 1;
          continue;
        }
        files.push({ path: relPath, content: text, bytes: file.size });
        signature.set(relPath, file.lastModified);
      } catch (_err) {
        skipped += 1;
      }
    }
  }

  await walk(rootHandle, '');
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, skipped, signature };
}

export function diffSignatures(
  prev: Map<string, number>,
  next: Map<string, number>,
): number {
  let changed = 0;
  for (const [path, mtime] of next.entries()) {
    if (prev.get(path) !== mtime) {
      changed += 1;
    }
  }
  for (const path of prev.keys()) {
    if (!next.has(path)) {
      changed += 1;
    }
  }
  return changed;
}
