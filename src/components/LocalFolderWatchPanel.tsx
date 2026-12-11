import { type ChangeEvent, type DragEvent, type RefObject } from 'react';
import {
  FolderSync,
  FolderUp,
  Pause,
  Play,
  RefreshCw,
  Unplug,
  Upload,
} from 'lucide-react';
import { type DirectoryHandleLike } from '../lib/folderWatch';
import { type UploadedSourceFile } from '../lib/slopScanner';

interface LocalFolderWatchPanelProps {
  folderInputRef: RefObject<HTMLInputElement | null>;
  filesInputRef: RefObject<HTMLInputElement | null>;
  isDragging: boolean;
  isScanningFiles: boolean;
  liveWatchAvailable: boolean;
  watchHandle: DirectoryHandleLike | null;
  isWatching: boolean;
  lastSyncedAt: string | null;
  lastChangedFiles: number;
  watchNotice: string | null;
  uploadedFiles: UploadedSourceFile[];
  onDragStateChange: (dragging: boolean) => void;
  onDrop: (event: DragEvent<HTMLDivElement>) => void;
  onFileChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onConnectLiveFolder: () => void;
  onToggleWatch: () => void;
  onManualRescan: () => void;
  onDisconnectWatch: () => void;
}

export function LocalFolderWatchPanel({
  folderInputRef,
  filesInputRef,
  isDragging,
  isScanningFiles,
  liveWatchAvailable,
  watchHandle,
  isWatching,
  lastSyncedAt,
  lastChangedFiles,
  watchNotice,
  uploadedFiles,
  onDragStateChange,
  onDrop,
  onFileChange,
  onConnectLiveFolder,
  onToggleWatch,
  onManualRescan,
  onDisconnectWatch,
}: LocalFolderWatchPanelProps) {
  return (
    <div className="p-5 space-y-4">
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        onChange={onFileChange}
        className="hidden"
        aria-label="Select a local project folder to scan"
      />
      <input
        ref={filesInputRef}
        type="file"
        multiple
        onChange={onFileChange}
        className="hidden"
        aria-label="Select multiple source files to scan"
      />

      <div
        onDragOver={(e) => {
          e.preventDefault();
          onDragStateChange(true);
        }}
        onDragLeave={() => onDragStateChange(false)}
        onDrop={onDrop}
        className={`p-6 rounded-lg border border-dashed text-center transition-colors ${
          isDragging
            ? 'border-slate-900 dark:border-slate-100 bg-slate-100/70 dark:bg-slate-800/60'
            : 'border-slate-300 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-950/40'
        }`}
      >
        <FolderUp
          className="w-7 h-7 mx-auto text-slate-400 dark:text-slate-500"
          aria-hidden="true"
        />
        <p className="mt-2.5 text-sm font-medium text-slate-900 dark:text-slate-100">
          {isScanningFiles
            ? 'Scanning local files...'
            : 'Connect a live folder or drop project files'}
        </p>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-xs mx-auto">
          100% local in-browser scan. Connect Live Folder to auto-re-scan every 2s as you save files
          in your editor.
        </p>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
          <button
            type="button"
            onClick={onConnectLiveFolder}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <FolderSync className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Connect Live Folder</span>
          </button>
          <button
            type="button"
            onClick={() => folderInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <FolderUp className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Select Folder</span>
          </button>
          <button
            type="button"
            onClick={() => filesInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Select Files</span>
          </button>
        </div>
        {!liveWatchAvailable && (
          <p className="mt-2.5 text-[11px] text-slate-500 dark:text-slate-400">
            Tip: Live Folder Watch requires Chromium desktop; Select Folder works in all browsers.
          </p>
        )}
      </div>

      {watchNotice && (
        <div
          className="p-3 rounded-md border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-300 leading-5"
          role="status"
        >
          {watchNotice}
        </div>
      )}

      {watchHandle && (
        <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  isWatching ? 'bg-emerald-500' : 'bg-slate-400 dark:bg-slate-600'
                }`}
                aria-hidden="true"
              />
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                {watchHandle.name}/
              </span>
              <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {isWatching ? 'Watching live (2s)' : 'Paused'}
              </span>
            </div>
            {lastSyncedAt && (
              <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                Synced {lastSyncedAt}
                {lastChangedFiles > 0 ? ` · ${lastChangedFiles} updated` : ''}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onToggleWatch}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              {isWatching ? (
                <>
                  <Pause className="w-3 h-3" aria-hidden="true" />
                  <span>Pause</span>
                </>
              ) : (
                <>
                  <Play className="w-3 h-3" aria-hidden="true" />
                  <span>Resume</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onManualRescan}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <RefreshCw className="w-3 h-3" aria-hidden="true" />
              <span>Rescan</span>
            </button>
            <button
              type="button"
              onClick={onDisconnectWatch}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:focus-visible:ring-slate-100"
            >
              <Unplug className="w-3 h-3" aria-hidden="true" />
              <span>Disconnect</span>
            </button>
          </div>
        </div>
      )}

      {uploadedFiles.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-700 dark:text-slate-300 tabular-nums">
            Loaded Source Files ({uploadedFiles.length})
          </div>
          <ul className="max-h-60 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md text-xs font-mono">
            {uploadedFiles.slice(0, 80).map((f) => (
              <li
                key={f.path}
                className="px-3 py-1.5 flex items-center justify-between gap-2 text-slate-700 dark:text-slate-300"
              >
                <span className="truncate">{f.path}</span>
                <span className="text-slate-400 tabular-nums shrink-0">
                  {f.content.split('\n').length}L
                </span>
              </li>
            ))}
            {uploadedFiles.length > 80 && (
              <li className="px-3 py-1.5 text-slate-500 dark:text-slate-400">
                + {uploadedFiles.length - 80} more files scanned
              </li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}
