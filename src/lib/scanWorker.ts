/// <reference lib="webworker" />
/**
 * Runs the scanner off the main thread. Cancelling a scan terminates this worker
 * (see useScanWorker), so a long folder scan never blocks the UI.
 */
import {
  scanCodeSnippet,
  scanProjectFiles,
  type InlineSuppression,
  type UploadedSourceFile,
} from './slopScanner';

export type ScanRequest =
  | { id: number; kind: 'project'; files: UploadedSourceFile[]; skipped: number }
  | { id: number; kind: 'snippet'; filename: string; code: string };

declare const self: DedicatedWorkerGlobalScope;

self.onmessage = (event: MessageEvent<ScanRequest>) => {
  const req = event.data;
  try {
    if (req.kind === 'project') {
      const report = scanProjectFiles(req.files, req.skipped, (progress) => {
        self.postMessage({ id: req.id, type: 'progress', progress });
      });
      self.postMessage({ id: req.id, type: 'project', report });
    } else {
      const suppressions: InlineSuppression[] = [];
      const findings = scanCodeSnippet(req.filename, req.code, undefined, suppressions);
      self.postMessage({ id: req.id, type: 'snippet', findings, suppressions });
    }
  } catch (err) {
    self.postMessage({ id: req.id, type: 'error', message: err instanceof Error ? err.message : String(err) });
  }
};
