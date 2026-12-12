import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  InlineSuppression,
  MultiFileScanReport,
  ScanFinding,
  ScanProgress,
  UploadedSourceFile,
} from './slopScanner';
import ScanWorker from './scanWorker?worker';

type WorkerReply =
  | { id: number; type: 'progress'; progress: ScanProgress }
  | { id: number; type: 'project'; report: MultiFileScanReport }
  | { id: number; type: 'snippet'; findings: ScanFinding[]; suppressions: InlineSuppression[] }
  | { id: number; type: 'error'; message: string };

export interface ProjectScanState {
  report: MultiFileScanReport | null;
  scanning: boolean;
  progress: ScanProgress | null;
  error: string | null;
  cancelled: boolean;
  cancel: () => void;
}

/** Scans a set of files in a dedicated worker. A new input supersedes the running scan. */
export function useProjectScan(files: UploadedSourceFile[] | null, skipped: number): ProjectScanState {
  const workerRef = useRef<Worker | null>(null);
  const seq = useRef(0);
  const [report, setReport] = useState<MultiFileScanReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [cancelled, setCancelled] = useState(false);

  const stop = useCallback(() => {
    workerRef.current?.terminate();
    workerRef.current = null;
  }, []);

  useEffect(() => {
    stop();
    setError(null);
    setCancelled(false);
    if (!files || files.length === 0) {
      setReport(null);
      setScanning(false);
      setProgress(null);
      return undefined;
    }
    const id = ++seq.current;
    const worker = new ScanWorker();
    workerRef.current = worker;
    setScanning(true);
    setProgress({ phase: 'taint', done: 0, total: files.length });
    worker.onmessage = (event: MessageEvent<WorkerReply>) => {
      const msg = event.data;
      if (msg.id !== seq.current) return;
      if (msg.type === 'progress') {
        setProgress(msg.progress);
      } else if (msg.type === 'project') {
        setReport(msg.report);
        setScanning(false);
        stop();
      } else if (msg.type === 'error') {
        setError(msg.message);
        setScanning(false);
        stop();
      }
    };
    worker.onerror = (event) => {
      setError(event.message || 'Scanner worker failed');
      setScanning(false);
      stop();
    };
    worker.postMessage({ id, kind: 'project', files, skipped });
    return stop;
  }, [files, skipped, stop]);

  const cancel = useCallback(() => {
    seq.current += 1;
    stop();
    setScanning(false);
    setCancelled(true);
  }, [stop]);

  return { report, scanning, progress, error, cancelled, cancel };
}

/** Scans the snippet editor in a long-lived worker, keeping only the latest result. */
export function useSnippetScan(filename: string, code: string): {
  findings: ScanFinding[];
  suppressions: InlineSuppression[];
} {
  const workerRef = useRef<Worker | null>(null);
  const seq = useRef(0);
  const [result, setResult] = useState<{ findings: ScanFinding[]; suppressions: InlineSuppression[] }>({
    findings: [],
    suppressions: [],
  });

  useEffect(() => {
    const worker = new ScanWorker();
    workerRef.current = worker;
    worker.onmessage = (event: MessageEvent<WorkerReply>) => {
      const msg = event.data;
      if (msg.type === 'snippet' && msg.id === seq.current) {
        setResult({ findings: msg.findings, suppressions: msg.suppressions });
      }
    };
    return () => {
      worker.terminate();
      workerRef.current = null;
    };
  }, []);

  useEffect(() => {
    const id = ++seq.current;
    workerRef.current?.postMessage({ id, kind: 'snippet', filename, code });
  }, [filename, code]);

  return result;
}
