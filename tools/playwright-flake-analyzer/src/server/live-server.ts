import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { analyzePlaywrightReport } from '../analyzer/analyze.js';
import {
  DEFAULT_HISTORY_LIMIT,
  loadHistoryFile,
  updateHistoryWithReport,
} from '../analyzer/history.js';
import { InputFileError } from '../domain/errors.js';
import type { AnalysisOptions, AnalysisReport } from '../domain/types.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  readJsonReportFile,
  validatePathString,
} from '../input/file-reader.js';
import { renderHtmlReport, serializeReportForHtmlScript } from '../reporters/html-reporter.js';

export interface LiveServerOptions {
  port?: number;
  maxInputBytes?: number;
  analysisOptions?: AnalysisOptions;
  historyPath?: string;
  historyLimit?: number;
  onLog?: (message: string) => void;
}

export interface LiveServerHandle {
  url: string;
  port: number;
  getCurrentReport: () => AnalysisReport;
  reloadNow: () => boolean;
  close: () => Promise<void>;
}

const DEFAULT_PORT = 4173;
const RELOAD_DEBOUNCE_MS = 120;
const KEEPALIVE_INTERVAL_MS = 25_000;

export function startLiveReportServer(
  rawReportPath: string,
  options: LiveServerOptions = {},
): Promise<LiveServerHandle> {
  if (rawReportPath.trim() === '-') {
    return Promise.reject(
      new InputFileError(
        'Live serve mode requires a file path on disk (stdin "-" cannot be watched).',
      ),
    );
  }

  const maxBytes = options.maxInputBytes ?? DEFAULT_MAX_INPUT_BYTES;
  const resolvedPath = validatePathString(rawReportPath, 'Input');
  const initialLoaded = readJsonReportFile(resolvedPath, maxBytes);

  function buildAnalyzedReport(data: unknown, fileName: string): AnalysisReport {
    const report = analyzePlaywrightReport(data, {
      ...options.analysisOptions,
      inputFileName: fileName,
    });
    if (options.historyPath !== undefined) {
      const loadedHistory = loadHistoryFile(options.historyPath);
      const { trendSummary } = updateHistoryWithReport(
        loadedHistory,
        report,
        path.basename(options.historyPath),
        options.historyLimit ?? DEFAULT_HISTORY_LIMIT,
      );
      report.history = trendSummary;
    }
    return report;
  }

  let currentReport = buildAnalyzedReport(initialLoaded.data, initialLoaded.fileName);

  const sseClients = new Set<http.ServerResponse>();
  let debounceTimer: NodeJS.Timeout | null = null;
  let watcher: fs.FSWatcher | null = null;

  function broadcastSse(eventName: string, payload: string): void {
    const frame = `event: ${eventName}\ndata: ${payload}\n\n`;
    for (const client of sseClients) {
      if (!client.writableEnded) {
        client.write(frame);
      }
    }
  }

  function reloadNow(): boolean {
    try {
      const reloaded = readJsonReportFile(resolvedPath, maxBytes);
      currentReport = buildAnalyzedReport(reloaded.data, reloaded.fileName);
      broadcastSse('report-updated', serializeReportForHtmlScript(currentReport));
      options.onLog?.(
        `Reloaded ${reloaded.fileName} (${String(currentReport.metrics.totalLogicalTests)} tests).`,
      );
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      broadcastSse('report-error', JSON.stringify({ error: msg }));
      options.onLog?.(`Transient reload warning: ${msg}`);
      return false;
    }
  }

  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    const pathname = reqUrl.split('?')[0] ?? '/';

    if (req.method !== 'GET') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    if (pathname === '/') {
      const html = renderHtmlReport(currentReport, { liveMode: true });
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy':
          "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;",
      });
      res.end(html);
      return;
    }

    if (pathname === '/api/report') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(`${JSON.stringify(currentReport, null, 2)}\n`);
      return;
    }

    if (pathname === '/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Content-Type-Options': 'nosniff',
      });
      res.write(': connected\n\n');
      sseClients.add(res);
      req.on('close', () => {
        sseClients.delete(res);
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  });

  const keepaliveTimer = setInterval(() => {
    for (const client of sseClients) {
      if (!client.writableEnded) {
        client.write(': keepalive\n\n');
      }
    }
  }, KEEPALIVE_INTERVAL_MS);
  keepaliveTimer.unref();

  const parentDir = path.dirname(resolvedPath);
  const targetName = path.basename(resolvedPath);
  const isCaseInsensitive = process.platform === 'win32' || process.platform === 'darwin';

  try {
    watcher = fs.watch(parentDir, (_eventType, changedFile) => {
      if (changedFile) {
        const matches = isCaseInsensitive
          ? changedFile.toLowerCase() === targetName.toLowerCase()
          : changedFile === targetName;
        if (!matches) {
          return;
        }
      }
      if (debounceTimer) {
        clearTimeout(debounceTimer);
      }
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        reloadNow();
      }, RELOAD_DEBOUNCE_MS);
    });
  } catch {
    // If fs.watch is unsupported in a restricted container, manual reload / HTTP requests still work.
  }

  const requestedPort = options.port ?? DEFAULT_PORT;

  return new Promise<LiveServerHandle>((resolve, reject) => {
    server.once('error', (err) => {
      clearInterval(keepaliveTimer);
      watcher?.close();
      reject(err);
    });

    server.listen(requestedPort, '127.0.0.1', () => {
      const address = server.address();
      const boundPort = address && typeof address === 'object' ? address.port : requestedPort;
      const url = `http://127.0.0.1:${String(boundPort)}`;

      resolve({
        url,
        port: boundPort,
        getCurrentReport: () => currentReport,
        reloadNow,
        close: () =>
          new Promise<void>((resolveClose) => {
            clearInterval(keepaliveTimer);
            if (debounceTimer) {
              clearTimeout(debounceTimer);
              debounceTimer = null;
            }
            watcher?.close();
            for (const client of sseClients) {
              client.end();
            }
            sseClients.clear();
            server.close(() => resolveClose());
          }),
      });
    });
  });
}
