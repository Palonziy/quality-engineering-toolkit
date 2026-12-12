import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { analyzePlaywrightReport } from '../analyzer/analyze.js';
import {
  DEFAULT_HISTORY_LIMIT,
  loadHistoryFile,
  updateHistoryWithReport,
} from '../analyzer/history.js';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import type { AnalysisOptions, AnalysisReport } from '../domain/types.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  readJsonReportFile,
  validatePathString,
} from '../input/file-reader.js';
import { renderHtmlReport, serializeReportForHtmlScript } from '../reporters/html-reporter.js';
import { renderJsonReport } from '../reporters/json-reporter.js';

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

/**
 * Host names a browser may use to reach the loopback listener. Any other `Host` header means
 * the request was addressed to a different name that merely resolves to 127.0.0.1 (DNS
 * rebinding), so the report must not be served to it.
 */
const LOOPBACK_HOST_NAMES = ['127.0.0.1', 'localhost', '[::1]'];

function isAllowedAuthority(authority: string | undefined, port: number): boolean {
  if (authority === undefined) {
    return false;
  }
  const normalized = authority.trim().toLowerCase();
  return LOOPBACK_HOST_NAMES.some(
    (name) => normalized === `${name}:${String(port)}` || (port === 80 && normalized === name),
  );
}

function isAllowedOrigin(origin: string | undefined, port: number): boolean {
  if (origin === undefined) {
    return true; // Same-origin navigations and non-browser clients send no Origin header.
  }
  const match = /^http:\/\/(.+)$/i.exec(origin.trim());
  return match !== null && isAllowedAuthority(match[1], port);
}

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

  let boundPort = 0;

  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    const pathname = reqUrl.split('?')[0] ?? '/';

    if (
      !isAllowedAuthority(req.headers.host, boundPort) ||
      !isAllowedOrigin(req.headers.origin, boundPort)
    ) {
      res.writeHead(403, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end('Forbidden: this dashboard only answers requests addressed to its loopback URL.');
      return;
    }

    if (req.method !== 'GET') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    if (pathname === '/') {
      const nonce = crypto.randomBytes(18).toString('base64');
      const html = renderHtmlReport(currentReport, { liveMode: true, nonce });
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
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
      res.end(renderJsonReport(currentReport));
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
    // Without a listener a watcher failure (for example the watched directory being removed)
    // is an unhandled 'error' event that would terminate the process.
    watcher.on('error', (err) => {
      options.onLog?.(
        `File watching stopped (${err.message}). Restart "pw-flake serve" to resume live updates.`,
      );
      watcher?.close();
      watcher = null;
    });
  } catch {
    // If fs.watch is unsupported in a restricted container, manual reload / HTTP requests still work.
  }

  const requestedPort = options.port ?? DEFAULT_PORT;

  return new Promise<LiveServerHandle>((resolve, reject) => {
    server.once('error', (err: NodeJS.ErrnoException) => {
      clearInterval(keepaliveTimer);
      watcher?.close();
      if (err.code === 'EADDRINUSE') {
        reject(
          new CliUsageError(
            `Port ${String(requestedPort)} on 127.0.0.1 is already in use. Choose another port with --port, or use --port 0 for a free port.`,
          ),
        );
        return;
      }
      if (err.code === 'EACCES') {
        reject(
          new CliUsageError(
            `Not permitted to listen on port ${String(requestedPort)}. Choose a port above 1023 with --port.`,
          ),
        );
        return;
      }
      reject(err);
    });

    server.listen(requestedPort, '127.0.0.1', () => {
      const address = server.address();
      boundPort = address && typeof address === 'object' ? address.port : requestedPort;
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
