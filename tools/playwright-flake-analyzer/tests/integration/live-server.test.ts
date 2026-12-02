import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import { applyAndPersistHistory, loadHistoryFile } from '../../src/analyzer/history.js';
import { InputFileError } from '../../src/domain/errors.js';
import { startLiveReportServer } from '../../src/server/live-server.js';

function httpGet(
  url: string,
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          body += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body });
        });
      })
      .on('error', reject);
  });
}

describe('startLiveReportServer', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-serve-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('rejects stdin "-" input cleanly with InputFileError', async () => {
    await expect(startLiveReportServer('-')).rejects.toThrow(InputFileError);
  });

  it('serves interactive HTML, JSON API, and pushes SSE updates when report file changes', async () => {
    const reportPath = path.join(tempDir, 'report.json');
    fs.writeFileSync(
      reportPath,
      JSON.stringify({
        suites: [
          {
            title: 'live.spec.ts',
            file: 'live.spec.ts',
            specs: [
              {
                id: 't1',
                title: 'initial test',
                file: 'live.spec.ts',
                line: 1,
                column: 1,
                tests: [
                  {
                    projectName: 'chromium',
                    expectedStatus: 'passed',
                    results: [{ retry: 0, status: 'passed', duration: 20 }],
                  },
                ],
              },
            ],
          },
        ],
      }),
      'utf8',
    );

    const handle = await startLiveReportServer(reportPath, { port: 0 });
    try {
      const htmlRes = await httpGet(handle.url);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers['content-type']).toContain('text/html');
      expect(htmlRes.headers['content-security-policy']).toContain("default-src 'none'");
      expect(htmlRes.body).toContain('window.__PW_FLAKE_LIVE__ = true');

      const apiRes = await httpGet(`${handle.url}/api/report`);
      expect(apiRes.status).toBe(200);
      const initialJson = JSON.parse(apiRes.body) as { metrics: { flakyTests: number } };
      expect(initialJson.metrics.flakyTests).toBe(0);

      // Connect SSE listener and wait for report-updated event
      const ssePromise = new Promise<string>((resolve, reject) => {
        const req = http.get(`${handle.url}/events`, (res) => {
          let buf = '';
          res.setEncoding('utf8');
          res.on('data', (chunk: string) => {
            buf += chunk;
            if (buf.includes('event: report-updated')) {
              req.destroy();
              resolve(buf);
            }
          });
        });
        req.on('error', (err) => {
          // Ignore expected abort after receiving the event.
          if ((err as NodeJS.ErrnoException).code !== 'ECONNRESET') {
            reject(err);
          }
        });
      });

      // Write an updated report containing a flaky test
      fs.writeFileSync(
        reportPath,
        JSON.stringify({
          suites: [
            {
              title: 'live.spec.ts',
              file: 'live.spec.ts',
              specs: [
                {
                  id: 't1',
                  title: 'updated flaky test',
                  file: 'live.spec.ts',
                  line: 1,
                  column: 1,
                  tests: [
                    {
                      projectName: 'chromium',
                      expectedStatus: 'passed',
                      results: [
                        { retry: 0, status: 'failed', duration: 15, error: { message: 'glitch' } },
                        { retry: 1, status: 'passed', duration: 25 },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        }),
        'utf8',
      );

      const sseData = await ssePromise;
      expect(sseData).toContain('event: report-updated');
      expect(sseData).toContain('updated flaky test');
      expect(handle.getCurrentReport().metrics.flakyTests).toBe(1);

      // Simulate transient half-written invalid JSON: server stays up with last valid report
      fs.writeFileSync(reportPath, '{invalid', 'utf8');
      expect(handle.reloadNow()).toBe(false);
      expect(handle.getCurrentReport().metrics.flakyTests).toBe(1);
    } finally {
      await handle.close();
    }
  });

  it('surfaces read-only history trends when historyPath is provided without mutating history on disk', async () => {
    const reportPath = path.join(tempDir, 'report.json');
    const historyPath = path.join(tempDir, 'history.json');
    const rawReport = {
      suites: [
        {
          title: 'live.spec.ts',
          file: 'live.spec.ts',
          specs: [
            {
              id: 't1',
              title: 'flaky live check',
              file: 'live.spec.ts',
              line: 1,
              column: 1,
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };
    fs.writeFileSync(reportPath, JSON.stringify(rawReport), 'utf8');
    applyAndPersistHistory(historyPath, analyzePlaywrightReport(rawReport));

    const handle = await startLiveReportServer(reportPath, {
      port: 0,
      historyPath,
      historyLimit: 10,
    });
    try {
      const apiRes = await httpGet(`${handle.url}/api/report`);
      const parsed = JSON.parse(apiRes.body) as {
        history?: { totalRunsRecorded: number; topChronicFlakyTests: Array<{ flakyRuns: number }> };
      };
      expect(parsed.history).toBeDefined();
      expect(parsed.history?.topChronicFlakyTests[0]?.flakyRuns).toBe(2);
      // On-disk history ledger must stay at 1 recorded run (read-only preview during serve)
      expect(loadHistoryFile(historyPath).runs).toHaveLength(1);
    } finally {
      await handle.close();
    }
  });
});
