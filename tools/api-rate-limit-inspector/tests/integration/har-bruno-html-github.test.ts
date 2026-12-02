import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  adaptExecutionReport,
  analyzeExecutionReport,
  detectReportAdapter,
  extractPullRequestNumber,
  parseRetryAfterHeader,
  renderComparisonHtmlReport,
  renderGithubAnnotations,
  renderHtmlReport,
  resolveRetryAfter,
  STICKY_COMMENT_MARKER,
} from '../../src/index.js';

describe('HAR 1.2 adapter, Bruno CLI adapter, Date skew, HTML dashboard, and GitHub annotations', () => {
  it('auto-detects and analyzes HAR 1.2 archives with per-request timestamps and secret redaction', () => {
    const harSample = {
      log: {
        version: '1.2',
        creator: { name: 'Playwright', version: '1.50.0' },
        pages: [{ id: 'page_1', title: 'Checkout Flow' }],
        entries: [
          {
            pageref: 'page_1',
            startedDateTime: '2026-12-02T12:00:00.000Z',
            time: 42,
            request: {
              method: 'POST',
              url: 'https://api.shop.test/v1/orders/98765/submit?token=secret_tok_9',
            },
            response: {
              status: 429,
              statusText: 'Too Many Requests',
              headers: [
                { name: 'Date', value: 'Wed, 02 Dec 2026 12:00:00 GMT' },
                { name: 'Retry-After', value: 'Wed, 02 Dec 2026 12:00:30 GMT' },
                { name: 'Authorization', value: 'Bearer secret_jwt_value' },
              ],
            },
          },
          {
            pageref: 'page_1',
            startedDateTime: '2026-12-02T12:00:05.000Z',
            time: 10,
            request: { method: 'GET', url: 'https://api.shop.test/v1/health' },
            response: { status: 0, headers: [], _error: 'net::ERR_CONNECTION_RESET' },
          },
        ],
      },
    };

    expect(detectReportAdapter(harSample)).toBe('har-json');
    const report = analyzeExecutionReport(harSample, { inputFileName: 'session.har' });
    expect(report.input.adapter).toBe('har-json');
    expect(report.input.collectionName).toBe('HAR: Playwright');
    expect(report.input.timingPrecision).toBe('per_request_timestamps');
    expect(report.metrics.rateLimitedCount).toBe(1);
    expect(report.metrics.transportErrorCount).toBe(1);
    expect(report.affectedEndpoints[0]?.sampleFolder).toBe('Checkout Flow');
    expect(report.affectedEndpoints[0]?.normalizedPath).toBe('/v1/orders/:id/submit');
    expect(report.retryAfterSummary.medianSeconds).toBe(30);
    expect(JSON.stringify(report)).not.toContain('secret_tok_9');
    expect(JSON.stringify(report)).not.toContain('secret_jwt_value');
  });

  it('auto-detects single-run and multi-iteration Bruno CLI JSON reports', () => {
    const brunoReport = [
      {
        iterationIndex: 0,
        results: [
          {
            name: 'Export Orders',
            pathname: 'Orders/Exports/Export Orders',
            method: 'POST',
            url: 'https://api.bruno.test/v2/exports/123',
            status: 429,
            statusText: 'Too Many Requests',
            responseTime: 18,
            response: { headers: { 'Retry-After': '7' } },
            testResults: [{ description: 'not 429', status: 'fail', error: '429' }],
          },
        ],
        summary: { totalRequests: 1, failedRequests: 1, runDurationMs: 120 },
      },
      {
        iterationIndex: 1,
        results: [
          {
            name: 'Export Orders',
            pathname: 'Orders/Exports/Export Orders',
            method: 'POST',
            url: 'https://api.bruno.test/v2/exports/456',
            status: 200,
            statusText: 'OK',
            responseTime: 25,
            response: { headers: {} },
          },
        ],
        summary: { totalRequests: 1, failedRequests: 0, runDurationMs: 140 },
      },
    ];

    expect(detectReportAdapter(brunoReport)).toBe('bruno-json');
    const norm = adaptExecutionReport(brunoReport);
    expect(norm.executions).toHaveLength(2);
    expect(norm.executions[0]?.folderLabel).toBe('Orders > Exports');
    expect(norm.executions[0]?.failedAssertionCount).toBe(1);
    expect(norm.runDurationMs).toBe(260);

    const analysis = analyzeExecutionReport(brunoReport, { inputFileName: 'bruno.json' });
    expect(analysis.metrics.rateLimitedCount).toBe(1);
    expect(analysis.recommendations[0]?.suggestedCommands[0]).toContain('bru run --delay');
  });

  it('aligns HTTP-date Retry-After against server Date header despite client clock skew', () => {
    const serverDateMs = Date.parse('Wed, 02 Dec 2026 12:00:00 GMT');
    const skewedClientMs = Date.parse('Wed, 02 Dec 2026 12:05:00 GMT'); // 5 min client ahead!
    const retryTarget = 'Wed, 02 Dec 2026 12:00:20 GMT';

    const direct = parseRetryAfterHeader([retryTarget], skewedClientMs, serverDateMs);
    expect(direct.retryAfter.valid).toBe(true);
    expect(direct.retryAfter.pastHttpDate).toBe(false);
    expect(direct.retryAfter.waitSeconds).toBe(20);
    expect(direct.retryAfter.warning).toContain('offset vs runner clock');

    const viaResolve = resolveRetryAfter(
      { date: ['Wed, 02 Dec 2026 12:00:00 GMT'], 'retry-after': [retryTarget] },
      skewedClientMs,
    );
    expect(viaResolve.retryAfter.waitSeconds).toBe(20);
  });

  it('renders XSS-safe HTML dashboards and sanitized GitHub Actions annotations', () => {
    const xssPayload = {
      collection: { info: { name: 'Evil<script>alert(1)</script>' }, item: [] },
      run: {
        executions: [
          {
            cursor: { iteration: 0, position: 0 },
            item: { id: 'x1', name: 'Req<img src=x onerror=alert(1)>' },
            request: { method: 'GET', url: 'https://api.test/v1/bad%0Aline' },
            response: {
              code: 429,
              status: 'Too Many Requests',
              header: [
                { key: 'Retry-After', value: '10' },
                { key: 'X-RateLimit-Limit', value: '50' },
                { key: 'X-RateLimit-Remaining', value: '0' },
              ],
            },
          },
        ],
      },
    };

    const report = analyzeExecutionReport(xssPayload, {
      inputFileName: '<b>test.json</b>',
      qualityGate: { max429Count: 0 },
    });

    const html = renderHtmlReport(report);
    expect(html).toContain('<!doctype html>');
    expect(html).toContain('HTTP 429 Burst Timeline');
    expect(html).toContain('Quick Mitigation Snippet');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');

    const cmpHtml = renderComparisonHtmlReport({
      schemaVersion: '1.0.0',
      tool: report.tool,
      comparable: true,
      comparabilityWarnings: [],
      profiles: [],
      findings: [],
      recommendations: [],
    });
    expect(cmpHtml).toContain('API Rate Limit Pacing Profile Comparison');

    const annotations = renderGithubAnnotations(report);
    expect(annotations).toContain('::error title=Rate Limit Quality Gate (max429Count)::');
    expect(annotations).toContain('::warning title=HTTP 429 Rate Limit Trigger::');
    expect(STICKY_COMMENT_MARKER).toContain('api-rate-limit-inspector');

    const tmpEvent = path.join(os.tmpdir(), `gh-event-${String(process.pid)}.json`);
    fs.writeFileSync(tmpEvent, JSON.stringify({ pull_request: { number: 42 } }), 'utf8');
    try {
      expect(extractPullRequestNumber(tmpEvent)).toBe(42);
    } finally {
      fs.rmSync(tmpEvent, { force: true });
    }
  });
});
