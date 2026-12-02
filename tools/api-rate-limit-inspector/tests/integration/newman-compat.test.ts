import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { analyzeExecutionReport } from '../../src/analyzer/analyze.js';
import { compareExecutionReports } from '../../src/analyzer/compare.js';
import { renderJsonReport } from '../../src/reporters/json-reporter.js';
import { renderMarkdownReport } from '../../src/reporters/markdown-reporter.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const fixture0Path = path.resolve(currentDir, '../fixtures/genuine-newman-report.json');
const fixtureDelayPath = path.resolve(currentDir, '../fixtures/genuine-newman-delayed-report.json');

describe('Newman JSON compatibility (genuine Newman run against local mock rate-limit server)', () => {
  it('parses genuine Newman JSON report, reconstructs folders, redacts secrets, and classifies 429 vs 403', () => {
    const rawJson: unknown = JSON.parse(fs.readFileSync(fixture0Path, 'utf8'));
    const report = analyzeExecutionReport(rawJson, {
      inputFileName: 'genuine-newman-report.json',
    });

    // 3 requests * 3 iterations = 9 executions:
    // - 3 Auth/Login (200)
    // - 3 Orders/Exports/Export (1st 200, next 2 are 429)
    // - 3 Orders/Exports/Admin Audit (403 without rate-limit headers)
    expect(report.input.adapter).toBe('newman-json');
    expect(report.input.collectionName).toBe('Mock Commerce API');
    expect(report.input.timingPrecision).toBe('run_bounded_only');
    expect(report.metrics.totalExecutions).toBe(9);
    expect(report.metrics.executionsWithResponse).toBe(9);
    expect(report.metrics.rateLimitedCount).toBe(2);
    expect(report.metrics.forbidden403Count).toBe(3);
    expect(report.metrics.suspectedThrottleCount).toBe(0);
    expect(report.metrics.affectedEndpointCount).toBe(1);
    expect(report.metrics.affectedFolderCount).toBe(1);

    expect(report.firstRateLimitTrigger?.folderLabel).toBe('Orders > Exports');
    expect(report.firstRateLimitTrigger?.iteration).toBe(1); // 0-based (2nd iteration)
    expect(report.firstRateLimitTrigger?.retryAfterWaitSeconds).toBe(15);
    expect(report.affectedEndpoints[0]?.normalizedPath).toBe('/v1/orders/:uuid/export');

    // Verify zero secret leakage across serialized JSON & Markdown reports
    const jsonOut = renderJsonReport(report);
    const mdOut = renderMarkdownReport(report);
    for (const rendered of [jsonOut, mdOut]) {
      expect(rendered).not.toContain('secret_fixture_jwt_abc');
      expect(rendered).not.toContain('fixture_secret_key');
      expect(rendered).not.toContain('export_secret_99');
    }
    expect(mdOut).toContain('# API Rate Limit Diagnostic Report');
    expect(mdOut).toContain('Orders > Exports');
  });

  it('compares genuine baseline vs delayed Newman JSON runs cleanly', () => {
    const raw0: unknown = JSON.parse(fs.readFileSync(fixture0Path, 'utf8'));
    const rawDelay: unknown = JSON.parse(fs.readFileSync(fixtureDelayPath, 'utf8'));

    const comparison = compareExecutionReports([
      { label: '0ms', fileName: 'genuine-newman-report.json', delayRequestMs: 0, rawData: raw0 },
      {
        label: '60ms',
        fileName: 'genuine-newman-delayed-report.json',
        delayRequestMs: 60,
        rawData: rawDelay,
      },
    ]);

    expect(comparison.comparable).toBe(true);
    expect(comparison.profiles[0]?.rateLimitedCount).toBe(2);
    expect(comparison.profiles[1]?.rateLimitedCount).toBe(0);
    expect(comparison.profiles[1]?.delta429FromBaseline).toBe(-2);
    expect(comparison.recommendations[0]?.basis).toBe('empirical');
  });
});
