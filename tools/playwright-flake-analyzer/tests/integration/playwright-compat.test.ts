import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const fixturePath = path.resolve(currentDir, '../fixtures/genuine-playwright-report.json');

describe('Playwright JSON reporter compatibility (genuine Playwright output)', () => {
  it('accurately parses and classifies a genuine Playwright JSON report fixture', () => {
    const rawJson: unknown = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    const analysis = analyzePlaywrightReport(rawJson, {
      inputFileName: 'genuine-playwright-report.json',
    });

    // Synthetic suite has 9 specs * 2 projects (chromium, firefox) = 18 logical test cases:
    // - 8 passed (4 specs * 2 projects: first-attempt pass, utf-8 test, nested render, top-level render)
    // - 2 flaky (1 spec * 2 projects)
    // - 4 failed (2 specs * 2 projects: persistent failure + stale test.fail unexpected pass)
    // - 2 expected_failure (1 spec * 2 projects)
    // - 2 skipped (1 spec * 2 projects)
    expect(analysis.metrics.totalLogicalTests).toBe(18);
    expect(analysis.metrics.passedTests).toBe(8);
    expect(analysis.metrics.flakyTests).toBe(2);
    expect(analysis.metrics.failedTests).toBe(4);
    expect(analysis.metrics.expectedFailureTests).toBe(2);
    expect(analysis.metrics.skippedTests).toBe(2);
    expect(analysis.metrics.executedLogicalTests).toBe(16);

    expect(analysis.input.playwrightProjects).toEqual(['chromium', 'firefox']);

    // Verify UTF-8 non-English title preserved
    const utf8Tests = analysis.tests.filter((t) => t.title === '認証チェック — ユーザー登録');
    expect(utf8Tests).toHaveLength(2);
    expect(utf8Tests.every((t) => t.outcome === 'passed')).toBe(true);

    // Verify nested vs top-level duplicate titles remained separate
    const duplicateLineItems = analysis.tests.filter((t) => t.title === 'renders line items');
    expect(duplicateLineItems).toHaveLength(4);
    expect(
      duplicateLineItems.filter((t) => t.fullTitle === 'cart summary > renders line items'),
    ).toHaveLength(2);

    // Verify conservative redaction stripped access_token from the flaky auth error
    expect(analysis.flakyTests).toHaveLength(2);
    for (const flaky of analysis.flakyTests) {
      expect(flaky.primaryErrorSummary).toBeDefined();
      expect(flaky.primaryErrorSummary).not.toContain('demo_secret_123');
      expect(flaky.primaryErrorSummary).toContain('access_token=[REDACTED]');
    }

    // Verify unexpected pass is surfaced with subStatus=unexpected_pass
    const unexpectedPasses = analysis.failedTests.filter((t) => t.subStatus === 'unexpected_pass');
    expect(unexpectedPasses).toHaveLength(2);
  });
});
