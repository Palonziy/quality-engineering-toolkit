import { describe, expect, it } from 'vitest';
import { classifyTestCase } from '../../src/analyzer/classifier.js';
import { calculateMetrics, identifySlowestTests } from '../../src/analyzer/metrics.js';
import type { AnalyzedTestCase, NormalizedTestCase } from '../../src/domain/types.js';

function analyzed(
  id: string,
  expectedStatus: string,
  attempts: Array<{
    status: 'passed' | 'failed' | 'timedOut' | 'skipped' | 'interrupted' | 'unknown';
    durationMs: number;
  }>,
): AnalyzedTestCase {
  const tc: NormalizedTestCase = {
    testKey: `spec-${id}::chromium::repeat-0`,
    specId: `spec-${id}`,
    title: `test ${id}`,
    fullTitle: `test ${id}`,
    suitePath: ['suite.spec.ts'],
    file: 'suite.spec.ts',
    line: Number(id) || 1,
    column: 1,
    projectId: 'chromium',
    projectName: 'chromium',
    repeatIndex: 0,
    tags: [],
    expectedStatus,
    attempts: attempts.map((a, idx) => ({
      attemptNumber: idx + 1,
      retry: idx,
      status: a.status,
      durationMs: a.durationMs,
    })),
    annotations: [],
  };
  return classifyTestCase(tc);
}

describe('calculateMetrics', () => {
  it('uses executed logical tests as denominator and computes wastedRetryDurationMs accurately', () => {
    const tests: AnalyzedTestCase[] = [
      analyzed('1', 'passed', [{ status: 'passed', durationMs: 100 }]),
      analyzed('2', 'passed', [{ status: 'passed', durationMs: 200 }]),
      analyzed('3', 'passed', [
        { status: 'failed', durationMs: 150 },
        { status: 'passed', durationMs: 250 },
      ]),
      analyzed('4', 'passed', [
        { status: 'failed', durationMs: 100 },
        { status: 'failed', durationMs: 110 },
      ]),
      analyzed('5', 'skipped', [{ status: 'skipped', durationMs: 0 }]),
      analyzed('6', 'passed', [{ status: 'interrupted', durationMs: 5000 }]),
    ];

    const metrics = calculateMetrics(tests, 1000);

    expect(metrics.totalLogicalTests).toBe(6);
    expect(metrics.executedLogicalTests).toBe(4);
    expect(metrics.passedTests).toBe(2);
    expect(metrics.flakyTests).toBe(1);
    expect(metrics.failedTests).toBe(1);
    expect(metrics.skippedTests).toBe(1);
    expect(metrics.interruptedTests).toBe(1);
    expect(metrics.totalAttempts).toBe(7);
    expect(metrics.totalRetries).toBe(2);
    expect(metrics.flakyRatePercent).toBe(25);
    expect(metrics.failureRatePercent).toBe(25);
    expect(metrics.passRatePercent).toBe(50);
    expect(metrics.executedDurationMs).toBe(910); // 100 + 200 + 400 + 210
    expect(metrics.wastedRetryDurationMs).toBe(260); // 150 (flaky failed attempt) + 110 (persistent retry)
    expect(metrics.averageTestDurationMs).toBe(227.5); // 910 / 4
    expect(metrics.totalDurationMs).toBe(5910);
    expect(metrics.reportDurationMs).toBe(1000);
  });

  it('returns 0% rates without NaN when zero tests executed', () => {
    const tests: AnalyzedTestCase[] = [
      analyzed('1', 'skipped', [{ status: 'skipped', durationMs: 0 }]),
    ];

    const metrics = calculateMetrics(tests, null);
    expect(metrics.executedLogicalTests).toBe(0);
    expect(metrics.flakyRatePercent).toBe(0);
    expect(metrics.failureRatePercent).toBe(0);
    expect(metrics.passRatePercent).toBe(0);
    expect(metrics.averageTestDurationMs).toBe(0);
    expect(metrics.wastedRetryDurationMs).toBe(0);
  });
});

describe('identifySlowestTests', () => {
  it('ranks executed tests descending by total duration and excludes skipped/interrupted tests', () => {
    const tests: AnalyzedTestCase[] = [
      analyzed('1', 'passed', [{ status: 'passed', durationMs: 50 }]),
      analyzed('2', 'passed', [
        { status: 'failed', durationMs: 400 },
        { status: 'passed', durationMs: 300 },
      ]),
      analyzed('3', 'passed', [{ status: 'passed', durationMs: 600 }]),
      analyzed('4', 'skipped', [{ status: 'skipped', durationMs: 0 }]),
      analyzed('5', 'passed', [{ status: 'interrupted', durationMs: 9999 }]),
    ];

    const slow = identifySlowestTests(tests, 3, 650);
    expect(slow).toHaveLength(3);
    expect(slow.map((s) => s.title)).toEqual(['test 2', 'test 3', 'test 1']);
    expect(slow[0]?.exceedsSlowThreshold).toBe(true);
    expect(slow[1]?.exceedsSlowThreshold).toBe(false);
  });
});
