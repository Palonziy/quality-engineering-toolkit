import { describe, expect, it } from 'vitest';
import {
  groupErrorsBySignature,
  normalizeErrorSignature,
} from '../../src/analyzer/error-grouping.js';
import type { AnalyzedTestCase } from '../../src/domain/types.js';

function makeAnalyzed(
  key: string,
  outcome: 'flaky' | 'failed' | 'passed',
  projectName: string,
  error?: string,
): AnalyzedTestCase {
  return {
    testKey: key,
    specId: key,
    title: key,
    fullTitle: key,
    suitePath: ['suite.spec.ts'],
    file: 'suite.spec.ts',
    line: 1,
    column: 1,
    projectId: projectName,
    projectName,
    repeatIndex: 0,
    tags: [],
    annotations: [],
    expectedStatus: 'passed',
    outcome,
    subStatus: outcome === 'flaky' ? 'passed_after_retry' : 'persistent_failure',
    classificationBasis: 'attempts',
    attemptCount: outcome === 'flaky' ? 2 : 1,
    recordedResultCount: outcome === 'flaky' ? 2 : 1,
    retryCount: outcome === 'flaky' ? 1 : 0,
    totalDurationMs: 100,
    averageAttemptDurationMs: 50,
    firstAttemptDurationMs: 50,
    attempts: [],
    ...(error !== undefined ? { primaryErrorSummary: error } : {}),
  };
}

describe('error-grouping', () => {
  it('normalizes UUIDs, ISO timestamps, durations, hex IDs, and numbers into deterministic signatures', () => {
    const raw =
      'Timeout 30000ms for order 123e4567-e89b-12d3-a456-426614174000 at 2026-12-01T10:15:30.123Z req=0xdeadbeef12 code=503';
    expect(normalizeErrorSignature(raw)).toBe(
      'Timeout <DURATION> for order <UUID> at <TIMESTAMP> req=<HEX> code=<NUM>',
    );
  });

  it('groups flaky and failed tests by signature and ignores passed tests', () => {
    const tests: AnalyzedTestCase[] = [
      makeAnalyzed(
        't1',
        'flaky',
        'chromium',
        'Timeout 30000ms waiting for req 123e4567-e89b-12d3-a456-426614174000',
      ),
      makeAnalyzed(
        't2',
        'flaky',
        'firefox',
        'Timeout 30000ms waiting for req 999e4567-e89b-12d3-a456-426614174999',
      ),
      makeAnalyzed(
        't3',
        'failed',
        'chromium',
        'Timeout 15000ms waiting for req aaae4567-e89b-12d3-a456-426614174111',
      ),
      makeAnalyzed('t4', 'failed', 'webkit', 'AssertionError: expected 200 to be 404'),
      makeAnalyzed('t5', 'passed', 'chromium'),
    ];

    const groups = groupErrorsBySignature(tests);
    expect(groups).toHaveLength(2);
    expect(groups[0]?.count).toBe(3);
    expect(groups[0]?.flakyCount).toBe(2);
    expect(groups[0]?.failedCount).toBe(1);
    expect(groups[0]?.projects).toEqual(['chromium', 'firefox']);
    expect(groups[1]?.count).toBe(1);
  });
});
