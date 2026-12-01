import { describe, expect, it } from 'vitest';
import { classifyTestCase } from '../../src/analyzer/classifier.js';
import type { NormalizedAttempt, NormalizedTestCase } from '../../src/domain/types.js';

function makeTestCase(overrides: Partial<NormalizedTestCase> = {}): NormalizedTestCase {
  return {
    testKey: 'spec-1::chromium::repeat-0',
    specId: 'spec-1',
    title: 'sample test',
    fullTitle: 'sample test',
    suitePath: ['sample.spec.ts'],
    file: 'sample.spec.ts',
    line: 10,
    column: 5,
    projectId: 'chromium',
    projectName: 'chromium',
    repeatIndex: 0,
    tags: [],
    expectedStatus: 'passed',
    attempts: [],
    annotations: [],
    ...overrides,
  };
}

function makeAttempt(
  attemptNumber: number,
  status: NormalizedAttempt['status'],
  durationMs = 100,
  errorSummary?: string,
): NormalizedAttempt {
  return {
    attemptNumber,
    retry: attemptNumber - 1,
    status,
    durationMs,
    ...(errorSummary !== undefined ? { errorSummary } : {}),
  };
}

describe('classifyTestCase', () => {
  it('classifies a first-attempt passing test as passed', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        reportedStatus: 'expected',
        attempts: [makeAttempt(1, 'passed', 120)],
      }),
    );

    expect(analyzed.outcome).toBe('passed');
    expect(analyzed.subStatus).toBe('first_attempt_passed');
    expect(analyzed.attemptCount).toBe(1);
    expect(analyzed.retryCount).toBe(0);
    expect(analyzed.totalDurationMs).toBe(120);
  });

  it('classifies a test that fails then passes on retry as flaky', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        reportedStatus: 'flaky',
        attempts: [
          makeAttempt(1, 'failed', 150, 'Timeout waiting for locator'),
          makeAttempt(2, 'passed', 200),
        ],
      }),
    );

    expect(analyzed.outcome).toBe('flaky');
    expect(analyzed.subStatus).toBe('passed_after_retry');
    expect(analyzed.attemptCount).toBe(2);
    expect(analyzed.retryCount).toBe(1);
    expect(analyzed.totalDurationMs).toBe(350);
    expect(analyzed.averageAttemptDurationMs).toBe(175);
    expect(analyzed.firstAttemptDurationMs).toBe(150);
    expect(analyzed.primaryErrorSummary).toBe('Timeout waiting for locator');
  });

  it('classifies a test that times out then passes on retry as flaky', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        reportedStatus: 'flaky',
        attempts: [
          makeAttempt(1, 'timedOut', 30000, 'Test timeout of 30000ms exceeded'),
          makeAttempt(2, 'passed', 500),
        ],
      }),
    );

    expect(analyzed.outcome).toBe('flaky');
    expect(analyzed.retryCount).toBe(1);
  });

  it('classifies a test failing all attempts as failed (persistent_failure)', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        reportedStatus: 'unexpected',
        attempts: [
          makeAttempt(1, 'failed', 100, 'Expected 200 to be 500'),
          makeAttempt(2, 'failed', 110, 'Expected 200 to be 500'),
          makeAttempt(3, 'timedOut', 5000, 'Timeout exceeded'),
        ],
      }),
    );

    expect(analyzed.outcome).toBe('failed');
    expect(analyzed.subStatus).toBe('persistent_failure');
    expect(analyzed.attemptCount).toBe(3);
    expect(analyzed.retryCount).toBe(2);
  });

  it('classifies a single failed attempt with no retries configured as failed', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        reportedStatus: 'unexpected',
        attempts: [makeAttempt(1, 'failed', 42, 'AssertionError')],
      }),
    );

    expect(analyzed.outcome).toBe('failed');
    expect(analyzed.attemptCount).toBe(1);
    expect(analyzed.retryCount).toBe(0);
  });

  it('classifies an explicitly skipped test as skipped without counting execution attempts', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'skipped',
        reportedStatus: 'skipped',
        annotations: [{ type: 'skip', description: 'Feature flag disabled' }],
        attempts: [makeAttempt(1, 'skipped', 0)],
      }),
    );

    expect(analyzed.outcome).toBe('skipped');
    expect(analyzed.subStatus).toBe('explicit_skip');
    expect(analyzed.attemptCount).toBe(0);
    expect(analyzed.recordedResultCount).toBe(1);
    expect(analyzed.retryCount).toBe(0);
    expect(analyzed.firstAttemptDurationMs).toBeNull();
  });

  it('distinguishes serial cascade skips from explicit skips', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'passed',
        reportedStatus: 'skipped',
        attempts: [makeAttempt(1, 'skipped', 0)],
      }),
    );

    expect(analyzed.outcome).toBe('skipped');
    expect(analyzed.subStatus).toBe('cascade_skip');
    expect(analyzed.diagnosticNote).toContain('serial');
  });

  it('classifies an aborted test with zero results and expectedStatus=passed as interrupted', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'passed',
        reportedStatus: 'skipped',
        attempts: [],
      }),
    );

    expect(analyzed.outcome).toBe('interrupted');
    expect(analyzed.subStatus).toBe('not_executed');
  });

  it('classifies a test with interrupted attempt status as interrupted', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'passed',
        reportedStatus: 'skipped',
        attempts: [makeAttempt(1, 'interrupted', 450)],
      }),
    );

    expect(analyzed.outcome).toBe('interrupted');
    expect(analyzed.subStatus).toBe('execution_interrupted');
    expect(analyzed.attemptCount).toBe(1);
  });

  it('classifies an expected failure (test.fail()) that fails as expected_failure', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        reportedStatus: 'expected',
        annotations: [{ type: 'fail' }],
        attempts: [makeAttempt(1, 'failed', 80, 'Known issue')],
      }),
    );

    expect(analyzed.outcome).toBe('expected_failure');
    expect(analyzed.subStatus).toBe('expected_failure_matched');
  });

  it('classifies an expected failure (test.fail()) that passes as failed (unexpected_pass)', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        reportedStatus: 'unexpected',
        annotations: [{ type: 'fail' }],
        attempts: [makeAttempt(1, 'passed', 25)],
      }),
    );

    expect(analyzed.outcome).toBe('failed');
    expect(analyzed.subStatus).toBe('unexpected_pass');
    expect(analyzed.primaryErrorSummary).toBe('Expected to fail, but passed.');
  });

  it('classifies unknown attempt status as inconclusive instead of guessing', () => {
    const analyzed = classifyTestCase(
      makeTestCase({
        attempts: [makeAttempt(1, 'unknown', 10)],
      }),
    );

    expect(analyzed.outcome).toBe('inconclusive');
    expect(analyzed.subStatus).toBe('incomplete_or_unknown');
    expect(analyzed.classificationBasis).toBe('inconclusive');
  });

  it('classifies dynamic test.skip() on retry ([failed, skipped] with expectedStatus=skipped) as flaky with diagnostic note', () => {
    const dynamicSkipOnRetry = classifyTestCase(
      makeTestCase({
        expectedStatus: 'skipped',
        reportedStatus: 'flaky',
        attempts: [
          makeAttempt(1, 'failed', 40, 'transient setup error'),
          makeAttempt(2, 'skipped', 0),
        ],
      }),
    );

    expect(dynamicSkipOnRetry.outcome).toBe('flaky');
    expect(dynamicSkipOnRetry.retryCount).toBe(1);
    expect(dynamicSkipOnRetry.diagnosticNote).toContain('skipped conditionally on retry');
  });

  it('classifies test.fail() edge combinations accurately without false inconclusive results', () => {
    const mixedExpectedFail = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [makeAttempt(1, 'passed', 20), makeAttempt(2, 'failed', 30, 'expected failure')],
      }),
    );
    expect(mixedExpectedFail.outcome).toBe('flaky');
    expect(mixedExpectedFail.diagnosticNote).toContain('expected to fail');

    const timedOutExpectedFail = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [makeAttempt(1, 'timedOut', 5000, 'Timeout')],
      }),
    );
    expect(timedOutExpectedFail.outcome).toBe('failed');
    expect(timedOutExpectedFail.diagnosticNote).toContain('timed out');

    const timedOutAndFailed = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [
          makeAttempt(1, 'timedOut', 5000, 'Timeout'),
          makeAttempt(2, 'failed', 100, 'expected failure'),
        ],
      }),
    );
    expect(timedOutAndFailed.outcome).toBe('failed');

    const passedAndTimedOut = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [makeAttempt(1, 'passed', 10), makeAttempt(2, 'timedOut', 5000)],
      }),
    );
    expect(passedAndTimedOut.outcome).toBe('failed');

    const failedThenInterrupted = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [makeAttempt(1, 'failed', 50), makeAttempt(2, 'interrupted', 10)],
      }),
    );
    expect(failedThenInterrupted.outcome).toBe('expected_failure');

    const skippedExpectedFail = classifyTestCase(
      makeTestCase({
        expectedStatus: 'failed',
        attempts: [makeAttempt(1, 'skipped', 0)],
      }),
    );
    expect(skippedExpectedFail.outcome).toBe('skipped');
    expect(skippedExpectedFail.subStatus).toBe('cascade_skip');
  });

  it('marks expectedStatus="skipped" with only executed attempts as inconclusive', () => {
    const contradictory = classifyTestCase(
      makeTestCase({
        expectedStatus: 'skipped',
        attempts: [makeAttempt(1, 'passed', 50)],
      }),
    );
    expect(contradictory.outcome).toBe('inconclusive');
  });
});
