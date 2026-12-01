import type {
  AnalyzedTestCase,
  LogicalTestOutcome,
  ReliabilityMetrics,
  SlowTestEntry,
} from '../domain/types.js';

export const DEFAULT_SLOW_LIMIT = 5;

const EXECUTED_OUTCOMES = new Set<LogicalTestOutcome>([
  'passed',
  'flaky',
  'failed',
  'expected_failure',
]);

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function calculateWastedRetryDuration(test: AnalyzedTestCase): number {
  if (test.outcome !== 'flaky' && test.outcome !== 'failed') {
    return 0;
  }
  const executed = test.attempts.filter((a) => a.status !== 'skipped');
  if (executed.length <= 1) {
    return 0;
  }
  // For flaky tests, every non-final failing/timedOut/interrupted attempt was wasted retry overhead.
  // For persistent failures, every retry beyond the initial failure was also wasted execution time.
  if (test.outcome === 'flaky') {
    return executed
      .filter((a) => a.status === 'failed' || a.status === 'timedOut' || a.status === 'interrupted')
      .reduce((sum, a) => sum + a.durationMs, 0);
  }
  return executed.slice(1).reduce((sum, a) => sum + a.durationMs, 0);
}

export function calculateMetrics(
  tests: AnalyzedTestCase[],
  reportDurationMs: number | null,
): ReliabilityMetrics {
  let passedTests = 0;
  let flakyTests = 0;
  let failedTests = 0;
  let expectedFailureTests = 0;
  let skippedTests = 0;
  let interruptedTests = 0;
  let inconclusiveTests = 0;

  let totalAttempts = 0;
  let totalRetries = 0;
  let totalDurationMs = 0;
  let executedDurationMs = 0;
  let wastedRetryDurationMs = 0;

  for (const test of tests) {
    totalAttempts += test.attemptCount;
    totalRetries += test.retryCount;
    totalDurationMs += test.totalDurationMs;
    wastedRetryDurationMs += calculateWastedRetryDuration(test);

    switch (test.outcome) {
      case 'passed':
        passedTests += 1;
        executedDurationMs += test.totalDurationMs;
        break;
      case 'flaky':
        flakyTests += 1;
        executedDurationMs += test.totalDurationMs;
        break;
      case 'failed':
        failedTests += 1;
        executedDurationMs += test.totalDurationMs;
        break;
      case 'expected_failure':
        expectedFailureTests += 1;
        executedDurationMs += test.totalDurationMs;
        break;
      case 'skipped':
        skippedTests += 1;
        break;
      case 'interrupted':
        interruptedTests += 1;
        break;
      case 'inconclusive':
        inconclusiveTests += 1;
        break;
    }
  }

  const totalLogicalTests = tests.length;
  // Denominator for reliability rates: executed logical tests (excluding skipped, interrupted, inconclusive).
  const executedLogicalTests = passedTests + flakyTests + failedTests + expectedFailureTests;

  const flakyRatePercent =
    executedLogicalTests > 0 ? round2((flakyTests / executedLogicalTests) * 100) : 0;
  const failureRatePercent =
    executedLogicalTests > 0 ? round2((failedTests / executedLogicalTests) * 100) : 0;
  const passRatePercent =
    executedLogicalTests > 0
      ? round2(((passedTests + expectedFailureTests) / executedLogicalTests) * 100)
      : 0;
  const averageTestDurationMs =
    executedLogicalTests > 0 ? round2(executedDurationMs / executedLogicalTests) : 0;

  return {
    totalLogicalTests,
    executedLogicalTests,
    passedTests,
    flakyTests,
    failedTests,
    expectedFailureTests,
    skippedTests,
    interruptedTests,
    inconclusiveTests,
    totalAttempts,
    totalRetries,
    flakyRatePercent,
    failureRatePercent,
    passRatePercent,
    totalDurationMs: round2(totalDurationMs),
    executedDurationMs: round2(executedDurationMs),
    wastedRetryDurationMs: round2(wastedRetryDurationMs),
    averageTestDurationMs,
    reportDurationMs,
  };
}

export function identifySlowestTests(
  tests: AnalyzedTestCase[],
  limit: number = DEFAULT_SLOW_LIMIT,
  slowThresholdMs: number = 0,
): SlowTestEntry[] {
  if (!Number.isFinite(limit) || limit <= 0) {
    return [];
  }

  const candidates = tests.filter((t) => t.attemptCount > 0 && EXECUTED_OUTCOMES.has(t.outcome));
  const sorted = [...candidates].sort((a, b) => {
    if (b.totalDurationMs !== a.totalDurationMs) {
      return b.totalDurationMs - a.totalDurationMs;
    }
    return compareCodeUnits(a.testKey, b.testKey);
  });

  return sorted.slice(0, limit).map((t) => ({
    testKey: t.testKey,
    title: t.title,
    fullTitle: t.fullTitle,
    file: t.file,
    line: t.line,
    projectName: t.projectName,
    outcome: t.outcome,
    attemptCount: t.attemptCount,
    totalDurationMs: round2(t.totalDurationMs),
    averageAttemptDurationMs: t.averageAttemptDurationMs,
    exceedsSlowThreshold:
      Number.isFinite(slowThresholdMs) && slowThresholdMs > 0
        ? t.totalDurationMs >= slowThresholdMs
        : false,
  }));
}
