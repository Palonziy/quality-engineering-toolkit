import type {
  AnalyzedTestCase,
  LogicalTestOutcome,
  LogicalTestSubStatus,
  NormalizedTestCase,
} from '../domain/types.js';

interface ClassificationDecision {
  outcome: LogicalTestOutcome;
  subStatus: LogicalTestSubStatus;
  classificationBasis: 'attempts' | 'native_fallback' | 'inconclusive';
  diagnosticNote?: string;
}

function classifyAttempts(testCase: NormalizedTestCase): ClassificationDecision {
  const { attempts, expectedStatus, reportedStatus, annotations } = testCase;

  const unknownCount = attempts.filter((a) => a.status === 'unknown').length;
  if (unknownCount > 0) {
    return {
      outcome: 'inconclusive',
      subStatus: 'incomplete_or_unknown',
      classificationBasis: 'inconclusive',
      diagnosticNote: 'One or more execution attempts have an unknown or missing status.',
    };
  }

  if (attempts.length === 0) {
    const hasSkipAnnotation = annotations.some((a) => a.type === 'skip' || a.type === 'fixme');
    if (expectedStatus === 'skipped' || (reportedStatus === 'skipped' && hasSkipAnnotation)) {
      return {
        outcome: 'skipped',
        subStatus: 'explicit_skip',
        classificationBasis: 'native_fallback',
      };
    }

    return {
      outcome: 'interrupted',
      subStatus: 'not_executed',
      classificationBasis: 'attempts',
      diagnosticNote:
        'Test has no recorded execution attempts (run may have been aborted early, e.g., via max-failures).',
    };
  }

  const interruptedCount = attempts.filter((a) => a.status === 'interrupted').length;
  const skippedCount = attempts.filter((a) => a.status === 'skipped').length;
  const passedCount = attempts.filter((a) => a.status === 'passed').length;
  const failedCount = attempts.filter((a) => a.status === 'failed').length;
  const timedOutCount = attempts.filter((a) => a.status === 'timedOut').length;
  const failedOrTimedOutCount = failedCount + timedOutCount;

  if (expectedStatus === 'skipped') {
    if (passedCount === 0 && failedOrTimedOutCount === 0 && interruptedCount === 0) {
      return {
        outcome: 'skipped',
        subStatus: 'explicit_skip',
        classificationBasis: 'attempts',
      };
    }

    // Playwright emits expectedStatus="skipped" + [failed, skipped] when a test fails first and
    // calls test.skip(condition) conditionally on retry.
    if ((failedOrTimedOutCount > 0 || passedCount > 0) && skippedCount > 0) {
      return {
        outcome: 'flaky',
        subStatus: 'passed_after_retry',
        classificationBasis: 'attempts',
        diagnosticNote:
          'Test produced executed attempt(s) before being skipped conditionally on retry.',
      };
    }

    if (interruptedCount > 0 && passedCount === 0 && failedOrTimedOutCount === 0) {
      return {
        outcome: 'interrupted',
        subStatus: 'execution_interrupted',
        classificationBasis: 'attempts',
        diagnosticNote: 'Test marked expectedStatus="skipped" was interrupted during setup.',
      };
    }

    return {
      outcome: 'inconclusive',
      subStatus: 'incomplete_or_unknown',
      classificationBasis: 'inconclusive',
      diagnosticNote:
        'Test was marked expectedStatus="skipped" yet contains non-skipped execution attempts without a skip retry.',
    };
  }

  if (interruptedCount > 0 && passedCount === 0 && failedOrTimedOutCount === 0) {
    return {
      outcome: 'interrupted',
      subStatus: 'execution_interrupted',
      classificationBasis: 'attempts',
      diagnosticNote: 'Execution was interrupted before completion.',
    };
  }

  if (expectedStatus === 'passed') {
    if (passedCount > 0 && failedOrTimedOutCount > 0) {
      return {
        outcome: 'flaky',
        subStatus: 'passed_after_retry',
        classificationBasis: 'attempts',
        ...(interruptedCount > 0
          ? {
              diagnosticNote:
                'Test had both interrupted/failed and passing attempts across retries.',
            }
          : {}),
      };
    }

    // Playwright ignores interrupted attempts when it computes a test outcome, so an
    // interrupted attempt followed by a pass is an expected pass, not a flake.
    if (passedCount > 0 && failedOrTimedOutCount === 0) {
      return {
        outcome: 'passed',
        subStatus: 'first_attempt_passed',
        classificationBasis: 'attempts',
        ...(interruptedCount > 0
          ? {
              diagnosticNote:
                'An interrupted attempt was followed by a passing attempt; interrupted attempts are ignored, matching Playwright.',
            }
          : passedCount > 1
            ? { diagnosticNote: 'Multiple passing attempts recorded without failures.' }
            : {}),
      };
    }

    if (failedOrTimedOutCount > 0 && passedCount === 0) {
      return {
        outcome: 'failed',
        subStatus: 'persistent_failure',
        classificationBasis: 'attempts',
        ...(interruptedCount > 0
          ? { diagnosticNote: 'Execution was interrupted after prior failed attempt(s).' }
          : {}),
      };
    }

    if (skippedCount === attempts.length) {
      return {
        outcome: 'skipped',
        subStatus: 'cascade_skip',
        classificationBasis: 'attempts',
        diagnosticNote:
          'Test was skipped at runtime (for example, following a prior failure in a serial suite).',
      };
    }
  }

  if (expectedStatus === 'failed') {
    if (failedCount > 0 && passedCount === 0 && timedOutCount === 0) {
      return {
        outcome: 'expected_failure',
        subStatus: 'expected_failure_matched',
        classificationBasis: 'attempts',
        ...(interruptedCount > 0
          ? { diagnosticNote: 'Expected failure matched, though another attempt was interrupted.' }
          : {}),
      };
    }

    if (passedCount > 0 && failedCount === 0 && timedOutCount === 0) {
      return {
        outcome: 'failed',
        subStatus: 'unexpected_pass',
        classificationBasis: 'attempts',
        diagnosticNote:
          'Test was marked as expected to fail (test.fail()), but unexpectedly passed.',
      };
    }

    if (failedCount > 0 && passedCount > 0) {
      return {
        outcome: 'flaky',
        subStatus: 'passed_after_retry',
        classificationBasis: 'attempts',
        diagnosticNote:
          'Test marked as expected to fail produced mixed expected failures and unexpected passes.',
      };
    }

    if (timedOutCount > 0) {
      return {
        outcome: 'failed',
        subStatus: 'persistent_failure',
        classificationBasis: 'attempts',
        diagnosticNote:
          passedCount > 0
            ? 'Test marked as expected to fail produced unexpected passes and timeouts.'
            : 'Test marked as expected to fail timed out instead.',
      };
    }

    if (skippedCount === attempts.length) {
      return {
        outcome: 'skipped',
        subStatus: 'cascade_skip',
        classificationBasis: 'attempts',
        diagnosticNote: 'Test marked as expected to fail was skipped at runtime.',
      };
    }
  }

  return {
    outcome: 'inconclusive',
    subStatus: 'incomplete_or_unknown',
    classificationBasis: 'inconclusive',
    diagnosticNote: `Unable to classify test reliably (expectedStatus="${expectedStatus}", attempts=${String(attempts.length)}).`,
  };
}

export function classifyTestCase(testCase: NormalizedTestCase): AnalyzedTestCase {
  const decision = classifyAttempts(testCase);
  const executedAttempts = testCase.attempts.filter((a) => a.status !== 'skipped');

  const attemptCount = executedAttempts.length;
  const recordedResultCount = testCase.attempts.length;
  const retriedAttempts = testCase.attempts.filter((a) => a.retry > 0).length;
  const retryCount = Math.max(attemptCount > 0 ? attemptCount - 1 : 0, retriedAttempts);

  const totalDurationMs = executedAttempts.reduce((sum, a) => sum + a.durationMs, 0);
  const averageAttemptDurationMs =
    attemptCount > 0 ? Math.round((totalDurationMs / attemptCount) * 100) / 100 : 0;
  const firstAttemptDurationMs = executedAttempts[0] ? executedAttempts[0].durationMs : null;

  let primaryErrorSummary: string | undefined;
  for (const attempt of testCase.attempts) {
    if (attempt.errorSummary) {
      primaryErrorSummary = attempt.errorSummary;
      break;
    }
  }
  if (!primaryErrorSummary && decision.subStatus === 'unexpected_pass') {
    primaryErrorSummary = 'Expected to fail, but passed.';
  }

  const analyzed: AnalyzedTestCase = {
    testKey: testCase.testKey,
    specId: testCase.specId,
    title: testCase.title,
    fullTitle: testCase.fullTitle,
    suitePath: testCase.suitePath,
    file: testCase.file,
    line: testCase.line,
    column: testCase.column,
    projectId: testCase.projectId,
    projectName: testCase.projectName,
    repeatIndex: testCase.repeatIndex,
    tags: testCase.tags,
    annotations: testCase.annotations,
    expectedStatus: testCase.expectedStatus,
    outcome: decision.outcome,
    subStatus: decision.subStatus,
    classificationBasis: decision.classificationBasis,
    attemptCount,
    recordedResultCount,
    retryCount,
    totalDurationMs,
    averageAttemptDurationMs,
    firstAttemptDurationMs,
    attempts: testCase.attempts,
  };

  if (testCase.reportedStatus !== undefined) {
    analyzed.reportedStatus = testCase.reportedStatus;
  }
  if (decision.diagnosticNote !== undefined) {
    analyzed.diagnosticNote = decision.diagnosticNote;
  }
  if (primaryErrorSummary !== undefined) {
    analyzed.primaryErrorSummary = primaryErrorSummary;
  }

  return analyzed;
}
