import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type QualityGateCheck,
  type QualityGateConfig,
  type QualityGateResult,
  type RacePolicyDocument,
  type RaceReport,
  type TrialRecord,
} from '../domain/types.js';
import { computeLatencyDistribution } from './percentile.js';

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function evaluateQualityGate(
  gate: QualityGateConfig,
  metrics: {
    violationTrials: number;
    serverErrors: number;
    preconditionFailures: number;
    unknownOutcomes: number;
    incompleteTrials: number;
  },
): QualityGateResult {
  const checks: QualityGateCheck[] = [
    {
      rule: 'maxViolationTrials',
      passed: metrics.violationTrials <= gate.maxViolationTrials,
      actual: metrics.violationTrials,
      threshold: gate.maxViolationTrials,
      message: `Invariant violation trials (${String(metrics.violationTrials)}) <= ${String(gate.maxViolationTrials)}`,
    },
    {
      rule: 'maxServerErrors',
      passed: metrics.serverErrors <= gate.maxServerErrors,
      actual: metrics.serverErrors,
      threshold: gate.maxServerErrors,
      message: `Server errors (${String(metrics.serverErrors)}) <= ${String(gate.maxServerErrors)}`,
    },
  ];

  if (gate.failOnPreconditionFailure) {
    checks.push({
      rule: 'failOnPreconditionFailure',
      passed: metrics.preconditionFailures === 0,
      actual: metrics.preconditionFailures,
      threshold: 0,
      message: `Precondition failures (${String(metrics.preconditionFailures)}) == 0`,
    });
  }

  if (gate.failOnUnknownOutcomes) {
    checks.push({
      rule: 'failOnUnknownOutcomes',
      passed: metrics.unknownOutcomes === 0,
      actual: metrics.unknownOutcomes,
      threshold: 0,
      message: `Unresolved unknown outcomes (${String(metrics.unknownOutcomes)}) == 0`,
    });
  }

  if (gate.failOnIncompleteTrials) {
    checks.push({
      rule: 'failOnIncompleteTrials',
      passed: metrics.incompleteTrials === 0,
      actual: metrics.incompleteTrials,
      threshold: 0,
      message: `Incomplete/inconclusive/cancelled trials (${String(metrics.incompleteTrials)}) == 0`,
    });
  }

  return {
    configured: true,
    passed: checks.every((c) => c.passed),
    checks,
  };
}

export function buildRaceReport(params: {
  policy: RacePolicyDocument;
  writesEnabled: boolean;
  trials: TrialRecord[];
  totalHttpRequests: number;
  totalDurationMs: number;
  warnings: string[];
}): RaceReport {
  const { policy, writesEnabled, trials, totalHttpRequests, totalDurationMs, warnings } = params;

  let totalOperations = 0;
  let completedOperations = 0;
  let acceptedOperations = 0;
  let expectedConflicts = 0;
  let rejectedOperations = 0;
  let serverErrors = 0;
  let malformedResponses = 0;
  let unresolvedUnknownOutcomes = 0;
  let totalUnknownObserved = 0;
  let totalUnknownResolved = 0;
  let cancelledOperations = 0;
  let duplicateEffects = 0;

  let passedTrials = 0;
  let failedTrials = 0;
  let violationTrials = 0;
  let preconditionFailures = 0;
  let inconclusiveTrials = 0;
  let incompleteTrials = 0;

  const latencies: number[] = [];
  const startSkews: number[] = [];
  const releaseSpreads: number[] = [];
  let barrierNotFormedTrials = 0;
  let notSentOperations = 0;
  let firstBarrierNote: string | null = null;
  const vacuousInvariantNames = new Set<string>();
  let vacuousTrials = 0;

  for (const trial of trials) {
    startSkews.push(trial.clientStartSkewMs);
    if (typeof trial.clientReleaseSpreadMs === 'number') {
      releaseSpreads.push(trial.clientReleaseSpreadMs);
    }
    if (trial.barrierStatus === 'not_formed') {
      barrierNotFormedTrials += 1;
      firstBarrierNote ??= trial.barrierNote ?? null;
    }
    const vacuous = trial.invariantResults.filter((r) => r.passed && r.vacuous);
    if (vacuous.length > 0) {
      vacuousTrials += 1;
      for (const r of vacuous) {
        vacuousInvariantNames.add(r.name);
      }
    }
    if (trial.trialVerdict === 'passed') {
      passedTrials += 1;
    } else {
      failedTrials += 1;
    }

    if (trial.trialVerdict === 'invariant_violated') {
      violationTrials += 1;
    } else if (trial.trialVerdict === 'precondition_failed') {
      preconditionFailures += 1;
    } else if (
      trial.trialVerdict === 'inconclusive' ||
      trial.trialVerdict === 'error' ||
      trial.trialVerdict === 'cancelled'
    ) {
      inconclusiveTrials += 1;
      incompleteTrials += 1;
    }

    for (const inv of trial.invariantResults) {
      if (!inv.passed && inv.type === 'no-duplicate-logical-effect') {
        duplicateEffects += 1;
      }
    }

    if (trial.reconciliationSummary) {
      totalUnknownObserved += trial.reconciliationSummary.unknownCount;
      totalUnknownResolved += trial.reconciliationSummary.resolvedCount;
    }

    for (const op of trial.operations) {
      totalOperations += 1;
      if (op.notSent) {
        notSentOperations += 1;
      }
      if (op.httpStatus !== null) {
        completedOperations += 1;
        // Latency percentiles describe responses. A timeout or transport failure has no
        // response time; including its (timeout-long) duration skewed p95/p99.
        if (op.latencyMs >= 0) {
          latencies.push(op.latencyMs);
        }
      }

      switch (op.classification) {
        case 'ACCEPTED':
          acceptedOperations += 1;
          break;
        case 'EXPECTED_CONFLICT':
          expectedConflicts += 1;
          break;
        case 'REJECTED':
          rejectedOperations += 1;
          break;
        case 'SERVER_ERROR':
          serverErrors += 1;
          break;
        case 'MALFORMED_RESPONSE':
          malformedResponses += 1;
          if (op.reconciledOutcome === undefined || op.reconciledOutcome === 'unresolved') {
            unresolvedUnknownOutcomes += 1;
          }
          break;
        case 'TIMEOUT':
        case 'TRANSPORT_ERROR':
          // A request that was never released has a known outcome: it was not applied.
          if (
            !op.notSent &&
            (op.reconciledOutcome === undefined || op.reconciledOutcome === 'unresolved')
          ) {
            unresolvedUnknownOutcomes += 1;
          }
          break;
        case 'CANCELLED':
          cancelledOperations += 1;
          break;
      }
    }
  }

  const executedTrials = trials.length;
  const unexecutedTrials = Math.max(0, policy.scenario.concurrency.trials - executedTrials);
  incompleteTrials += unexecutedTrials;
  const successfulTrialRatePercent =
    executedTrials > 0 ? round2((passedTrials / executedTrials) * 100) : 0;
  const reconciliationSuccessRatePercent =
    totalUnknownObserved > 0 ? round2((totalUnknownResolved / totalUnknownObserved) * 100) : null;

  const meanStartSkewMs =
    startSkews.length > 0
      ? round2(startSkews.reduce((a, b) => a + b, 0) / startSkews.length)
      : null;
  const maxStartSkewMs = startSkews.length > 0 ? round2(Math.max(...startSkews)) : null;
  const meanReleaseSpreadMs =
    releaseSpreads.length > 0
      ? round2(releaseSpreads.reduce((a, b) => a + b, 0) / releaseSpreads.length)
      : null;
  const maxReleaseSpreadMs = releaseSpreads.length > 0 ? round2(Math.max(...releaseSpreads)) : null;

  const allWarnings = [...warnings];
  if (barrierNotFormedTrials > 0) {
    allWarnings.push(
      `Release barrier did not form in ${String(barrierNotFormedTrials)} of ${String(executedTrials)} trial(s): their requests were NOT sent and those trials are inconclusive.${firstBarrierNote ? ` First occurrence: ${firstBarrierNote}` : ''}`,
    );
  }
  if (vacuousTrials > 0) {
    allWarnings.push(
      `${String(vacuousTrials)} trial(s) accepted no operation, so these invariants passed vacuously (nothing was exercised): ${Array.from(vacuousInvariantNames).join(', ')}.`,
    );
  }
  if (executedTrials === 0) {
    allWarnings.push('No trial was executed; the report contains no evidence about the target.');
  }

  const qualityGate = evaluateQualityGate(policy.qualityGate, {
    violationTrials,
    serverErrors,
    preconditionFailures,
    unknownOutcomes: unresolvedUnknownOutcomes,
    incompleteTrials,
  });

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: new Date().toISOString(),
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    target: {
      baseUrl: policy.target.baseUrl,
      environment: policy.target.environment,
      writesEnabled,
    },
    scenario: {
      id: policy.scenario.id,
      ...(policy.scenario.description !== undefined
        ? { description: policy.scenario.description }
        : {}),
      configuredTrials: policy.scenario.concurrency.trials,
      executedTrials,
      workers: policy.scenario.concurrency.workers,
      iterationsPerWorker: policy.scenario.concurrency.iterationsPerWorker,
      releaseMode: policy.scenario.concurrency.releaseMode,
      totalHttpRequests,
      durationMs: round2(totalDurationMs),
    },
    correctness: {
      totalOperations,
      completedOperations,
      acceptedOperations,
      expectedConflicts,
      rejectedOperations,
      serverErrors,
      malformedResponses,
      unknownOutcomes: unresolvedUnknownOutcomes,
      cancelledOperations,
      duplicateEffects,
      invariantViolations: violationTrials,
      passedTrials,
      failedTrials,
      preconditionFailures,
      inconclusiveTrials,
      barrierNotFormedTrials,
      notSentOperations,
      successfulTrialRatePercent,
      reconciliationSuccessRatePercent,
    },
    timing: {
      meanStartSkewMs,
      maxStartSkewMs,
      meanReleaseSpreadMs,
      maxReleaseSpreadMs,
      operationLatencyMs: computeLatencyDistribution(latencies),
      note: 'startSkew is the spread of the final-write calls; releaseSpread is the window from the first final-write call to the last write-completion callback (worst iteration per trial). Both are client-side measurements and do not prove server-side arrival simultaneity. Latency percentiles cover operations that received an HTTP response.',
    },
    trials,
    warnings: allWarnings,
    qualityGate,
  };
}
