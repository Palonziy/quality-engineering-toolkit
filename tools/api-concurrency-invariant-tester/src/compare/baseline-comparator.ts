import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type ComparisonReport,
  type QualityGateCheck,
  type RaceReport,
} from '../domain/types.js';

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function computeViolationRatePercent(report: RaceReport): number {
  const total = report.scenario.executedTrials;
  if (total <= 0) {
    return 0;
  }
  return round2((report.correctness.invariantViolations / total) * 100);
}

function computeServerErrorRatePercent(report: RaceReport): number {
  const total = report.correctness.totalOperations;
  if (total <= 0) {
    return 0;
  }
  return round2((report.correctness.serverErrors / total) * 100);
}

export function compareRaceReports(params: {
  baseline: RaceReport;
  current: RaceReport;
  maxViolationRateIncreasePercent?: number;
  maxServerErrorRateIncreasePercent?: number;
  maxP95RegressionMs?: number;
}): ComparisonReport {
  const {
    baseline,
    current,
    maxViolationRateIncreasePercent = 0,
    maxServerErrorRateIncreasePercent = 0,
    maxP95RegressionMs,
  } = params;

  const baseViolationRate = computeViolationRatePercent(baseline);
  const currViolationRate = computeViolationRatePercent(current);
  const violationRateDeltaPercent = round2(currViolationRate - baseViolationRate);

  const baseErrRate = computeServerErrorRatePercent(baseline);
  const currErrRate = computeServerErrorRatePercent(current);
  const serverErrorRateDeltaPercent = round2(currErrRate - baseErrRate);

  const baseP95 = baseline.timing.operationLatencyMs.p95;
  const currP95 = current.timing.operationLatencyMs.p95;
  const p95LatencyDeltaMs = baseP95 !== null && currP95 !== null ? round2(currP95 - baseP95) : null;

  const warnings: string[] = [];
  if (baseline.scenario.id !== current.scenario.id) {
    warnings.push(
      `Scenario IDs differ: baseline="${baseline.scenario.id}" vs current="${current.scenario.id}"`,
    );
  }
  if (p95LatencyDeltaMs === null) {
    warnings.push(
      'p95 latency delta unavailable because one or both reports omitted p95 (<20 samples).',
    );
  }

  const checks: QualityGateCheck[] = [
    {
      rule: 'maxViolationRateIncreasePercent',
      passed: violationRateDeltaPercent <= maxViolationRateIncreasePercent,
      actual: violationRateDeltaPercent,
      threshold: maxViolationRateIncreasePercent,
      message: `Violation rate delta (${String(violationRateDeltaPercent)}%) <= ${String(maxViolationRateIncreasePercent)}%`,
    },
    {
      rule: 'maxServerErrorRateIncreasePercent',
      passed: serverErrorRateDeltaPercent <= maxServerErrorRateIncreasePercent,
      actual: serverErrorRateDeltaPercent,
      threshold: maxServerErrorRateIncreasePercent,
      message: `Server error rate delta (${String(serverErrorRateDeltaPercent)}%) <= ${String(maxServerErrorRateIncreasePercent)}%`,
    },
  ];

  if (maxP95RegressionMs !== undefined && p95LatencyDeltaMs !== null) {
    checks.push({
      rule: 'maxP95RegressionMs',
      passed: p95LatencyDeltaMs <= maxP95RegressionMs,
      actual: p95LatencyDeltaMs,
      threshold: maxP95RegressionMs,
      message: `p95 latency delta (${String(p95LatencyDeltaMs)}ms) <= ${String(maxP95RegressionMs)}ms`,
    });
  }

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: new Date().toISOString(),
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    baseline: {
      scenarioId: baseline.scenario.id,
      environment: baseline.target.environment,
      trials: baseline.scenario.executedTrials,
      violationRatePercent: baseViolationRate,
      serverErrorRatePercent: baseErrRate,
      p95LatencyMs: baseP95,
    },
    current: {
      scenarioId: current.scenario.id,
      environment: current.target.environment,
      trials: current.scenario.executedTrials,
      violationRatePercent: currViolationRate,
      serverErrorRatePercent: currErrRate,
      p95LatencyMs: currP95,
    },
    deltas: {
      violationRateDeltaPercent,
      serverErrorRateDeltaPercent,
      p95LatencyDeltaMs,
    },
    warnings,
    qualityGate: {
      configured: true,
      passed: checks.every((c) => c.passed),
      checks,
    },
  };
}
