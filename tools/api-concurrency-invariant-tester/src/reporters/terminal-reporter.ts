import type { ComparisonReport, RaceReport, SuiteRaceReport } from '../domain/types.js';
import { formatNullableMs, formatNullablePercent } from './format-helpers.js';

export function formatRaceTerminalReport(report: RaceReport): string {
  const lines: string[] = [];
  const verdictLabel = report.qualityGate.passed ? 'PASS' : 'FAIL';

  lines.push(`RaceGuard Report: ${report.scenario.id} [${verdictLabel}]`);
  lines.push(`Target: ${report.target.baseUrl} (${report.target.environment})`);
  lines.push(
    `Execution: ${String(report.scenario.executedTrials)}/${String(report.scenario.configuredTrials)} trials | workers=${String(report.scenario.workers)} x iter=${String(report.scenario.iterationsPerWorker)} | mode=${report.scenario.releaseMode} | duration=${String(report.scenario.durationMs)}ms`,
  );
  lines.push(
    `Operations: total=${String(report.correctness.totalOperations)} accepted=${String(report.correctness.acceptedOperations)} conflicts=${String(report.correctness.expectedConflicts)} rejected=${String(report.correctness.rejectedOperations)} serverErrors=${String(report.correctness.serverErrors)} unknown=${String(report.correctness.unknownOutcomes)}`,
  );
  lines.push(
    `Trials: passed=${String(report.correctness.passedTrials)} violations=${String(report.correctness.invariantViolations)} preconditionsFailed=${String(report.correctness.preconditionFailures)} inconclusive=${String(report.correctness.inconclusiveTrials)} rate=${String(report.correctness.successfulTrialRatePercent)}%`,
  );
  lines.push(
    `Timing: meanSkew=${formatNullableMs(report.timing.meanStartSkewMs)} maxSkew=${formatNullableMs(report.timing.maxStartSkewMs)} p50=${formatNullableMs(report.timing.operationLatencyMs.p50)} p95=${formatNullableMs(report.timing.operationLatencyMs.p95)}`,
  );

  for (const trial of report.trials) {
    if (trial.trialVerdict !== 'passed') {
      lines.push(
        `  - ${trial.trialId}: ${trial.trialVerdict} (${trial.verdictReason ?? 'see details'})`,
      );
    }
  }

  lines.push('Quality Gate:');
  for (const check of report.qualityGate.checks) {
    lines.push(`  [${check.passed ? 'PASS' : 'FAIL'}] ${check.message}`);
  }

  if (report.warnings.length > 0) {
    lines.push('Warnings:');
    for (const w of report.warnings) {
      lines.push(`  ! ${w}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatComparisonTerminalReport(report: ComparisonReport): string {
  const verdict = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const lines = [
    `RaceGuard Baseline Comparison [${verdict}]`,
    `Baseline: ${report.baseline.scenarioId} (${report.baseline.environment}) | violationRate=${String(report.baseline.violationRatePercent)}% | serverErrorRate=${String(report.baseline.serverErrorRatePercent)}% | p95=${formatNullableMs(report.baseline.p95LatencyMs)}`,
    `Current:  ${report.current.scenarioId} (${report.current.environment}) | violationRate=${String(report.current.violationRatePercent)}% | serverErrorRate=${String(report.current.serverErrorRatePercent)}% | p95=${formatNullableMs(report.current.p95LatencyMs)}`,
    `Deltas:   violationRate=${String(report.deltas.violationRateDeltaPercent)}% | serverErrorRate=${String(report.deltas.serverErrorRateDeltaPercent)}% | p95=${formatNullableMs(report.deltas.p95LatencyDeltaMs)}`,
    'Quality Gate:',
    ...report.qualityGate.checks.map((c) => `  [${c.passed ? 'PASS' : 'FAIL'}] ${c.message}`),
  ];
  return `${lines.join('\n')}\n`;
}

export function formatSuiteTerminalReport(report: SuiteRaceReport): string {
  const verdict = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const lines = [
    `RaceGuard Suite Report [${verdict}]`,
    `Scenarios: ${String(report.summary.passedScenarios)}/${String(report.summary.totalScenarios)} passed | trials=${String(report.summary.totalTrialsExecuted)} | violations=${String(report.summary.totalInvariantViolations)} | requests=${String(report.summary.totalHttpRequests)} | duration=${String(report.summary.totalDurationMs)}ms`,
    ...report.scenarios.map(
      (s) =>
        `  [${s.passed ? 'PASS' : 'FAIL'}] ${s.scenarioId} (${s.configPath}) - trials=${String(s.report.scenario.executedTrials)} violations=${String(s.report.correctness.invariantViolations)} rate=${formatNullablePercent(s.report.correctness.successfulTrialRatePercent)}`,
    ),
  ];
  return `${lines.join('\n')}\n`;
}
