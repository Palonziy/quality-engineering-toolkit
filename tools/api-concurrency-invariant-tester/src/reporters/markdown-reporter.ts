import type { ComparisonReport, RaceReport, SuiteRaceReport } from '../domain/types.js';
import { escapeMarkdownCell, formatNullableMs } from './format-helpers.js';

export function formatRaceMarkdownReport(report: RaceReport): string {
  const badge = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const lines: string[] = [
    `# RaceGuard Report: \`${escapeMarkdownCell(report.scenario.id)}\` (${badge})`,
    '',
    `- **Target:** \`${escapeMarkdownCell(report.target.baseUrl)}\` (\`${report.target.environment}\`)`,
    `- **Concurrency:** \`${String(report.scenario.workers)}\` workers × \`${String(report.scenario.iterationsPerWorker)}\` iterations (\`${report.scenario.releaseMode}\`)`,
    `- **Trials:** \`${String(report.scenario.executedTrials)}/${String(report.scenario.configuredTrials)}\` (passed: \`${String(report.correctness.passedTrials)}\`, invariant violations: \`${String(report.correctness.invariantViolations)}\`, inconclusive: \`${String(report.correctness.inconclusiveTrials)}\`)`,
    `- **Operations:** accepted=\`${String(report.correctness.acceptedOperations)}\`, conflicts=\`${String(report.correctness.expectedConflicts)}\`, rejected=\`${String(report.correctness.rejectedOperations)}\`, serverErrors=\`${String(report.correctness.serverErrors)}\`, unknown=\`${String(report.correctness.unknownOutcomes)}\``,
    `- **Timing:** mean start skew=\`${formatNullableMs(report.timing.meanStartSkewMs)}\`, max start skew=\`${formatNullableMs(report.timing.maxStartSkewMs)}\`, p50=\`${formatNullableMs(report.timing.operationLatencyMs.p50)}\`, p95=\`${formatNullableMs(report.timing.operationLatencyMs.p95)}\``,
    '',
    '## Quality Gate',
    '',
    '| Rule | Status | Actual | Threshold |',
    '| --- | --- | --- | --- |',
  ];

  for (const check of report.qualityGate.checks) {
    lines.push(
      `| ${escapeMarkdownCell(check.rule)} | ${check.passed ? 'PASS' : 'FAIL'} | ${String(check.actual)} | ${String(check.threshold)} |`,
    );
  }

  lines.push(
    '',
    '## Trials',
    '',
    '| Trial | Verdict | Accepted | Conflicts | Errors | Skew | Reason |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  );
  for (const trial of report.trials) {
    const accepted = trial.operations.filter((o) => o.classification === 'ACCEPTED').length;
    const conflicts = trial.operations.filter(
      (o) => o.classification === 'EXPECTED_CONFLICT',
    ).length;
    const errors = trial.operations.filter((o) => o.classification === 'SERVER_ERROR').length;
    lines.push(
      `| ${escapeMarkdownCell(trial.trialId)} | ${trial.trialVerdict} | ${String(accepted)} | ${String(conflicts)} | ${String(errors)} | ${String(trial.clientStartSkewMs)} ms | ${escapeMarkdownCell(trial.verdictReason ?? '-')} |`,
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatComparisonMarkdownReport(report: ComparisonReport): string {
  const badge = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const lines = [
    `# RaceGuard Comparison (${badge})`,
    '',
    '| Metric | Baseline | Current | Delta |',
    '| --- | --- | --- | --- |',
    `| Violation Rate | ${String(report.baseline.violationRatePercent)}% | ${String(report.current.violationRatePercent)}% | ${String(report.deltas.violationRateDeltaPercent)}% |`,
    `| Server Error Rate | ${String(report.baseline.serverErrorRatePercent)}% | ${String(report.current.serverErrorRatePercent)}% | ${String(report.deltas.serverErrorRateDeltaPercent)}% |`,
    `| p95 Latency | ${formatNullableMs(report.baseline.p95LatencyMs)} | ${formatNullableMs(report.current.p95LatencyMs)} | ${formatNullableMs(report.deltas.p95LatencyDeltaMs)} |`,
  ];
  return `${lines.join('\n')}\n`;
}

export function formatSuiteMarkdownReport(report: SuiteRaceReport): string {
  const badge = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const lines = [
    `# RaceGuard Suite Report (${badge})`,
    '',
    `- **Scenarios:** \`${String(report.summary.passedScenarios)}/${String(report.summary.totalScenarios)}\` passed`,
    `- **Total Invariant Violations:** \`${String(report.summary.totalInvariantViolations)}\``,
    '',
    '| Scenario | Config | Status | Trials | Violations |',
    '| --- | --- | --- | --- | --- |',
    ...report.scenarios.map(
      (s) =>
        `| ${escapeMarkdownCell(s.scenarioId)} | \`${escapeMarkdownCell(s.configPath)}\` | ${s.passed ? 'PASS' : 'FAIL'} | ${String(s.report.scenario.executedTrials)} | ${String(s.report.correctness.invariantViolations)} |`,
    ),
  ];
  return `${lines.join('\n')}\n`;
}
