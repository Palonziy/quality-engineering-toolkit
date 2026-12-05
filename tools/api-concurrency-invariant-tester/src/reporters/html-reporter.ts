import type { RaceReport } from '../domain/types.js';
import { escapeHtml, formatNullableMs } from './format-helpers.js';

export function formatRaceHtmlReport(report: RaceReport): string {
  const statusText = report.qualityGate.passed ? 'PASS' : 'FAIL';
  const statusColor = report.qualityGate.passed ? '#15803d' : '#b91c1c';

  const trialRows = report.trials
    .map((trial) => {
      const accepted = trial.operations.filter((o) => o.classification === 'ACCEPTED').length;
      const conflicts = trial.operations.filter(
        (o) => o.classification === 'EXPECTED_CONFLICT',
      ).length;
      return `<tr>
        <td>${escapeHtml(trial.trialId)}</td>
        <td>${escapeHtml(trial.trialVerdict)}</td>
        <td>${String(accepted)}</td>
        <td>${String(conflicts)}</td>
        <td>${String(trial.clientStartSkewMs)} ms</td>
        <td>${escapeHtml(trial.verdictReason ?? '-')}</td>
      </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>RaceGuard Report — ${escapeHtml(report.scenario.id)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #f8fafc; }
    .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.25rem; }
    .badge { display: inline-block; padding: 0.25rem 0.6rem; border-radius: 9999px; color: #fff; font-weight: 600; background: ${statusColor}; }
    table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; }
    th, td { border: 1px solid #e2e8f0; padding: 0.5rem 0.75rem; text-align: left; font-size: 0.9rem; }
    th { background: #f1f5f9; }
  </style>
</head>
<body>
  <div class="card">
    <h1>RaceGuard Report: ${escapeHtml(report.scenario.id)} <span class="badge">${statusText}</span></h1>
    <p><strong>Target:</strong> ${escapeHtml(report.target.baseUrl)} (${escapeHtml(report.target.environment)})</p>
    <p><strong>Trials:</strong> ${String(report.scenario.executedTrials)}/${String(report.scenario.configuredTrials)} | <strong>Violations:</strong> ${String(report.correctness.invariantViolations)} | <strong>p95:</strong> ${escapeHtml(formatNullableMs(report.timing.operationLatencyMs.p95))}</p>
  </div>
  <div class="card">
    <h2>Trial Outcomes</h2>
    <table>
      <thead>
        <tr><th>Trial</th><th>Verdict</th><th>Accepted</th><th>Conflicts</th><th>Start Skew</th><th>Reason</th></tr>
      </thead>
      <tbody>
        ${trialRows}
      </tbody>
    </table>
  </div>
</body>
</html>
`;
}
