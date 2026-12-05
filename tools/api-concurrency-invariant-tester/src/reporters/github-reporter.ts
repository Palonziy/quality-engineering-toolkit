import type { RaceReport, SuiteRaceReport } from '../domain/types.js';

export function formatRaceGitHubAnnotations(report: RaceReport): string {
  const lines: string[] = [];
  for (const trial of report.trials) {
    if (trial.trialVerdict === 'invariant_violated') {
      lines.push(
        `::error title=RaceGuard Invariant Violation (${report.scenario.id})::${trial.trialId}: ${trial.verdictReason ?? 'Invariant violated'}`,
      );
    } else if (trial.trialVerdict !== 'passed') {
      lines.push(
        `::warning title=RaceGuard Trial ${trial.trialVerdict} (${report.scenario.id})::${trial.trialId}: ${trial.verdictReason ?? trial.trialVerdict}`,
      );
    }
  }
  if (!report.qualityGate.passed) {
    const failed = report.qualityGate.checks.filter((c) => !c.passed).map((c) => c.message);
    lines.push(
      `::error title=RaceGuard Quality Gate Failed (${report.scenario.id})::${failed.join('; ')}`,
    );
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

export function formatSuiteGitHubAnnotations(report: SuiteRaceReport): string {
  const lines: string[] = [];
  for (const entry of report.scenarios) {
    const sub = formatRaceGitHubAnnotations(entry.report).trim();
    if (sub.length > 0) {
      lines.push(sub);
    }
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}
