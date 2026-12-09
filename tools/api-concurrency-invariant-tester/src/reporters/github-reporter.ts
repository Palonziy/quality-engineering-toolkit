import type { RaceReport, SuiteRaceReport } from '../domain/types.js';
import { escapeGitHubData, escapeGitHubProperty } from './format-helpers.js';

export function formatRaceGitHubAnnotations(report: RaceReport): string {
  const lines: string[] = [];
  const safeScenarioId = escapeGitHubProperty(report.scenario.id);

  for (const trial of report.trials) {
    if (trial.trialVerdict === 'invariant_violated') {
      const title = escapeGitHubProperty(`RaceGuard Invariant Violation (${safeScenarioId})`);
      const msg = escapeGitHubData(
        `${trial.trialId}: ${trial.verdictReason ?? 'Invariant violated'}`,
      );
      lines.push(`::error title=${title}::${msg}`);
    } else if (trial.trialVerdict !== 'passed') {
      const title = escapeGitHubProperty(
        `RaceGuard Trial ${trial.trialVerdict} (${safeScenarioId})`,
      );
      const msg = escapeGitHubData(
        `${trial.trialId}: ${trial.verdictReason ?? trial.trialVerdict}`,
      );
      lines.push(`::warning title=${title}::${msg}`);
    }
  }

  if (!report.qualityGate.passed) {
    const failed = report.qualityGate.checks.filter((c) => !c.passed).map((c) => c.message);
    const title = escapeGitHubProperty(`RaceGuard Quality Gate Failed (${safeScenarioId})`);
    const msg = escapeGitHubData(failed.join('; '));
    lines.push(`::error title=${title}::${msg}`);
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
