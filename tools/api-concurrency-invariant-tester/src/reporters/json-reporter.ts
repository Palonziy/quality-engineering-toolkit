import type { ComparisonReport, RaceReport, SuiteRaceReport } from '../domain/types.js';

export function formatRaceJsonReport(report: RaceReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatComparisonJsonReport(report: ComparisonReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatSuiteJsonReport(report: SuiteRaceReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
