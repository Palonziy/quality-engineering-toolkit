import type { ComparisonReport, ConsistencyReport } from '../domain/types.js';

export function renderConsistencyJsonReport(report: ConsistencyReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function renderComparisonJsonReport(report: ComparisonReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
