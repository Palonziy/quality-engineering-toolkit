import type { PacingComparisonReport, RateLimitAnalysisReport } from '../domain/types.js';

export function renderJsonReport(report: RateLimitAnalysisReport | PacingComparisonReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
