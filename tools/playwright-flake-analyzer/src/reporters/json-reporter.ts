import type { AnalysisReport } from '../domain/types.js';

export function renderJsonReport(report: AnalysisReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
