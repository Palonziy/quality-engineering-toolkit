import type { AuthzRegressionReport } from '../domain/types.js';

export function renderJsonReport(report: AuthzRegressionReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
