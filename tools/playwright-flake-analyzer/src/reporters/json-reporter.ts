import type { AnalysisReport } from '../domain/types.js';
import { escapeWorkflowCommandsInJson } from './workflow-commands.js';

export function renderJsonReport(report: AnalysisReport): string {
  return `${escapeWorkflowCommandsInJson(JSON.stringify(report, null, 2))}\n`;
}
