import type { AnalysisReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY, formatDuration, sliceForDisplay } from './format-helpers.js';

export interface GithubAnnotationsOptions {
  maxDisplay?: number;
}

function escapeData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function renderGithubAnnotations(
  report: AnalysisReport,
  options: GithubAnnotationsOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const lines: string[] = [];

  const flakySlice = sliceForDisplay(report.flakyTests, maxDisplay);
  for (const test of flakySlice.visible) {
    const fileProp = `file=${escapeProperty(test.file)}`;
    const lineProp = test.line > 0 ? `,line=${String(test.line)}` : '';
    const titleProp = `,title=${escapeProperty(`Flaky test (${test.projectName})`)}`;
    const seq = test.attempts.map((a) => a.status).join(' -> ');
    const errPart = test.primaryErrorSummary ? ` — ${test.primaryErrorSummary}` : '';
    const msg = `${test.fullTitle} [${seq}, ${formatDuration(test.totalDurationMs)}]${errPart}`;
    lines.push(`::warning ${fileProp}${lineProp}${titleProp}::${escapeData(msg)}`);
  }

  const failedSlice = sliceForDisplay(report.failedTests, maxDisplay);
  for (const test of failedSlice.visible) {
    const fileProp = `file=${escapeProperty(test.file)}`;
    const lineProp = test.line > 0 ? `,line=${String(test.line)}` : '';
    const label = test.subStatus === 'unexpected_pass' ? 'Unexpected pass' : 'Persistent failure';
    const titleProp = `,title=${escapeProperty(`${label} (${test.projectName})`)}`;
    const errPart = test.primaryErrorSummary ? ` — ${test.primaryErrorSummary}` : '';
    const msg = `${test.fullTitle} [${String(test.attemptCount)} attempts]${errPart}`;
    lines.push(`::error ${fileProp}${lineProp}${titleProp}::${escapeData(msg)}`);
  }

  const interruptedSlice = sliceForDisplay(report.interruptedTests, maxDisplay);
  for (const test of interruptedSlice.visible) {
    const fileProp = `file=${escapeProperty(test.file)}`;
    const lineProp = test.line > 0 ? `,line=${String(test.line)}` : '';
    const titleProp = `,title=${escapeProperty(`Interrupted test (${test.projectName})`)}`;
    lines.push(
      `::warning ${fileProp}${lineProp}${titleProp}::${escapeData(`${test.fullTitle} [${test.subStatus}]`)}`,
    );
  }

  if (report.qualityGate.configured && !report.qualityGate.passed) {
    for (const check of report.qualityGate.checks) {
      if (!check.passed) {
        lines.push(
          `::error title=${escapeProperty(`Quality gate failed (${check.rule})`)}::${escapeData(check.message)}`,
        );
      }
    }
  }

  if (lines.length === 0) {
    lines.push(
      `::notice title=${escapeProperty('Playwright Reliability Summary')}::${escapeData(`Executed ${String(report.metrics.executedLogicalTests)} tests: ${String(report.metrics.passedTests)} passed, ${String(report.metrics.flakyTests)} flaky (${report.metrics.flakyRatePercent.toFixed(2)}%), ${String(report.metrics.failedTests)} failed.`)}`,
    );
  }

  return `${lines.join('\n')}\n`;
}
