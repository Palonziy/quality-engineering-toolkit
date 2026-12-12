import { applyPathPrefix } from '../analyzer/path-prefix.js';
import type { AnalysisReport, AnalyzedTestCase } from '../domain/types.js';
import { formatDuration } from './format-helpers.js';

/** GitHub shows at most 10 error and 10 warning annotations per workflow step. */
export const GITHUB_ANNOTATIONS_PER_LEVEL = 10;

export interface GithubAnnotationsOptions {
  /** Lowers the per-level limit below GitHub's 10; `0` or a larger value keeps 10. */
  maxDisplay?: number;
  /**
   * Repository-relative directory that test files are relative to. Defaults to
   * `report.input.pathPrefix`.
   */
  pathPrefix?: string | null;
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
  const requested = options.maxDisplay ?? 0;
  const perLevel =
    requested > 0
      ? Math.min(requested, GITHUB_ANNOTATIONS_PER_LEVEL)
      : GITHUB_ANNOTATIONS_PER_LEVEL;
  const prefix = options.pathPrefix !== undefined ? options.pathPrefix : report.input.pathPrefix;

  const location = (test: AnalyzedTestCase): string => {
    const fileProp = `file=${escapeProperty(applyPathPrefix(prefix, test.file))}`;
    const lineProp = test.line > 0 ? `,line=${String(test.line)}` : '';
    return `${fileProp}${lineProp}`;
  };

  // Most important first within each level: a failed quality gate, then persistent failures.
  const errors: string[] = [];
  if (report.qualityGate.configured && !report.qualityGate.passed) {
    for (const check of report.qualityGate.checks) {
      if (!check.passed) {
        errors.push(
          `::error title=${escapeProperty(`Quality gate failed (${check.rule})`)}::${escapeData(check.message)}`,
        );
      }
    }
  }
  for (const test of report.failedTests) {
    const label = test.subStatus === 'unexpected_pass' ? 'Unexpected pass' : 'Persistent failure';
    const titleProp = `,title=${escapeProperty(`${label} (${test.projectName})`)}`;
    const errPart = test.primaryErrorSummary ? ` — ${test.primaryErrorSummary}` : '';
    const msg = `${test.fullTitle} [${String(test.attemptCount)} attempts]${errPart}`;
    errors.push(`::error ${location(test)}${titleProp}::${escapeData(msg)}`);
  }

  const warnings: string[] = [];
  for (const test of report.flakyTests) {
    const titleProp = `,title=${escapeProperty(`Flaky test (${test.projectName})`)}`;
    const seq = test.attempts.map((a) => a.status).join(' -> ');
    const errPart = test.primaryErrorSummary ? ` — ${test.primaryErrorSummary}` : '';
    const msg = `${test.fullTitle} [${seq}, ${formatDuration(test.totalDurationMs)}]${errPart}`;
    warnings.push(`::warning ${location(test)}${titleProp}::${escapeData(msg)}`);
  }
  for (const test of report.interruptedTests) {
    const titleProp = `,title=${escapeProperty(`Interrupted test (${test.projectName})`)}`;
    warnings.push(
      `::warning ${location(test)}${titleProp}::${escapeData(`${test.fullTitle} [${test.subStatus}]`)}`,
    );
  }

  const lines = [...warnings.slice(0, perLevel), ...errors.slice(0, perLevel)];
  const omittedWarnings = Math.max(0, warnings.length - perLevel);
  const omittedErrors = Math.max(0, errors.length - perLevel);

  if (omittedWarnings > 0 || omittedErrors > 0) {
    lines.push(
      `::notice title=${escapeProperty('Playwright annotations truncated')}::${escapeData(
        `Showing ${String(Math.min(errors.length, perLevel))} of ${String(errors.length)} error and ${String(Math.min(warnings.length, perLevel))} of ${String(warnings.length)} warning annotations (limit ${String(perLevel)} per level). See the step summary or the JSON report for the full list.`,
      )}`,
    );
  }

  if (lines.length === 0) {
    lines.push(
      `::notice title=${escapeProperty('Playwright Reliability Summary')}::${escapeData(`Executed ${String(report.metrics.executedLogicalTests)} tests: ${String(report.metrics.passedTests)} passed, ${String(report.metrics.flakyTests)} flaky (${report.metrics.flakyRatePercent.toFixed(2)}%), ${String(report.metrics.failedTests)} failed.`)}`,
    );
  }

  return `${lines.join('\n')}\n`;
}
