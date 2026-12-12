import type { AnalysisReport, AnalyzedTestCase } from '../domain/types.js';
import {
  DEFAULT_MAX_DISPLAY,
  formatDuration,
  formatLocationPath,
  sliceForDisplay,
} from './format-helpers.js';

export interface MarkdownRenderOptions {
  maxDisplay?: number;
}

const ZERO_WIDTH_SPACE = '&#8203;';

const MD_ENTITY_REPLACEMENTS: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  // A zero-width space after the trigger character stops GitHub from turning the text into a
  // user/team mention (which notifies people) or an issue/PR reference (which adds a
  // cross-reference to that issue). Backslash escapes do not prevent either.
  '@': `@${ZERO_WIDTH_SPACE}`,
  '#': `#${ZERO_WIDTH_SPACE}`,
};

/**
 * Escapes untrusted single-line text for use inside GitHub Flavored Markdown (a table cell or
 * a list item) so it renders as literal text: no HTML, emphasis, code spans, links, images,
 * table cell breaks, mentions, issue references or auto-linked URLs.
 */
export function escapeMdText(value: string): string {
  const escaped = value
    .replace(/\r?\n|\r/g, ' ')
    .replace(/[&<>@#]/g, (char) => MD_ENTITY_REPLACEMENTS[char] ?? char)
    .replace(/[\\`*_[\]|~$]/g, '\\$&')
    .replace(/:\/\//g, `:${ZERO_WIDTH_SPACE}//`)
    .replace(/www\./gi, (match) => `${match.slice(0, 3)}${ZERO_WIDTH_SPACE}.`);
  // Text is placed right after a list marker or a cell delimiter; keep a leading list marker
  // from opening a nested list.
  return escaped.replace(/^(?:[-+]|\d{1,9}(?=[.)]))/, (marker) =>
    /^\d/.test(marker) ? `${marker}\\` : `\\${marker}`,
  );
}

export interface InlineCodeOptions {
  /** Inside a table row a literal pipe ends the cell even within a code span. */
  tableCell?: boolean;
}

/**
 * Wraps untrusted text in a code span whose delimiter is one backtick longer than the longest
 * backtick run in the content, so the content can never close the span.
 */
export function formatInlineCode(value: string, options: InlineCodeOptions = {}): string {
  const singleLine = value.replace(/\r?\n|\r/g, ' ');
  if (singleLine.includes('##[')) {
    // A code span cannot escape anything, and "##[" would be read as a workflow command when
    // the Markdown is printed in a GitHub Actions log.
    return escapeMdText(singleLine);
  }
  const content = options.tableCell ? singleLine.replace(/\|/g, '\\|') : singleLine;
  let longestRun = 0;
  for (const run of content.match(/`+/g) ?? []) {
    longestRun = Math.max(longestRun, run.length);
  }
  const fence = '`'.repeat(longestRun + 1);
  // A span may not start or end with a backtick (it would merge with the delimiter) and may
  // not be empty; CommonMark strips one space of padding from each side.
  const needsPadding =
    content.trim().length === 0 || content.startsWith('`') || content.endsWith('`');
  return needsPadding ? `${fence} ${content} ${fence}` : `${fence}${content}${fence}`;
}

function formatCellCode(value: string): string {
  return formatInlineCode(value, { tableCell: true });
}

function formatLocationCell(test: AnalyzedTestCase): string {
  return formatCellCode(formatLocationPath(test.file, test.line, test.repeatIndex));
}

export function renderMarkdownReport(
  report: AnalysisReport,
  options: MarkdownRenderOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];

  lines.push('# Playwright Reliability & Flake Analysis');
  lines.push('');
  const projectsLabel =
    report.input.playwrightProjects.length > 0
      ? report.input.playwrightProjects.map((p) => formatInlineCode(p)).join(', ')
      : '_none_';
  lines.push(
    `**Report:** ${formatInlineCode(report.input.fileName)} | **Schema:** \`v${report.schemaVersion}\` | **Projects:** ${projectsLabel}`,
  );
  lines.push('');

  lines.push('## Execution Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Total logical tests | ${String(metrics.totalLogicalTests)} |`);
  lines.push(`| Executed logical tests | ${String(metrics.executedLogicalTests)} |`);
  lines.push(`| Passed | ${String(metrics.passedTests)} |`);
  lines.push(`| Flaky | ${String(metrics.flakyTests)} |`);
  lines.push(`| Failed | ${String(metrics.failedTests)} |`);
  lines.push(`| Expected failures | ${String(metrics.expectedFailureTests)} |`);
  lines.push(`| Skipped | ${String(metrics.skippedTests)} |`);
  lines.push(`| Interrupted | ${String(metrics.interruptedTests)} |`);
  lines.push(`| Inconclusive | ${String(metrics.inconclusiveTests)} |`);
  lines.push('');

  lines.push('## Reliability Metrics');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Flaky rate (of executed) | ${metrics.flakyRatePercent.toFixed(2)}% |`);
  lines.push(`| Failure rate (of executed) | ${metrics.failureRatePercent.toFixed(2)}% |`);
  lines.push(`| Pass rate (of executed) | ${metrics.passRatePercent.toFixed(2)}% |`);
  lines.push(`| Total execution attempts | ${String(metrics.totalAttempts)} |`);
  lines.push(`| Total retries | ${String(metrics.totalRetries)} |`);
  lines.push(`| Average test duration | ${formatDuration(metrics.averageTestDurationMs)} |`);
  lines.push(`| Executed test time | ${formatDuration(metrics.executedDurationMs)} |`);
  if (metrics.wastedRetryDurationMs > 0) {
    lines.push(`| Wasted retry time | ${formatDuration(metrics.wastedRetryDurationMs)} |`);
  }
  lines.push('');

  if (report.baseline) {
    lines.push('## Baseline Comparison');
    lines.push('');
    lines.push(`Baseline source: ${formatInlineCode(report.baseline.baselineSource)}`);
    lines.push('');
    lines.push('| Metric | Count |');
    lines.push('| --- | ---: |');
    lines.push(`| New flaky tests | ${String(report.baseline.newFlakyCount)} |`);
    lines.push(`| Known / baselined flaky tests | ${String(report.baseline.knownFlakyCount)} |`);
    lines.push(`| Resolved flaky tests | ${String(report.baseline.resolvedFlakyCount)} |`);
    lines.push(`| New failed tests | ${String(report.baseline.newFailedCount)} |`);
    lines.push('');
  }

  if (report.history) {
    lines.push('## Chronic Flaky Tests (History)');
    lines.push('');
    lines.push(
      `History ledger: ${formatInlineCode(report.history.historySource)} (${String(report.history.totalRunsRecorded)} recorded run(s))`,
    );
    lines.push('');
    if (report.history.topChronicFlakyTests.length > 0) {
      lines.push('| Test | Project | Flaky Runs | Total Runs | Flake Frequency | Last Outcome |');
      lines.push('| --- | --- | ---: | ---: | ---: | --- |');
      for (const item of report.history.topChronicFlakyTests) {
        lines.push(
          `| ${escapeMdText(item.fullTitle)} | ${escapeMdText(item.projectName)} | ${String(item.flakyRuns)} | ${String(item.runs)} | ${item.flakyRateAcrossRunsPercent.toFixed(1)}% | ${formatCellCode(item.lastOutcome)} |`,
        );
      }
      lines.push('');
    }
  }

  const newFlakySet = new Set(report.baseline?.newFlakyTestKeys ?? []);
  const knownFlakySet = new Set(report.baseline?.knownFlakyTestKeys ?? []);

  if (report.flakyTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.flakyTests, maxDisplay);
    lines.push('## Flaky Tests');
    lines.push('');
    lines.push('| Test | Project | Location | Attempts | Sequence | Duration | Error Summary |');
    lines.push('| --- | --- | --- | ---: | --- | ---: | --- |');
    for (const test of visible) {
      const seq = test.attempts.map((a) => a.status).join(' -> ');
      const tag = newFlakySet.has(test.testKey)
        ? ' `[NEW]`'
        : knownFlakySet.has(test.testKey)
          ? ' `[KNOWN]`'
          : '';
      lines.push(
        `| ${escapeMdText(test.fullTitle)}${tag} | ${escapeMdText(test.projectName)} | ${formatLocationCell(test)} | ${String(test.attemptCount)} | ${escapeMdText(seq)} | ${formatDuration(test.totalDurationMs)} | ${escapeMdText(test.primaryErrorSummary ?? '-')} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.flakyTests.length)} flaky tests. Use \`--max-display 0\` or \`--format json\` to inspect all._`,
      );
    }
    lines.push('');
  }

  if (report.failedTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.failedTests, maxDisplay);
    lines.push('## Persistent Failures');
    lines.push('');
    lines.push('| Test | Project | Location | Sub-Status | Attempts | Error Summary |');
    lines.push('| --- | --- | --- | --- | ---: | --- |');
    for (const test of visible) {
      lines.push(
        `| ${escapeMdText(test.fullTitle)} | ${escapeMdText(test.projectName)} | ${formatLocationCell(test)} | ${formatCellCode(test.subStatus)} | ${String(test.attemptCount)} | ${escapeMdText(test.primaryErrorSummary ?? '-')} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.failedTests.length)} failed tests. Use \`--max-display 0\` or \`--format json\` to inspect all._`,
      );
    }
    lines.push('');
  }

  if (report.errorGroups.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.errorGroups, maxDisplay);
    lines.push('## Top Error Signatures');
    lines.push('');
    lines.push('| Signature | Occurrences | Flaky | Failed | Projects |');
    lines.push('| --- | ---: | ---: | ---: | --- |');
    for (const group of visible) {
      lines.push(
        `| ${escapeMdText(group.signature)} | ${String(group.count)} | ${String(group.flakyCount)} | ${String(group.failedCount)} | ${escapeMdText(group.projects.join(', '))} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.errorGroups.length)} error signatures._`,
      );
    }
    lines.push('');
  }

  if (report.interruptedTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.interruptedTests, maxDisplay);
    lines.push('## Interrupted / Unexecuted Tests');
    lines.push('');
    lines.push('| Test | Project | Location | Reason |');
    lines.push('| --- | --- | --- | --- |');
    for (const test of visible) {
      lines.push(
        `| ${escapeMdText(test.fullTitle)} | ${escapeMdText(test.projectName)} | ${formatLocationCell(test)} | ${formatCellCode(test.subStatus)} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.interruptedTests.length)} interrupted tests. Use \`--max-display 0\` or \`--format json\` to inspect all._`,
      );
    }
    lines.push('');
  }

  if (report.inconclusiveTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.inconclusiveTests, maxDisplay);
    lines.push('## Inconclusive Tests');
    lines.push('');
    lines.push('| Test | Project | Location | Note |');
    lines.push('| --- | --- | --- | --- |');
    for (const test of visible) {
      lines.push(
        `| ${escapeMdText(test.fullTitle)} | ${escapeMdText(test.projectName)} | ${formatLocationCell(test)} | ${escapeMdText(test.diagnosticNote ?? '-')} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.inconclusiveTests.length)} inconclusive tests._`,
      );
    }
    lines.push('');
  }

  if (report.slowestTests.length > 0) {
    lines.push('## Slowest Tests');
    lines.push('');
    lines.push('| Rank | Test | Project | Location | Outcome | Attempts | Total Duration |');
    lines.push('| ---: | --- | --- | --- | --- | ---: | ---: |');
    report.slowestTests.forEach((entry, index) => {
      const slowFlag = entry.exceedsSlowThreshold ? ' `[SLOW]`' : '';
      lines.push(
        `| ${String(index + 1)} | ${escapeMdText(entry.fullTitle)} | ${escapeMdText(entry.projectName)} | ${formatCellCode(formatLocationPath(entry.file, entry.line))} | ${formatCellCode(entry.outcome)} | ${String(entry.attemptCount)} | ${formatDuration(entry.totalDurationMs)}${slowFlag} |`,
      );
    });
    lines.push('');
  }

  if (report.input.globalErrors.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.input.globalErrors, maxDisplay);
    lines.push('## Global Errors');
    lines.push('');
    for (const err of visible) {
      lines.push(`- ${escapeMdText(err)}`);
    }
    if (omittedCount > 0) {
      lines.push(`- _...and ${String(omittedCount)} more global error(s)._`);
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push('## Warnings');
    lines.push('');
    for (const warning of report.warnings) {
      lines.push(`- ${escapeMdText(warning)}`);
    }
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push('## Quality Gate');
    lines.push('');
    lines.push(`Overall status: **${report.qualityGate.passed ? 'PASSED' : 'FAILED'}**`);
    lines.push('');
    lines.push('| Rule | Status | Actual | Threshold | Details |');
    lines.push('| --- | --- | ---: | ---: | --- |');
    for (const check of report.qualityGate.checks) {
      lines.push(
        `| ${formatCellCode(check.rule)} | ${check.passed ? 'PASS' : 'FAIL'} | ${String(check.actual)} | ${String(check.threshold)} | ${escapeMdText(check.message)} |`,
      );
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}
