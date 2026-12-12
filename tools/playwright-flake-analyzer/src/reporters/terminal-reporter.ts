import type { AnalysisReport, AnalyzedTestCase } from '../domain/types.js';
import {
  DEFAULT_MAX_DISPLAY,
  formatDuration,
  formatLocationPath,
  formatTestLocation,
  sliceForDisplay,
} from './format-helpers.js';
import { neutralizeWorkflowCommandLine } from './workflow-commands.js';

export interface TerminalRenderOptions {
  useColor?: boolean;
  quiet?: boolean;
  maxDisplay?: number;
}

interface ColorPalette {
  bold: (s: string) => string;
  dim: (s: string) => string;
  green: (s: string) => string;
  yellow: (s: string) => string;
  red: (s: string) => string;
  cyan: (s: string) => string;
}

function createPalette(useColor: boolean): ColorPalette {
  if (!useColor) {
    const identity = (s: string): string => s;
    return {
      bold: identity,
      dim: identity,
      green: identity,
      yellow: identity,
      red: identity,
      cyan: identity,
    };
  }
  const wrap =
    (code: string) =>
    (s: string): string =>
      `\x1b[${code}m${s}\x1b[0m`;
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    green: wrap('32'),
    yellow: wrap('33'),
    red: wrap('31'),
    cyan: wrap('36'),
  };
}

function formatAttemptSequence(test: AnalyzedTestCase): string {
  if (test.attempts.length === 0) {
    return 'no attempts';
  }
  return test.attempts.map((a) => a.status).join(' -> ');
}

function padRow(label: string, value: string, width = 28): string {
  return `${label.padEnd(width, ' ')}${value}`;
}

export function renderTerminalReport(
  report: AnalysisReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];
  const divider = '------------------------------------------------------------';

  if (!options.quiet) {
    lines.push(palette.bold('PLAYWRIGHT FLAKE ANALYZER'));
    lines.push(palette.dim(`Report: ${report.input.fileName} (schema v${report.schemaVersion})`));
    if (report.input.playwrightProjects.length > 0) {
      lines.push(palette.dim(`Projects: ${report.input.playwrightProjects.join(', ')}`));
    }
    lines.push('');
  }

  lines.push(palette.bold('Execution Summary'));
  lines.push(divider);
  lines.push(padRow('Total logical tests:', String(metrics.totalLogicalTests)));
  lines.push(padRow('Executed tests:', String(metrics.executedLogicalTests)));
  lines.push(padRow('Passed:', palette.green(String(metrics.passedTests))));
  lines.push(
    padRow('Flaky:', metrics.flakyTests > 0 ? palette.yellow(String(metrics.flakyTests)) : '0'),
  );
  lines.push(
    padRow('Failed:', metrics.failedTests > 0 ? palette.red(String(metrics.failedTests)) : '0'),
  );
  if (metrics.expectedFailureTests > 0) {
    lines.push(padRow('Expected failures:', String(metrics.expectedFailureTests)));
  }
  lines.push(padRow('Skipped:', String(metrics.skippedTests)));
  if (metrics.interruptedTests > 0) {
    lines.push(padRow('Interrupted:', palette.red(String(metrics.interruptedTests))));
  }
  if (metrics.inconclusiveTests > 0) {
    lines.push(padRow('Inconclusive:', palette.yellow(String(metrics.inconclusiveTests))));
  }
  lines.push('');

  lines.push(palette.bold('Reliability Metrics'));
  lines.push(divider);
  lines.push(padRow('Flaky rate:', `${metrics.flakyRatePercent.toFixed(2)}%`));
  lines.push(padRow('Failure rate:', `${metrics.failureRatePercent.toFixed(2)}%`));
  lines.push(padRow('Pass rate:', `${metrics.passRatePercent.toFixed(2)}%`));
  lines.push(padRow('Total attempts:', String(metrics.totalAttempts)));
  lines.push(padRow('Total retries:', String(metrics.totalRetries)));
  lines.push(padRow('Avg test duration:', formatDuration(metrics.averageTestDurationMs)));
  lines.push(padRow('Executed test time:', formatDuration(metrics.executedDurationMs)));
  if (metrics.wastedRetryDurationMs > 0) {
    lines.push(padRow('Wasted retry time:', formatDuration(metrics.wastedRetryDurationMs)));
  }
  lines.push('');

  if (report.baseline) {
    lines.push(palette.bold('Baseline Comparison'));
    lines.push(divider);
    lines.push(padRow('Baseline source:', report.baseline.baselineSource));
    lines.push(
      padRow(
        'New flaky tests:',
        report.baseline.newFlakyCount > 0
          ? palette.yellow(String(report.baseline.newFlakyCount))
          : palette.green('0'),
      ),
    );
    lines.push(padRow('Known / baselined:', String(report.baseline.knownFlakyCount)));
    lines.push(
      padRow('Resolved flakes:', palette.green(String(report.baseline.resolvedFlakyCount))),
    );
    lines.push(padRow('New failed tests:', String(report.baseline.newFailedCount)));
    lines.push('');
  }

  if (report.history) {
    lines.push(palette.bold('Historical Flake Trends'));
    lines.push(divider);
    lines.push(padRow('History file:', report.history.historySource));
    lines.push(padRow('Recorded runs:', String(report.history.totalRunsRecorded)));
    if (report.history.topChronicFlakyTests.length > 0) {
      report.history.topChronicFlakyTests.slice(0, 5).forEach((entry, idx) => {
        lines.push(
          `  ${String(idx + 1)}. [${String(entry.flakyRuns)}/${String(entry.runs)} runs = ${entry.flakyRateAcrossRunsPercent.toFixed(1)}%] ${entry.fullTitle} (${entry.projectName})`,
        );
      });
    } else {
      lines.push('  No chronic flaky tests recorded across history.');
    }
    lines.push('');
  }

  const newFlakySet = new Set(report.baseline?.newFlakyTestKeys ?? []);
  const knownFlakySet = new Set(report.baseline?.knownFlakyTestKeys ?? []);

  if (report.flakyTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.flakyTests, maxDisplay);
    lines.push(palette.yellow(palette.bold('Flaky Tests')));
    lines.push(divider);
    visible.forEach((test, index) => {
      const badge = newFlakySet.has(test.testKey)
        ? ' [NEW]'
        : knownFlakySet.has(test.testKey)
          ? ' [KNOWN]'
          : '';
      lines.push(`${String(index + 1)}. ${formatTestLocation(test)}${badge}`);
      lines.push(`   Test:     ${test.fullTitle}`);
      lines.push(
        `   Attempts: ${String(test.attemptCount)} (${formatAttemptSequence(test)}) | Duration: ${formatDuration(test.totalDurationMs)}`,
      );
      if (test.primaryErrorSummary) {
        lines.push(`   Error:    ${test.primaryErrorSummary}`);
      }
    });
    if (omittedCount > 0) {
      lines.push(
        palette.dim(
          `... and ${String(omittedCount)} more flaky test(s). Use --max-display 0 or --format json to inspect all.`,
        ),
      );
    }
    lines.push('');
  }

  if (report.failedTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.failedTests, maxDisplay);
    lines.push(palette.red(palette.bold('Persistent Failures')));
    lines.push(divider);
    visible.forEach((test, index) => {
      const label = test.subStatus === 'unexpected_pass' ? 'FAILED (unexpected pass)' : 'FAILED';
      lines.push(`${String(index + 1)}. ${formatTestLocation(test)}`);
      lines.push(`   Test:     ${test.fullTitle}`);
      lines.push(
        `   Outcome:  ${label} | Attempts: ${String(test.attemptCount)} (${formatAttemptSequence(test)})`,
      );
      if (test.primaryErrorSummary) {
        lines.push(`   Error:    ${test.primaryErrorSummary}`);
      }
    });
    if (omittedCount > 0) {
      lines.push(
        palette.dim(
          `... and ${String(omittedCount)} more failed test(s). Use --max-display 0 or --format json to inspect all.`,
        ),
      );
    }
    lines.push('');
  }

  if (report.errorGroups.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.errorGroups, maxDisplay);
    lines.push(palette.bold('Top Error Signatures'));
    lines.push(divider);
    visible.forEach((group, index) => {
      lines.push(
        `${String(index + 1)}. [${String(group.count)}x | flaky:${String(group.flakyCount)} failed:${String(group.failedCount)}] (${group.projects.join(', ')})`,
      );
      lines.push(`   Signature: ${group.signature}`);
    });
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more error signature(s).`));
    }
    lines.push('');
  }

  if (report.interruptedTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.interruptedTests, maxDisplay);
    lines.push(palette.red(palette.bold('Interrupted / Unexecuted Tests')));
    lines.push(divider);
    visible.forEach((test, index) => {
      lines.push(`${String(index + 1)}. ${formatTestLocation(test)}`);
      lines.push(`   Test:     ${test.fullTitle} [${test.subStatus}]`);
    });
    if (omittedCount > 0) {
      lines.push(
        palette.dim(
          `... and ${String(omittedCount)} more interrupted test(s). Use --max-display 0 or --format json to inspect all.`,
        ),
      );
    }
    lines.push('');
  }

  if (report.inconclusiveTests.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.inconclusiveTests, maxDisplay);
    lines.push(palette.yellow(palette.bold('Inconclusive Tests')));
    lines.push(divider);
    visible.forEach((test, index) => {
      lines.push(`${String(index + 1)}. ${formatTestLocation(test)}`);
      lines.push(`   Test:     ${test.fullTitle}`);
      if (test.diagnosticNote) {
        lines.push(`   Note:     ${test.diagnosticNote}`);
      }
    });
    if (omittedCount > 0) {
      lines.push(
        palette.dim(
          `... and ${String(omittedCount)} more inconclusive test(s). Use --max-display 0 or --format json to inspect all.`,
        ),
      );
    }
    lines.push('');
  }

  if (report.slowestTests.length > 0) {
    lines.push(palette.cyan(palette.bold('Slowest Tests')));
    lines.push(divider);
    report.slowestTests.forEach((entry, index) => {
      const thresholdFlag = entry.exceedsSlowThreshold ? ' [SLOW]' : '';
      const loc = formatLocationPath(entry.file, entry.line);
      lines.push(
        `${String(index + 1)}. ${formatDuration(entry.totalDurationMs).padEnd(9)} ${entry.fullTitle} (${entry.projectName}) — ${loc}${thresholdFlag}`,
      );
    });
    lines.push('');
  }

  if (report.input.globalErrors.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.input.globalErrors, maxDisplay);
    lines.push(palette.red(palette.bold('Global Errors')));
    lines.push(divider);
    visible.forEach((err, index) => {
      lines.push(`${String(index + 1)}. ${err}`);
    });
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more global error(s).`));
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push(palette.yellow(palette.bold('Warnings')));
    lines.push(divider);
    for (const warning of report.warnings) {
      lines.push(`- ${warning}`);
    }
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push(palette.bold('Quality Gate'));
    lines.push(divider);
    for (const check of report.qualityGate.checks) {
      const badge = check.passed ? palette.green('PASS') : palette.red('FAIL');
      lines.push(`[${badge}] ${check.message}`);
    }
    lines.push('');
  }

  if (!options.quiet) {
    lines.push(divider);
    if (report.qualityGate.configured && !report.qualityGate.passed) {
      lines.push(palette.red('Analysis completed. Quality gate FAILED.'));
    } else {
      lines.push(palette.green('Analysis completed.'));
    }
  }

  return `${lines.map(neutralizeWorkflowCommandLine).join('\n')}\n`;
}
