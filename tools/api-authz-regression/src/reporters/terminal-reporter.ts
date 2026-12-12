import type { AuthzRegressionReport, ResolvedTestCase } from '../domain/types.js';
import { sanitizeDisplayText } from '../security/redaction.js';
import { DEFAULT_MAX_DISPLAY, sliceForDisplay } from './format-helpers.js';

export interface TerminalRenderOptions {
  useColor?: boolean;
  quiet?: boolean;
  maxDisplay?: number;
}

interface Palette {
  bold: (s: string) => string;
  dim: (s: string) => string;
  green: (s: string) => string;
  yellow: (s: string) => string;
  red: (s: string) => string;
  cyan: (s: string) => string;
}

function createPalette(useColor: boolean): Palette {
  if (!useColor) {
    const id = (s: string): string => s;
    return { bold: id, dim: id, green: id, yellow: id, red: id, cyan: id };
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

/** Every policy- or server-derived string is stripped of control/escape bytes before printing. */
const t = (value: string): string => sanitizeDisplayText(value);

function row(label: string, val: string, width = 32): string {
  return `${label.padEnd(width, ' ')}${val}`;
}

export function renderTerminalReport(
  report: AuthzRegressionReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];
  const div = '------------------------------------------------------------';

  if (!options.quiet) {
    lines.push(palette.bold('API AUTHORIZATION REGRESSION TESTER'));
    lines.push(
      palette.dim(
        `Target: ${t(report.target.baseUrl)} (${report.target.environment}) | Schema v${report.schemaVersion}`,
      ),
    );
    lines.push('');
  }

  lines.push(palette.bold('Execution Summary'));
  lines.push(div);
  lines.push(
    row(
      'Planned / Executed cases:',
      `${String(metrics.plannedCases)} / ${String(metrics.executedCases)}`,
    ),
  );
  lines.push(row('Passed cases:', palette.green(String(metrics.passedCases))));
  lines.push(
    row(
      'Authorization failures:',
      metrics.failedCases > 0 ? palette.red(String(metrics.failedCases)) : palette.green('0'),
    ),
  );
  lines.push(
    row(
      'Execution / safety errors:',
      metrics.errorCases > 0 ? palette.yellow(String(metrics.errorCases)) : '0',
    ),
  );
  lines.push(row('Pass rate:', `${metrics.passRatePercent.toFixed(2)}%`));
  if (metrics.failedCases > 0) {
    lines.push(
      row(
        'Failure breakdown:',
        `BOLA=${String(metrics.bolaFailures)}, BFLA=${String(metrics.bflaFailures)}, CrossTenant=${String(metrics.crossTenantFailures)}, AuthN=${String(metrics.authnFailures)}, Assertion=${String(metrics.assertionFailures)}`,
      ),
    );
  }
  if (metrics.openApiOperationsTotal !== null) {
    lines.push(
      row(
        'OpenAPI policy coverage:',
        `${String(metrics.openApiOperationsCovered ?? 0)}/${String(metrics.openApiOperationsTotal)} (${(metrics.openApiCoveragePercent ?? 0).toFixed(2)}%) | depth (allow+deny): ${String(metrics.openApiDepthCoveredOperations ?? 0)}/${String(metrics.openApiOperationsTotal)} (${(metrics.openApiDepthCoveragePercent ?? 0).toFixed(2)}%)`,
      ),
    );
  }
  lines.push(row('Duration:', `${String(metrics.durationMs)} ms`));
  lines.push('');

  const nonPassing = report.results.filter((r) => r.verdict !== 'pass');
  if (nonPassing.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(nonPassing, maxDisplay);
    lines.push(palette.red(palette.bold('Regressions & Runtime Errors')));
    lines.push(div);
    for (const r of visible) {
      const badge =
        r.verdict === 'fail'
          ? palette.red(r.failureType ?? 'FAIL')
          : palette.yellow(r.failureType ?? 'ERROR');
      lines.push(
        `- [${badge}] ${t(r.actorId)} -> ${r.method} ${t(r.resolvedPath)} (expected ${r.expectedDecision} [${r.expectedStatus.join(',')}], got ${r.actualStatus !== null ? String(r.actualStatus) : 'n/a'})`,
      );
      lines.push(`  Reason: ${t(r.reason)}`);
      lines.push(`  Repro:  ${t(r.reproductionHint)}`);
    }
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more issue(s).`));
    }
    lines.push('');
  }

  if (report.uncoveredOperations.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.uncoveredOperations, maxDisplay);
    lines.push(palette.yellow(palette.bold('Uncovered OpenAPI Operations')));
    lines.push(div);
    for (const op of visible) {
      lines.push(
        `- ${t(op.method)} ${t(op.pathTemplate)}${op.operationId ? ` (${t(op.operationId)})` : ''}`,
      );
    }
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more uncovered operation(s).`));
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push(palette.yellow(palette.bold('Warnings')));
    lines.push(div);
    for (const w of report.warnings) {
      lines.push(`- ${t(w)}`);
    }
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push(palette.bold('Quality Gate'));
    lines.push(div);
    for (const c of report.qualityGate.checks) {
      const tag = c.passed ? palette.green('PASS') : palette.red('FAIL');
      lines.push(`[${tag}] ${t(c.message)}`);
    }
    lines.push('');
  }

  if (!options.quiet) {
    lines.push(div);
    lines.push(
      report.qualityGate.configured && !report.qualityGate.passed
        ? palette.red('Authorization check FAILED quality gate.')
        : palette.green('Authorization check completed.'),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function renderPlanTerminal(
  cases: ResolvedTestCase[],
  warnings: string[],
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const lines: string[] = [];
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;

  if (!options.quiet) {
    lines.push(palette.bold(`AUTHORIZATION MATRIX PLAN (${String(cases.length)} cases)`));
    lines.push('');
  }
  const { visible, omittedCount } = sliceForDisplay(cases, maxDisplay);
  for (const c of visible) {
    lines.push(
      `- ${t(c.actorId)} | ${c.method} ${t(c.resolvedPath)} | ${c.expectedDecision} [${c.expectedStatus.join(',')}] | ${c.inferredCategory}`,
    );
  }
  if (omittedCount > 0) {
    lines.push(palette.dim(`... and ${String(omittedCount)} more planned case(s).`));
  }
  if (warnings.length > 0) {
    lines.push('');
    lines.push(palette.yellow('Warnings:'));
    for (const w of warnings) {
      lines.push(`- ${t(w)}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
