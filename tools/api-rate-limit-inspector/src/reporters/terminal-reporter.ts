import type { PacingComparisonReport, RateLimitAnalysisReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY, formatDurationMs, sliceForDisplay } from './format-helpers.js';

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

function row(label: string, val: string, width = 32): string {
  return `${label.padEnd(width, ' ')}${val}`;
}

export function renderTerminalReport(
  report: RateLimitAnalysisReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];
  const div = '------------------------------------------------------------';

  if (!options.quiet) {
    lines.push(palette.bold('API RATE LIMIT INSPECTOR'));
    lines.push(
      palette.dim(
        `Report: ${report.input.fileName} (${report.input.adapter}, schema v${report.schemaVersion})`,
      ),
    );
    if (report.input.collectionName) {
      lines.push(palette.dim(`Collection: ${report.input.collectionName}`));
    }
    lines.push('');
  }

  lines.push(palette.bold('Execution & Rate-Limit Summary'));
  lines.push(div);
  lines.push(row('Total executions:', String(metrics.totalExecutions)));
  lines.push(row('Executions w/ HTTP response:', String(metrics.executionsWithResponse)));
  lines.push(
    row(
      'HTTP 429 responses:',
      metrics.rateLimitedCount > 0
        ? palette.red(String(metrics.rateLimitedCount))
        : palette.green('0'),
    ),
  );
  lines.push(row('HTTP 429 rate:', `${metrics.rateLimitedPercent.toFixed(2)}%`));
  if (metrics.suspectedThrottleCount > 0) {
    lines.push(
      row('Suspected throttle (403/503):', palette.yellow(String(metrics.suspectedThrottleCount))),
    );
  }
  if (metrics.transportErrorCount > 0) {
    lines.push(row('Transport errors:', palette.yellow(String(metrics.transportErrorCount))));
  }
  lines.push(
    row(
      'Affected hosts / endpoints:',
      `${String(metrics.affectedHostCount)} / ${String(metrics.affectedEndpointCount)}`,
    ),
  );
  lines.push(row('Run duration:', formatDurationMs(metrics.runDurationMs)));
  lines.push(row('Timing precision:', report.input.timingPrecision));
  lines.push('');

  if (report.firstRateLimitTrigger) {
    const t = report.firstRateLimitTrigger;
    lines.push(palette.bold('First HTTP 429 Trigger'));
    lines.push(div);
    lines.push(
      `Exec #${String(t.executionIndex)} (Iter ${String(t.iteration + 1)}) | ${t.endpointKey}`,
    );
    lines.push(`Folder: ${t.folderLabel} | Request: ${t.requestName}`);
    if (t.retryAfterWaitSeconds !== null) {
      lines.push(`Retry-After: ${String(t.retryAfterWaitSeconds)}s`);
    }
    lines.push('');
  }

  if (report.affectedHosts.length > 0) {
    const { visible } = sliceForDisplay(report.affectedHosts, maxDisplay);
    lines.push(palette.bold('Host Breakdown'));
    lines.push(div);
    for (const h of visible) {
      lines.push(
        `${h.host}: ${String(h.rateLimitedCount)}/${String(h.executionsWithResponse)} 429 (${h.rateLimitedPercent.toFixed(2)}%) | Retry-After: ${String(h.retryAfterCount)} | Meta: ${String(h.metadataHeaderCount)}`,
      );
    }
    lines.push('');
  }

  if (report.affectedEndpoints.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.affectedEndpoints, maxDisplay);
    lines.push(palette.yellow(palette.bold('Affected Endpoints')));
    lines.push(div);
    visible.forEach((ep, i) => {
      const waits =
        ep.retryAfterValuesSeconds.length > 0
          ? ` | Retry-After: [${ep.retryAfterValuesSeconds.join(', ')}]s`
          : '';
      lines.push(
        `${String(i + 1)}. ${ep.endpointKey} — ${String(ep.rateLimitedCount)}x (${ep.rateLimitedPercent.toFixed(2)}%) [${ep.sampleFolder}]${waits}`,
      );
    });
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more affected endpoint(s).`));
    }
    lines.push('');
  }

  if (report.incidents.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.incidents, maxDisplay);
    lines.push(palette.bold('Incident Clusters'));
    lines.push(div);
    for (const c of visible) {
      const waits =
        c.validRetryAfterSeconds.length > 0
          ? ` | Retry-After: [${c.validRetryAfterSeconds.join(', ')}]s`
          : '';
      lines.push(
        `#${String(c.incidentNumber)}: exec #${String(c.startIndex)}..#${String(c.endIndex)} (streak=${String(c.streakLength)}, iter=${c.iterationRange})${waits}`,
      );
    }
    if (omittedCount > 0) {
      lines.push(palette.dim(`... and ${String(omittedCount)} more incident cluster(s).`));
    }
    lines.push('');
  }

  if (report.quotaTelemetry.length > 0) {
    lines.push(palette.bold('Quota & Header Telemetry'));
    lines.push(div);
    for (const q of report.quotaTelemetry) {
      const label = [q.providerHint ?? q.family, q.resource, q.policyName]
        .filter(Boolean)
        .join('/');
      const lim =
        q.minLimit !== undefined
          ? q.minLimit === q.maxLimit
            ? `limit=${String(q.minLimit)}`
            : `limit=${String(q.minLimit)}..${String(q.maxLimit)}`
          : '';
      const rem = q.minRemaining !== undefined ? `minRemaining=${String(q.minRemaining)}` : '';
      const win = q.windowSeconds !== undefined ? `window=${String(q.windowSeconds)}s` : '';
      const rst =
        q.maxResetSecondsEstimate !== undefined
          ? `maxReset=${String(q.maxResetSecondsEstimate)}s`
          : '';
      const details = [lim, rem, win, rst].filter(Boolean).join(', ');
      lines.push(
        `- ${label}: ${String(q.observationCount)}x observed (exhausted=${String(q.exhaustedCount)})${details ? ` | ${details}` : ''}`,
      );
    }
    lines.push('');
  }

  lines.push(palette.cyan(palette.bold('Diagnostic Findings')));
  lines.push(div);
  for (const f of report.findings) {
    lines.push(`- [${f.confidence}] ${f.message}`);
  }
  lines.push('');

  if (report.recommendations.length > 0) {
    lines.push(palette.bold('Recommendations'));
    lines.push(div);
    for (const r of report.recommendations) {
      lines.push(`- [${r.basis} | ${r.confidence}] ${r.summary}`);
      for (const cmd of r.suggestedCommands) {
        lines.push(`  $ ${cmd}`);
      }
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push(palette.yellow(palette.bold('Warnings')));
    lines.push(div);
    for (const w of report.warnings) {
      lines.push(`- ${w}`);
    }
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push(palette.bold('Quality Gate'));
    lines.push(div);
    for (const c of report.qualityGate.checks) {
      const tag = c.passed ? palette.green('PASS') : palette.red('FAIL');
      lines.push(`[${tag}] ${c.message}`);
    }
    lines.push('');
  }

  if (!options.quiet) {
    lines.push(div);
    lines.push(
      report.qualityGate.configured && !report.qualityGate.passed
        ? palette.red('Inspection completed. Quality gate FAILED.')
        : palette.green('Inspection completed.'),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function renderExplainTerminalReport(
  report: RateLimitAnalysisReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const lines: string[] = [];

  lines.push(palette.bold(`RATE-INSPECT EXPLAIN: ${report.input.fileName}`));
  lines.push('');
  lines.push(
    `1. Scope: ${String(report.metrics.totalExecutions)} execution(s) (${String(report.metrics.executionsWithResponse)} HTTP responses) across ${String(report.affectedHosts.length)} host(s).`,
  );
  lines.push(
    `2. Rate Limiting: ${String(report.metrics.rateLimitedCount)} confirmed HTTP 429 (${report.metrics.rateLimitedPercent.toFixed(2)}%)` +
      (report.metrics.suspectedThrottleCount > 0
        ? ` + ${String(report.metrics.suspectedThrottleCount)} suspected non-429 throttle(s)`
        : '') +
      '.',
  );
  if (report.firstRateLimitTrigger) {
    const t = report.firstRateLimitTrigger;
    lines.push(
      `3. First Trigger: Execution #${String(t.executionIndex)} (Iteration ${String(t.iteration + 1)}) at ${t.endpointKey} in folder "${t.folderLabel}".`,
    );
  } else {
    lines.push('3. First Trigger: No HTTP 429 trigger observed.');
  }
  lines.push('4. Evidence & Gaps:');
  for (const f of report.findings) {
    lines.push(`   - [${f.confidence}] ${f.message}`);
  }
  lines.push('5. Recommended Next Steps:');
  if (report.recommendations.length === 0) {
    lines.push('   - No runner pacing changes indicated by current evidence.');
  } else {
    for (const r of report.recommendations) {
      lines.push(`   - [${r.basis}] ${r.summary}`);
      for (const cmd of r.suggestedCommands) {
        lines.push(`     $ ${cmd}`);
      }
    }
  }
  return `${lines.join('\n')}\n`;
}

export function renderComparisonTerminalReport(
  report: PacingComparisonReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = createPalette(options.useColor ?? false);
  const lines: string[] = [];
  const div = '------------------------------------------------------------';

  if (!options.quiet) {
    lines.push(palette.bold('API RATE LIMIT PACING COMPARISON'));
    lines.push(palette.dim(`Comparable: ${report.comparable ? 'Yes' : 'With caveats'}`));
    lines.push('');
  }

  lines.push(palette.bold('Profiles'));
  lines.push(div);
  for (const p of report.profiles) {
    const delay = p.delayRequestMs !== null ? `${String(p.delayRequestMs)}ms` : 'delay=?';
    const d429 =
      p.delta429FromBaseline === null
        ? ''
        : ` (delta429=${p.delta429FromBaseline >= 0 ? '+' : ''}${String(p.delta429FromBaseline)})`;
    const flag = p.incompleteOrAborted ? palette.red(' [INCOMPLETE]') : '';
    lines.push(
      `${String(p.profileIndex + 1)}. ${p.label} [${delay}] -> ${String(p.rateLimitedCount)}/${String(p.executionsWithResponse)} 429 (${p.rateLimitedPercent.toFixed(2)}%) | duration=${formatDurationMs(p.runDurationMs)}${d429}${flag}`,
    );
  }
  lines.push('');

  if (report.comparabilityWarnings.length > 0) {
    lines.push(palette.yellow(palette.bold('Comparability Warnings')));
    lines.push(div);
    for (const w of report.comparabilityWarnings) {
      lines.push(`- ${w}`);
    }
    lines.push('');
  }

  lines.push(palette.bold('Comparison Findings & Recommendations'));
  lines.push(div);
  for (const f of report.findings) {
    lines.push(`- [${f.confidence}] ${f.message}`);
  }
  for (const r of report.recommendations) {
    lines.push(`- [${r.basis} | ${r.confidence}] ${r.summary}`);
  }

  return `${lines.join('\n')}\n`;
}
