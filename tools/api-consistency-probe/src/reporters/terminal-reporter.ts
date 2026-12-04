import type {
  ComparisonReport,
  ConsistencyReport,
  SuiteConsistencyReport,
} from '../domain/types.js';
import { sanitizeDisplayText } from '../security/redaction.js';
import { DEFAULT_MAX_DISPLAY, formatMs, sliceForDisplay } from './format-helpers.js';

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
}

function makePalette(useColor: boolean): Palette {
  if (!useColor) {
    const id = (s: string) => s;
    return { bold: id, dim: id, green: id, yellow: id, red: id };
  }
  return {
    bold: (s) => `\x1b[1m${s}\x1b[0m`,
    dim: (s) => `\x1b[2m${s}\x1b[0m`,
    green: (s) => `\x1b[32m${s}\x1b[0m`,
    yellow: (s) => `\x1b[33m${s}\x1b[0m`,
    red: (s) => `\x1b[31m${s}\x1b[0m`,
  };
}

export function renderConsistencyTerminalReport(
  report: ConsistencyReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = makePalette(options.useColor ?? false);
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const lines: string[] = [];

  if (!options.quiet) {
    lines.push(palette.bold(`API Consistency Probe (${sanitizeDisplayText(report.tool.version)})`));
    lines.push(
      palette.dim(
        `Scenario: ${sanitizeDisplayText(report.scenario.id)} | Target: ${sanitizeDisplayText(report.target.baseUrl)} (${sanitizeDisplayText(report.target.environment)}) | Writes: ${report.target.writesEnabled ? 'enabled' : 'disabled'}`,
      ),
    );
    lines.push('');
  }

  lines.push(
    `Samples: ${String(report.scenario.executedSamples)}/${String(report.scenario.configuredSamples)} | Completed: ${String(report.scenario.completedSamples)} | Failed writes: ${String(report.scenario.failedWrites)} | HTTP requests: ${String(report.scenario.totalHttpRequests)} | Duration: ${String(report.scenario.durationMs)}ms`,
  );
  lines.push('');

  lines.push(palette.bold('Per-Probe Convergence Summary'));
  for (const probe of Object.values(report.probes)) {
    const sloBadge =
      probe.counts.timedOut === 0 &&
      probe.counts.versionRegressions === 0 &&
      probe.counts.sloBreached === 0 &&
      probe.counts.terminalErrors === 0
        ? palette.green('PASS')
        : probe.counts.versionRegressions > 0 || probe.counts.timedOut > 0
          ? palette.red('FAIL')
          : palette.yellow('WARN');
    lines.push(
      `  [${sloBadge}] ${sanitizeDisplayText(probe.probeName)} (SLO <= ${String(probe.consistencyConfig.maxStalenessMs)}ms, timeout=${String(probe.consistencyConfig.overallTimeoutMs)}ms)`,
    );
    lines.push(
      `    Converged: ${String(probe.counts.converged)}/${String(probe.counts.executed)} (${probe.rates.convergenceSuccessRatePercent.toFixed(1)}%) | Within SLO: ${String(probe.counts.withinSlo)} | Timeouts: ${String(probe.counts.timedOut)} | VerRegress: ${String(probe.counts.versionRegressions)}`,
    );
    lines.push(
      `    Latency: min=${formatMs(probe.latencyMs.min)} P50=${formatMs(probe.latencyMs.p50)} P90=${formatMs(probe.latencyMs.p90)} P95=${formatMs(probe.latencyMs.p95)} max=${formatMs(probe.latencyMs.max)} | Mean attempts=${probe.attempts.mean !== null ? probe.attempts.mean.toFixed(1) : 'n/a'}`,
    );
    if (probe.cacheTelemetry) {
      const ct = probe.cacheTelemetry;
      const ageInfo =
        ct.maxObservedAgeSec !== null ? ` maxAge=${String(ct.maxObservedAgeSec)}s` : '';
      lines.push(
        `    Cache: hits=${String(ct.cacheHitCount)} misses=${String(ct.cacheMissCount)} 304=${String(ct.conditional304Count)} etags=${String(ct.distinctEtagsCount)}${ageInfo}`,
      );
    }
  }

  // Highlight non-converging / failing sample traces
  const failingDetails: string[] = [];
  for (const s of report.samples) {
    if (s.write.outcome !== 'success' && s.write.outcome !== 'skipped_readonly') {
      failingDetails.push(
        `  - ${sanitizeDisplayText(s.sampleId)} [WRITE ${s.write.outcome}]: ${sanitizeDisplayText(s.write.errorMessage ?? '')}`,
      );
    }
    for (const pr of Object.values(s.probes)) {
      if (
        pr.outcome === 'timed_out' ||
        pr.outcome === 'terminal_error' ||
        pr.outcome === 'version_regressed' ||
        pr.outcome === 'converged_slo_breached'
      ) {
        const lastInfo = pr.lastStaleSummary
          ? ` | Last stale: ${sanitizeDisplayText(pr.lastStaleSummary)}`
          : '';
        failingDetails.push(
          `  - ${sanitizeDisplayText(s.sampleId)} / ${sanitizeDisplayText(pr.probeName)} [${pr.outcome}]: ${sanitizeDisplayText(pr.failureReason ?? '')}${lastInfo}`,
        );
      }
    }
  }

  if (failingDetails.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(failingDetails, maxDisplay);
    lines.push('');
    lines.push(palette.red(palette.bold('Non-Converging & Breach Observations')));
    lines.push(...visible);
    if (omittedCount > 0) {
      lines.push(palette.dim(`  ... and ${String(omittedCount)} more observation(s).`));
    }
  }

  if (report.warnings.length > 0) {
    lines.push('');
    lines.push(palette.yellow(palette.bold('Warnings')));
    for (const w of report.warnings) {
      lines.push(`  - ${sanitizeDisplayText(w)}`);
    }
  }

  if (report.qualityGate.configured) {
    lines.push('');
    const badge = report.qualityGate.passed
      ? palette.green('QUALITY GATE PASSED')
      : palette.red('QUALITY GATE FAILED');
    lines.push(palette.bold(badge));
    for (const c of report.qualityGate.checks) {
      lines.push(
        `  ${c.passed ? palette.green('PASS') : palette.red('FAIL')} [${sanitizeDisplayText(c.rule)}]: ${sanitizeDisplayText(c.message)}`,
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function renderComparisonTerminalReport(
  report: ComparisonReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = makePalette(options.useColor ?? false);
  const lines: string[] = [];

  if (!options.quiet) {
    lines.push(palette.bold('API Consistency Probe — Release Comparison'));
    lines.push(
      palette.dim(
        `Baseline: ${sanitizeDisplayText(report.baseline.scenarioId)} (${sanitizeDisplayText(report.baseline.environment)}, n=${String(report.baseline.samples)}) -> Current: ${sanitizeDisplayText(report.current.scenarioId)} (${sanitizeDisplayText(report.current.environment)}, n=${String(report.current.samples)})`,
      ),
    );
    lines.push('');
  }

  for (const d of report.probeDeltas) {
    const badge = d.regressed ? palette.red('REGRESSED') : palette.green('OK');
    lines.push(`  [${badge}] ${sanitizeDisplayText(d.probeName)} (${d.status})`);
    if (d.status === 'matched') {
      const p50Delta =
        d.deltaP50Ms !== null
          ? `${d.deltaP50Ms >= 0 ? '+' : ''}${d.deltaP50Ms.toFixed(1)}ms`
          : 'n/a';
      const p95Delta =
        d.deltaP95Ms !== null
          ? `${d.deltaP95Ms >= 0 ? '+' : ''}${d.deltaP95Ms.toFixed(1)}ms`
          : 'n/a';
      lines.push(
        `    P50: ${formatMs(d.baselineP50Ms)} -> ${formatMs(d.currentP50Ms)} (${p50Delta}) | P95: ${formatMs(d.baselineP95Ms)} -> ${formatMs(d.currentP95Ms)} (${p95Delta})`,
      );
      lines.push(
        `    Timeout%: ${d.baselineTimeoutRatePercent?.toFixed(2) ?? '0'}% -> ${d.currentTimeoutRatePercent?.toFixed(2) ?? '0'}% | SLO Breach%: ${d.baselineSloBreachRatePercent?.toFixed(2) ?? '0'}% -> ${d.currentSloBreachRatePercent?.toFixed(2) ?? '0'}%`,
      );
      for (const reason of d.regressionReasons) {
        lines.push(palette.red(`    Regression: ${sanitizeDisplayText(reason)}`));
      }
    } else if (d.regressionReasons.length > 0) {
      for (const reason of d.regressionReasons) {
        lines.push(palette.red(`    Regression: ${sanitizeDisplayText(reason)}`));
      }
    }
  }

  if (report.warnings.length > 0) {
    lines.push('');
    lines.push(palette.yellow(palette.bold('Warnings')));
    for (const w of report.warnings) lines.push(`  - ${sanitizeDisplayText(w)}`);
  }

  if (report.qualityGate.configured) {
    lines.push('');
    lines.push(
      palette.bold(
        report.qualityGate.passed
          ? palette.green('COMPARISON GATE PASSED')
          : palette.red('COMPARISON GATE FAILED'),
      ),
    );
    for (const c of report.qualityGate.checks) {
      lines.push(
        `  ${c.passed ? palette.green('PASS') : palette.red('FAIL')} [${sanitizeDisplayText(c.rule)}]: ${sanitizeDisplayText(c.message)}`,
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function renderSuiteTerminalReport(
  suite: SuiteConsistencyReport,
  options: TerminalRenderOptions = {},
): string {
  const palette = makePalette(options.useColor ?? false);
  const lines: string[] = [];

  if (!options.quiet) {
    lines.push(palette.bold(`API Consistency Suite (${sanitizeDisplayText(suite.tool.version)})`));
    lines.push(
      palette.dim(
        `Scenarios: ${String(suite.summary.passedScenarios)}/${String(suite.summary.totalScenarios)} passed | Samples: ${String(suite.summary.totalSamplesExecuted)} | HTTP requests: ${String(suite.summary.totalHttpRequests)} | Duration: ${String(suite.summary.totalDurationMs)}ms`,
      ),
    );
    lines.push('');
  }

  for (const entry of suite.scenarios) {
    const badge = entry.passed ? palette.green('PASS') : palette.red('FAIL');
    lines.push(
      `  [${badge}] ${sanitizeDisplayText(entry.scenarioId)} (${String(entry.report.scenario.executedSamples)} samples, ${String(entry.totalHttpRequests)} reqs, ${String(entry.durationMs)}ms)`,
    );
    for (const p of Object.values(entry.report.probes)) {
      lines.push(
        `    - ${sanitizeDisplayText(p.probeName)}: converged=${String(p.counts.converged)}/${String(p.counts.executed)} P50=${formatMs(p.latencyMs.p50)} P95=${formatMs(p.latencyMs.p95)} timeouts=${String(p.counts.timedOut)}`,
      );
    }
  }

  if (suite.qualityGate.configured) {
    lines.push('');
    lines.push(
      palette.bold(
        suite.qualityGate.passed
          ? palette.green('SUITE GATE PASSED')
          : palette.red('SUITE GATE FAILED'),
      ),
    );
    for (const c of suite.qualityGate.checks) {
      lines.push(
        `  ${c.passed ? palette.green('PASS') : palette.red('FAIL')} [${sanitizeDisplayText(c.rule)}]: ${sanitizeDisplayText(c.message)}`,
      );
    }
  }

  return `${lines.join('\n')}\n`;
}
