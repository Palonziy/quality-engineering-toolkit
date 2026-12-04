import type {
  ComparisonReport,
  ConsistencyReport,
  SuiteConsistencyReport,
} from '../domain/types.js';
import { escapeMdText, formatInlineCode, formatMs, formatTableCodeCell } from './format-helpers.js';

export function renderConsistencyMarkdownReport(report: ConsistencyReport): string {
  const lines: string[] = [];
  lines.push('# API Consistency Probe Report');
  lines.push('');
  lines.push(
    `**Scenario:** ${formatInlineCode(report.scenario.id)} | **Target:** ${formatInlineCode(report.target.baseUrl)} | **Environment:** ${formatInlineCode(report.target.environment)} | **Writes:** ${report.target.writesEnabled ? 'enabled' : 'disabled'} | **Schema:** \`v${report.schemaVersion}\``,
  );
  lines.push('');
  lines.push(
    `**Samples:** ${String(report.scenario.executedSamples)}/${String(report.scenario.configuredSamples)} | **Completed:** ${String(report.scenario.completedSamples)} | **Failed Writes:** ${String(report.scenario.failedWrites)} | **Total Requests:** ${String(report.scenario.totalHttpRequests)} | **Duration:** ${String(report.scenario.durationMs)}ms`,
  );
  lines.push('');

  lines.push('## Per-Probe Convergence Metrics');
  lines.push('');
  lines.push(
    '| Probe | SLO (ms) | Converged | Within SLO | Timed Out | Ver. Regress | P50 | P90 | P95 | P99 | Max |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const p of Object.values(report.probes)) {
    lines.push(
      `| ${formatTableCodeCell(p.probeName)} | ${String(p.consistencyConfig.maxStalenessMs)} | ${String(p.counts.converged)}/${String(p.counts.executed)} (${p.rates.convergenceSuccessRatePercent.toFixed(1)}%) | ${String(p.counts.withinSlo)} | ${String(p.counts.timedOut)} | ${String(p.counts.versionRegressions)} | ${formatMs(p.latencyMs.p50)} | ${formatMs(p.latencyMs.p90)} | ${formatMs(p.latencyMs.p95)} | ${formatMs(p.latencyMs.p99)} | ${formatMs(p.latencyMs.max)} |`,
    );
  }
  lines.push('');

  const cachedProbes = Object.values(report.probes).filter((p) => p.cacheTelemetry !== undefined);
  if (cachedProbes.length > 0) {
    lines.push('## Cache & Conditional HTTP Telemetry');
    lines.push('');
    lines.push(
      '| Probe | Cache Hits | Cache Misses | 304 Not Modified | Max Age (s) | Distinct ETags |',
    );
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: |');
    for (const p of cachedProbes) {
      const ct = p.cacheTelemetry;
      if (!ct) continue;
      lines.push(
        `| ${formatTableCodeCell(p.probeName)} | ${String(ct.cacheHitCount)} | ${String(ct.cacheMissCount)} | ${String(ct.conditional304Count)} | ${ct.maxObservedAgeSec !== null ? String(ct.maxObservedAgeSec) : 'n/a'} | ${String(ct.distinctEtagsCount)} |`,
      );
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push('## Warnings');
    lines.push('');
    for (const w of report.warnings) {
      lines.push(`- ${escapeMdText(w)}`);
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
    for (const c of report.qualityGate.checks) {
      lines.push(
        `| ${formatTableCodeCell(c.rule)} | ${c.passed ? 'PASS' : 'FAIL'} | ${String(c.actual)} | ${String(c.threshold)} | ${escapeMdText(c.message)} |`,
      );
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

export function renderComparisonMarkdownReport(report: ComparisonReport): string {
  const lines: string[] = [];
  lines.push('# API Consistency Comparison Report');
  lines.push('');
  lines.push(
    `**Baseline:** ${formatInlineCode(report.baseline.scenarioId)} (${formatInlineCode(report.baseline.environment)}, n=${String(report.baseline.samples)}) vs **Current:** ${formatInlineCode(report.current.scenarioId)} (${formatInlineCode(report.current.environment)}, n=${String(report.current.samples)})`,
  );
  lines.push('');
  lines.push(
    '| Probe | Status | P50 Baseline -> Current | P50 Delta | P95 Baseline -> Current | P95 Delta | Timeout% Delta | SLO Breach% Delta | Verdict |',
  );
  lines.push('| --- | --- | --- | ---: | --- | ---: | ---: | ---: | --- |');
  for (const d of report.probeDeltas) {
    const p50Cell = `${formatMs(d.baselineP50Ms)} -> ${formatMs(d.currentP50Ms)}`;
    const p50Delta =
      d.deltaP50Ms !== null
        ? `${d.deltaP50Ms >= 0 ? '+' : ''}${d.deltaP50Ms.toFixed(1)} ms`
        : 'n/a';
    const p95Cell = `${formatMs(d.baselineP95Ms)} -> ${formatMs(d.currentP95Ms)}`;
    const p95Delta =
      d.deltaP95Ms !== null
        ? `${d.deltaP95Ms >= 0 ? '+' : ''}${d.deltaP95Ms.toFixed(1)} ms`
        : 'n/a';
    const toDelta =
      d.deltaTimeoutRatePercent !== null
        ? `${d.deltaTimeoutRatePercent >= 0 ? '+' : ''}${d.deltaTimeoutRatePercent.toFixed(2)}%`
        : 'n/a';
    const sloDelta =
      d.deltaSloBreachRatePercent !== null
        ? `${d.deltaSloBreachRatePercent >= 0 ? '+' : ''}${d.deltaSloBreachRatePercent.toFixed(2)}%`
        : 'n/a';
    lines.push(
      `| ${formatTableCodeCell(d.probeName)} | ${d.status} | ${p50Cell} | ${p50Delta} | ${p95Cell} | ${p95Delta} | ${toDelta} | ${sloDelta} | ${d.regressed ? 'REGRESSED' : 'OK'} |`,
    );
  }
  lines.push('');

  if (report.warnings.length > 0) {
    lines.push('## Warnings');
    lines.push('');
    for (const w of report.warnings) lines.push(`- ${escapeMdText(w)}`);
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push('## Comparison Quality Gate');
    lines.push('');
    lines.push(`Overall status: **${report.qualityGate.passed ? 'PASSED' : 'FAILED'}**`);
    lines.push('');
    lines.push('| Rule | Status | Actual | Threshold | Details |');
    lines.push('| --- | --- | ---: | ---: | --- |');
    for (const c of report.qualityGate.checks) {
      lines.push(
        `| ${formatTableCodeCell(c.rule)} | ${c.passed ? 'PASS' : 'FAIL'} | ${String(c.actual)} | ${String(c.threshold)} | ${escapeMdText(c.message)} |`,
      );
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

export function renderSuiteMarkdownReport(suite: SuiteConsistencyReport): string {
  const lines: string[] = [];
  lines.push('# API Consistency Suite Report');
  lines.push('');
  lines.push(
    `**Scenarios:** ${String(suite.summary.passedScenarios)}/${String(suite.summary.totalScenarios)} passed | **Total Samples:** ${String(suite.summary.totalSamplesExecuted)} | **Total Requests:** ${String(suite.summary.totalHttpRequests)} | **Duration:** ${String(suite.summary.totalDurationMs)}ms`,
  );
  lines.push('');
  lines.push('| Scenario | Status | Samples | Requests | Duration | Failed Gate Rules |');
  lines.push('| --- | --- | ---: | ---: | ---: | --- |');
  for (const entry of suite.scenarios) {
    const failedRules = entry.report.qualityGate.checks
      .filter((c) => !c.passed)
      .map((c) => c.rule)
      .join(', ');
    lines.push(
      `| ${formatTableCodeCell(entry.scenarioId)} | ${entry.passed ? 'PASS' : 'FAIL'} | ${String(entry.report.scenario.executedSamples)} | ${String(entry.totalHttpRequests)} | ${String(entry.durationMs)} ms | ${failedRules ? escapeMdText(failedRules) : 'none'} |`,
    );
  }
  lines.push('');
  lines.push(`Overall Suite Gate: **${suite.qualityGate.passed ? 'PASSED' : 'FAILED'}**`);
  lines.push('');
  return `${lines.join('\n')}\n`;
}
