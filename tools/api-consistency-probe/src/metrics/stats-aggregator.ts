import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type CacheDiagnosticsSummary,
  type ConsistencyPolicyDocument,
  type ConsistencyReport,
  type ExecutedSampleResult,
  type ProbeMetricsSummary,
  type QualityGateCheck,
  type QualityGateResult,
} from '../domain/types.js';
import { redactSensitiveText } from '../security/redaction.js';
import { buildLatencyDistribution, round2 } from './percentile.js';

export function evaluateRunQualityGate(
  policy: ConsistencyPolicyDocument,
  probes: Record<string, ProbeMetricsSummary>,
  failedWrites: number,
  incompleteSamples: number,
): QualityGateResult {
  const gate = policy.qualityGate;
  const checks: QualityGateCheck[] = [];

  if (gate.failOnWriteErrors) {
    const passed = failedWrites === 0 && incompleteSamples === 0;
    checks.push({
      rule: 'failOnWriteErrors',
      passed,
      actual: failedWrites + incompleteSamples,
      threshold: 0,
      message: passed
        ? 'All scheduled write triggers and samples completed without error.'
        : `${String(failedWrites)} failed write trigger(s) and ${String(incompleteSamples)} incomplete sample(s).`,
    });
  }

  if (gate.failOnTerminalErrors) {
    const totalTerm = Object.values(probes).reduce((acc, p) => acc + p.counts.terminalErrors, 0);
    const passed = totalTerm === 0;
    checks.push({
      rule: 'failOnTerminalErrors',
      passed,
      actual: totalTerm,
      threshold: 0,
      message: passed
        ? 'Zero terminal HTTP/network/safety errors across probes.'
        : `Detected ${String(totalTerm)} terminal error(s) during probing.`,
    });
  }

  if (gate.failOnMonotonicityRegression) {
    const totalReg = Object.values(probes).reduce((acc, p) => acc + p.counts.versionRegressions, 0);
    const passed = totalReg === 0;
    checks.push({
      rule: 'failOnMonotonicityRegression',
      passed,
      actual: totalReg,
      threshold: 0,
      message: passed
        ? 'Zero non-monotonic / stale-version regressions detected.'
        : `Detected ${String(totalReg)} version/timestamp/stability regression(s).`,
    });
  }

  if (gate.maxTimeoutRatePercent !== undefined) {
    const worst = Object.values(probes).reduce(
      (maxVal, p) => Math.max(maxVal, p.rates.timeoutRatePercent),
      0,
    );
    const passed = worst <= gate.maxTimeoutRatePercent;
    checks.push({
      rule: 'maxTimeoutRatePercent',
      passed,
      actual: worst,
      threshold: gate.maxTimeoutRatePercent,
      message: passed
        ? `Worst probe timeout rate (${worst.toFixed(2)}%) <= ${String(gate.maxTimeoutRatePercent)}%.`
        : `Timeout rate (${worst.toFixed(2)}%) exceeded limit of ${String(gate.maxTimeoutRatePercent)}%.`,
    });
  }

  if (gate.maxSloBreachRatePercent !== undefined) {
    const worst = Object.values(probes).reduce(
      (maxVal, p) => Math.max(maxVal, p.rates.sloBreachRatePercent),
      0,
    );
    const passed = worst <= gate.maxSloBreachRatePercent;
    checks.push({
      rule: 'maxSloBreachRatePercent',
      passed,
      actual: worst,
      threshold: gate.maxSloBreachRatePercent,
      message: passed
        ? `Worst probe SLO breach rate (${worst.toFixed(2)}%) <= ${String(gate.maxSloBreachRatePercent)}%.`
        : `SLO breach rate (${worst.toFixed(2)}%) exceeded limit of ${String(gate.maxSloBreachRatePercent)}%.`,
    });
  }

  for (const [probeName, maxP95] of Object.entries(gate.maxP95MsByProbe ?? {})) {
    const summary = probes[probeName];
    const actualP95 = summary?.latencyMs.p95 ?? null;
    const executed = summary?.counts.executed ?? 0;
    const nonConvergedCount =
      (summary?.counts.timedOut ?? 0) +
      (summary?.counts.terminalErrors ?? 0) +
      (summary?.counts.versionRegressions ?? 0);
    const censoredRate = executed > 0 ? nonConvergedCount / executed : 0;
    const overallBudget = summary?.consistencyConfig.overallTimeoutMs ?? 0;

    if (actualP95 === null) {
      checks.push({
        rule: `maxP95Ms.${probeName}`,
        passed: false,
        actual: false,
        threshold: maxP95,
        message: `Probe "${probeName}" could not compute P95 (insufficient converged samples < 20 or all timed out).`,
      });
    } else if (censoredRate > 0.05 && overallBudget > maxP95) {
      checks.push({
        rule: `maxP95Ms.${probeName}`,
        passed: false,
        actual: overallBudget,
        threshold: maxP95,
        message: `Probe "${probeName}" converged P95 is ${actualP95.toFixed(2)}ms, but ${(censoredRate * 100).toFixed(1)}% (>5%) of samples did not converge within overallTimeoutMs (${String(overallBudget)}ms > ${String(maxP95)}ms).`,
      });
    } else {
      const passed = actualP95 <= maxP95;
      checks.push({
        rule: `maxP95Ms.${probeName}`,
        passed,
        actual: actualP95,
        threshold: maxP95,
        message: passed
          ? `Probe "${probeName}" P95 (${actualP95.toFixed(2)}ms) <= ${String(maxP95)}ms.`
          : `Probe "${probeName}" P95 (${actualP95.toFixed(2)}ms) exceeded ${String(maxP95)}ms.`,
      });
    }
  }

  return {
    configured: checks.length > 0,
    passed: checks.every((c) => c.passed),
    checks,
  };
}

export function buildConsistencyReport(context: {
  policy: ConsistencyPolicyDocument;
  samples: ExecutedSampleResult[];
  totalHttpRequests: number;
  durationMs: number;
  writesEnabled: boolean;
  forcePercentiles?: boolean;
  redact?: boolean;
  cacheTelemetryByProbe?: Record<string, CacheDiagnosticsSummary>;
}): ConsistencyReport {
  const { policy, samples } = context;
  const warnings: string[] = [];

  let failedWrites = 0;
  for (const s of samples) {
    if (
      s.write.outcome === 'failed_status' ||
      s.write.outcome === 'failed_extract' ||
      s.write.outcome === 'timeout' ||
      s.write.outcome === 'error'
    ) {
      failedWrites += 1;
    }
  }

  const incompleteSamples = Math.max(0, policy.scenario.samples - samples.length);
  if (incompleteSamples > 0) {
    warnings.push(
      `${String(incompleteSamples)} scheduled sample(s) did not complete (cancelled or aborted early).`,
    );
  }

  const probes: Record<string, ProbeMetricsSummary> = {};
  for (const probeCfg of policy.scenario.probes) {
    let executed = 0;
    let converged = 0;
    let withinSlo = 0;
    let sloBreached = 0;
    let timedOut = 0;
    let terminalErrors = 0;
    let versionRegressions = 0;
    let skipped = 0;
    const latencies: number[] = [];
    const attemptCounts: number[] = [];

    for (const sample of samples) {
      const pr = sample.probes[probeCfg.name];
      if (!pr) continue;
      if (pr.outcome === 'skipped_write_failed' || pr.outcome === 'skipped_dependency_failed') {
        skipped += 1;
        continue;
      }
      executed += 1;
      attemptCounts.push(pr.attempts);

      if (pr.outcome === 'converged_within_slo') {
        converged += 1;
        withinSlo += 1;
        if (pr.convergenceMs !== null) latencies.push(pr.convergenceMs);
      } else if (pr.outcome === 'converged_slo_breached') {
        converged += 1;
        sloBreached += 1;
        if (pr.convergenceMs !== null) latencies.push(pr.convergenceMs);
      } else if (pr.outcome === 'timed_out') {
        timedOut += 1;
      } else if (pr.outcome === 'version_regressed') {
        versionRegressions += 1;
      } else {
        terminalErrors += 1;
      }
    }

    const latencyMs = buildLatencyDistribution(latencies, {
      ...(context.forcePercentiles !== undefined
        ? { forcePercentiles: context.forcePercentiles }
        : {}),
    });

    if (latencyMs.omittedPercentiles.length > 0 && policy.scenario.samples >= 10) {
      for (const om of latencyMs.omittedPercentiles) {
        if (om.percentile === 'p95' && executed >= 20) {
          warnings.push(`Probe "${probeCfg.name}" P95 omitted: ${om.reason}`);
        }
      }
    }

    const totalAttempts = attemptCounts.reduce((a, b) => a + b, 0);
    probes[probeCfg.name] = {
      probeName: probeCfg.name,
      consistencyConfig: {
        maxStalenessMs: probeCfg.consistency.maxStalenessMs,
        overallTimeoutMs: probeCfg.consistency.overallTimeoutMs,
        pollIntervalMs: probeCfg.consistency.pollIntervalMs,
        transientStatuses: probeCfg.consistency.transientStatuses,
        stabilityWindowChecks: probeCfg.consistency.stabilityWindowChecks,
      },
      counts: {
        scheduled: policy.scenario.samples,
        executed,
        converged,
        withinSlo,
        sloBreached,
        timedOut,
        terminalErrors,
        versionRegressions,
        skipped,
      },
      rates: {
        convergenceSuccessRatePercent: executed > 0 ? round2((converged / executed) * 100) : 0,
        sloComplianceRatePercent: executed > 0 ? round2((withinSlo / executed) * 100) : 0,
        sloBreachRatePercent: executed > 0 ? round2((sloBreached / executed) * 100) : 0,
        timeoutRatePercent: executed > 0 ? round2((timedOut / executed) * 100) : 0,
      },
      latencyMs,
      attempts: {
        min: attemptCounts.length > 0 ? Math.min(...attemptCounts) : null,
        mean: attemptCounts.length > 0 ? round2(totalAttempts / attemptCounts.length) : null,
        max: attemptCounts.length > 0 ? Math.max(...attemptCounts) : null,
        total: totalAttempts,
      },
      ...(context.cacheTelemetryByProbe?.[probeCfg.name]
        ? { cacheTelemetry: context.cacheTelemetryByProbe[probeCfg.name] }
        : {}),
    };
  }

  const qualityGate = evaluateRunQualityGate(policy, probes, failedWrites, incompleteSamples);

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: new Date().toISOString(),
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    target: {
      baseUrl:
        context.redact !== false
          ? redactSensitiveText(policy.target.baseUrl)
          : policy.target.baseUrl,
      environment: policy.target.environment,
      writesEnabled: context.writesEnabled,
    },
    scenario: {
      id: policy.scenario.id,
      configuredSamples: policy.scenario.samples,
      executedSamples: samples.length,
      completedSamples: samples.length - failedWrites,
      failedWrites,
      incompleteSamples,
      totalHttpRequests: context.totalHttpRequests,
      durationMs: Math.round(context.durationMs),
    },
    probes,
    samples,
    warnings,
    qualityGate,
  };
}
