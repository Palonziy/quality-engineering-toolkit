import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type ComparisonReport,
  type ConsistencyReport,
  type ProbeComparisonDelta,
  type QualityGateCheck,
  type QualityGateResult,
} from '../domain/types.js';
import { DEFAULT_BASELINE_MAX_BYTES, readBoundedTextFile } from '../input/file-reader.js';
import { round2 } from '../metrics/percentile.js';
import { AllowedEnvironmentSchema } from '../config/policy-schema.js';

const BaselineProbeMetricsSchema = z.object({
  probeName: z.string().min(1),
  consistencyConfig: z.object({
    maxStalenessMs: z.number(),
    overallTimeoutMs: z.number(),
    pollIntervalMs: z.number(),
  }),
  counts: z.object({
    scheduled: z.number(),
    executed: z.number(),
    converged: z.number(),
    withinSlo: z.number(),
    sloBreached: z.number(),
    timedOut: z.number(),
    terminalErrors: z.number(),
    versionRegressions: z.number(),
  }),
  rates: z.object({
    sloBreachRatePercent: z.number(),
    timeoutRatePercent: z.number(),
  }),
  latencyMs: z.object({
    p50: z.number().nullable(),
    p95: z.number().nullable(),
  }),
});

const BaselineReportSchema = z.object({
  schemaVersion: z.string(),
  generatedAtIso: z.string(),
  target: z.object({
    baseUrl: z.string(),
    environment: AllowedEnvironmentSchema,
  }),
  scenario: z.object({
    id: z.string(),
    configuredSamples: z.number(),
    executedSamples: z.number(),
    failedWrites: z.number(),
    incompleteSamples: z.number(),
  }),
  probes: z.record(z.string(), BaselineProbeMetricsSchema),
});

export interface CompareThresholds {
  maxP50DeltaMs?: number;
  maxP95DeltaMs?: number;
  maxTimeoutRateDelta?: number;
  maxSloBreachDelta?: number;
  minSamples?: number;
  failOnEnvMismatch?: boolean;
}

export function loadConsistencyReportFile(rawPath: string): {
  resolvedPath: string;
  report: ConsistencyReport;
} {
  const loaded = readBoundedTextFile(
    rawPath,
    'Consistency report JSON',
    DEFAULT_BASELINE_MAX_BYTES,
  );
  let rawJson: unknown;
  try {
    rawJson = JSON.parse(loaded.content);
  } catch (err) {
    throw new InputFileError(`Invalid JSON in report file "${rawPath}": ${(err as Error).message}`);
  }
  const validated = BaselineReportSchema.safeParse(rawJson);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new InputFileError(
      `Invalid consistency report schema in "${rawPath}" (${issue?.path.join('.') || 'root'}: ${issue?.message ?? 'invalid'}).`,
    );
  }
  return {
    resolvedPath: loaded.resolvedPath,
    report: rawJson as ConsistencyReport,
  };
}

export function compareConsistencyReports(
  baseline: ConsistencyReport,
  current: ConsistencyReport,
  thresholds: CompareThresholds = {},
): ComparisonReport {
  const warnings: string[] = [];

  if (baseline.target.environment !== current.target.environment) {
    warnings.push(
      `Environment changed between baseline ("${baseline.target.environment}") and current ("${current.target.environment}").`,
    );
  }
  if (baseline.scenario.id !== current.scenario.id) {
    warnings.push(
      `Scenario ID differs: baseline="${baseline.scenario.id}", current="${current.scenario.id}".`,
    );
  }
  if (baseline.scenario.executedSamples !== current.scenario.executedSamples) {
    warnings.push(
      `Sample count differs: baseline=${String(baseline.scenario.executedSamples)}, current=${String(current.scenario.executedSamples)}.`,
    );
  }
  if (current.scenario.incompleteSamples > 0 || current.scenario.failedWrites > 0) {
    warnings.push(
      `Current report has incomplete/error data (failedWrites=${String(current.scenario.failedWrites)}, incompleteSamples=${String(current.scenario.incompleteSamples)}).`,
    );
  }

  const minSamples = thresholds.minSamples;
  if (minSamples !== undefined) {
    if (
      baseline.scenario.executedSamples < minSamples ||
      current.scenario.executedSamples < minSamples
    ) {
      warnings.push(
        `Low sample count vs --min-samples ${String(minSamples)} (baseline=${String(baseline.scenario.executedSamples)}, current=${String(current.scenario.executedSamples)}); conclusions may be statistically noisy.`,
      );
    }
  }

  const allProbeNames = Array.from(
    new Set([...Object.keys(baseline.probes), ...Object.keys(current.probes)]),
  ).sort();

  const probeDeltas: ProbeComparisonDelta[] = [];
  for (const probeName of allProbeNames) {
    const bp = baseline.probes[probeName];
    const cp = current.probes[probeName];

    if (!bp && cp) {
      probeDeltas.push({
        probeName,
        status: 'only_in_current',
        baselineP50Ms: null,
        currentP50Ms: cp.latencyMs.p50,
        deltaP50Ms: null,
        deltaP50Percent: null,
        baselineP95Ms: null,
        currentP95Ms: cp.latencyMs.p95,
        deltaP95Ms: null,
        deltaP95Percent: null,
        baselineTimeoutRatePercent: null,
        currentTimeoutRatePercent: cp.rates.timeoutRatePercent,
        deltaTimeoutRatePercent: null,
        baselineSloBreachRatePercent: null,
        currentSloBreachRatePercent: cp.rates.sloBreachRatePercent,
        deltaSloBreachRatePercent: null,
        baselineConvergedCount: null,
        currentConvergedCount: cp.counts.converged,
        sloChanged: false,
        regressed: false,
        regressionReasons: [],
      });
      continue;
    }

    if (bp && !cp) {
      const reason = `Probe "${probeName}" present in baseline was missing in current report.`;
      warnings.push(reason);
      probeDeltas.push({
        probeName,
        status: 'only_in_baseline',
        baselineP50Ms: bp.latencyMs.p50,
        currentP50Ms: null,
        deltaP50Ms: null,
        deltaP50Percent: null,
        baselineP95Ms: bp.latencyMs.p95,
        currentP95Ms: null,
        deltaP95Ms: null,
        deltaP95Percent: null,
        baselineTimeoutRatePercent: bp.rates.timeoutRatePercent,
        currentTimeoutRatePercent: null,
        deltaTimeoutRatePercent: null,
        baselineSloBreachRatePercent: bp.rates.sloBreachRatePercent,
        currentSloBreachRatePercent: null,
        deltaSloBreachRatePercent: null,
        baselineConvergedCount: bp.counts.converged,
        currentConvergedCount: null,
        sloChanged: false,
        regressed: true,
        regressionReasons: [reason],
      });
      continue;
    }

    if (!bp || !cp) continue;

    const sloChanged =
      bp.consistencyConfig.maxStalenessMs !== cp.consistencyConfig.maxStalenessMs ||
      bp.consistencyConfig.overallTimeoutMs !== cp.consistencyConfig.overallTimeoutMs;
    if (sloChanged) {
      warnings.push(
        `SLO config changed for probe "${probeName}": baseline maxStaleness=${String(bp.consistencyConfig.maxStalenessMs)}ms, current=${String(cp.consistencyConfig.maxStalenessMs)}ms.`,
      );
    }

    const deltaP50Ms =
      bp.latencyMs.p50 !== null && cp.latencyMs.p50 !== null
        ? round2(cp.latencyMs.p50 - bp.latencyMs.p50)
        : null;
    const deltaP50Percent =
      deltaP50Ms !== null && bp.latencyMs.p50 && bp.latencyMs.p50 > 0
        ? round2((deltaP50Ms / bp.latencyMs.p50) * 100)
        : null;

    const deltaP95Ms =
      bp.latencyMs.p95 !== null && cp.latencyMs.p95 !== null
        ? round2(cp.latencyMs.p95 - bp.latencyMs.p95)
        : null;
    const deltaP95Percent =
      deltaP95Ms !== null && bp.latencyMs.p95 && bp.latencyMs.p95 > 0
        ? round2((deltaP95Ms / bp.latencyMs.p95) * 100)
        : null;

    const deltaTimeoutRatePercent = round2(
      cp.rates.timeoutRatePercent - bp.rates.timeoutRatePercent,
    );
    const deltaSloBreachRatePercent = round2(
      cp.rates.sloBreachRatePercent - bp.rates.sloBreachRatePercent,
    );

    const regressionReasons: string[] = [];
    if (thresholds.maxP50DeltaMs !== undefined) {
      if (deltaP50Ms === null) {
        regressionReasons.push(
          `Current P50 is unavailable (converged=${String(cp.counts.converged)}/${String(cp.counts.executed)}, timedOut=${String(cp.counts.timedOut)}) while --max-p50-delta-ms ${String(thresholds.maxP50DeltaMs)}ms is configured.`,
        );
      } else if (deltaP50Ms > thresholds.maxP50DeltaMs) {
        regressionReasons.push(
          `P50 delta +${deltaP50Ms.toFixed(2)}ms > maxP50DeltaMs (${String(thresholds.maxP50DeltaMs)}ms).`,
        );
      }
    }
    if (thresholds.maxP95DeltaMs !== undefined) {
      if (deltaP95Ms === null) {
        regressionReasons.push(
          `Current P95 is unavailable (converged=${String(cp.counts.converged)}/${String(cp.counts.executed)}, timedOut=${String(cp.counts.timedOut)}) while --max-p95-delta-ms ${String(thresholds.maxP95DeltaMs)}ms is configured.`,
        );
      } else if (deltaP95Ms > thresholds.maxP95DeltaMs) {
        regressionReasons.push(
          `P95 delta +${deltaP95Ms.toFixed(2)}ms > maxP95DeltaMs (${String(thresholds.maxP95DeltaMs)}ms).`,
        );
      }
    }
    if (
      thresholds.maxTimeoutRateDelta !== undefined &&
      deltaTimeoutRatePercent > thresholds.maxTimeoutRateDelta
    ) {
      regressionReasons.push(
        `Timeout rate delta +${deltaTimeoutRatePercent.toFixed(2)}% > ${String(thresholds.maxTimeoutRateDelta)}%.`,
      );
    }
    if (
      thresholds.maxSloBreachDelta !== undefined &&
      deltaSloBreachRatePercent > thresholds.maxSloBreachDelta
    ) {
      regressionReasons.push(
        `SLO breach rate delta +${deltaSloBreachRatePercent.toFixed(2)}% > ${String(thresholds.maxSloBreachDelta)}%.`,
      );
    }
    if (cp.counts.versionRegressions > 0) {
      regressionReasons.push(
        `Current run observed ${String(cp.counts.versionRegressions)} monotonicity regression(s).`,
      );
    }
    if (cp.counts.terminalErrors > 0) {
      regressionReasons.push(
        `Current run observed ${String(cp.counts.terminalErrors)} terminal error(s).`,
      );
    }

    probeDeltas.push({
      probeName,
      status: 'matched',
      baselineP50Ms: bp.latencyMs.p50,
      currentP50Ms: cp.latencyMs.p50,
      deltaP50Ms,
      deltaP50Percent,
      baselineP95Ms: bp.latencyMs.p95,
      currentP95Ms: cp.latencyMs.p95,
      deltaP95Ms,
      deltaP95Percent,
      baselineTimeoutRatePercent: bp.rates.timeoutRatePercent,
      currentTimeoutRatePercent: cp.rates.timeoutRatePercent,
      deltaTimeoutRatePercent,
      baselineSloBreachRatePercent: bp.rates.sloBreachRatePercent,
      currentSloBreachRatePercent: cp.rates.sloBreachRatePercent,
      deltaSloBreachRatePercent,
      baselineConvergedCount: bp.counts.converged,
      currentConvergedCount: cp.counts.converged,
      sloChanged,
      regressed: regressionReasons.length > 0,
      regressionReasons,
    });
  }

  const checks: QualityGateCheck[] = [];
  const regressedCount = probeDeltas.filter((d) => d.regressed).length;
  const hasNumericThresholds =
    thresholds.maxP50DeltaMs !== undefined ||
    thresholds.maxP95DeltaMs !== undefined ||
    thresholds.maxTimeoutRateDelta !== undefined ||
    thresholds.maxSloBreachDelta !== undefined;

  if (hasNumericThresholds || regressedCount > 0) {
    checks.push({
      rule: 'probeRegressionThresholds',
      passed: regressedCount === 0,
      actual: regressedCount,
      threshold: 0,
      message:
        regressedCount === 0
          ? 'All probes stayed within configured comparison regression thresholds.'
          : `${String(regressedCount)} probe(s) exceeded configured regression thresholds or integrity checks.`,
    });
  }
  if (thresholds.failOnEnvMismatch && baseline.target.environment !== current.target.environment) {
    checks.push({
      rule: 'failOnEnvMismatch',
      passed: false,
      actual: false,
      threshold: true,
      message: `Baseline environment (${baseline.target.environment}) differs from current (${current.target.environment}).`,
    });
  }

  const qualityGate: QualityGateResult = {
    configured: checks.length > 0,
    passed: checks.every((c) => c.passed),
    checks,
  };

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: new Date().toISOString(),
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    baseline: {
      scenarioId: baseline.scenario.id,
      environment: baseline.target.environment,
      samples: baseline.scenario.executedSamples,
      generatedAtIso: baseline.generatedAtIso,
    },
    current: {
      scenarioId: current.scenario.id,
      environment: current.target.environment,
      samples: current.scenario.executedSamples,
      generatedAtIso: current.generatedAtIso,
    },
    probeDeltas,
    warnings,
    qualityGate,
  };
}
