import { CliUsageError } from '../domain/errors.js';
import type {
  BaselineComparison,
  QualityGateCheck,
  QualityGateConfig,
  QualityGateResult,
  ReliabilityMetrics,
} from '../domain/types.js';

function assertFiniteRange(value: number, name: string, min: number, max: number): void {
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new CliUsageError(
      `Invalid quality gate threshold "${name}": expected finite number between ${String(min)} and ${String(max)}.`,
    );
  }
}

function assertNonNegativeInt(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new CliUsageError(
      `Invalid quality gate threshold "${name}": expected a non-negative integer.`,
    );
  }
}

export interface QualityGateContext {
  /** Number of top-level (non-test) errors in the analysed report. */
  globalErrorCount?: number;
}

/** Unrounded percentage; display rounding must never decide a gate. */
function exactRate(count: number, total: number): number {
  return total > 0 ? (count / total) * 100 : 0;
}

/**
 * True when `count / total` exceeds `thresholdPercent`. Compared as `count * 100` against
 * `threshold * total` (with a relative epsilon for binary floating point noise) so neither
 * rounding to two decimals nor representation error can flip the result.
 */
function exceedsRate(count: number, total: number, thresholdPercent: number): boolean {
  if (total <= 0) {
    return false;
  }
  const allowed = thresholdPercent * total;
  return count * 100 - allowed > 1e-9 * Math.max(1, Math.abs(allowed));
}

/**
 * Formats a rate with two decimals, adding digits only when two decimals would print a value
 * that looks within the threshold although the exact rate exceeds it (e.g. 0.004999%).
 */
function formatRate(rate: number, thresholdPercent: number, exceeded: boolean): string {
  let decimals = 2;
  while (exceeded && decimals < 8 && Number(rate.toFixed(decimals)) <= thresholdPercent) {
    decimals += 1;
  }
  return rate.toFixed(decimals);
}

function reportedRate(rate: number): number {
  return Number(rate.toFixed(6));
}

export function evaluateQualityGate(
  metrics: ReliabilityMetrics,
  config: QualityGateConfig = {},
  baseline?: BaselineComparison,
  context: QualityGateContext = {},
): QualityGateResult {
  const checks: QualityGateCheck[] = [];

  if (config.maxFlakyRate !== undefined) {
    assertFiniteRange(config.maxFlakyRate, 'maxFlakyRate', 0, 100);
    const rate = exactRate(metrics.flakyTests, metrics.executedLogicalTests);
    const passed = !exceedsRate(
      metrics.flakyTests,
      metrics.executedLogicalTests,
      config.maxFlakyRate,
    );
    const shown = formatRate(rate, config.maxFlakyRate, !passed);
    checks.push({
      rule: 'maxFlakyRate',
      passed,
      actual: reportedRate(rate),
      threshold: config.maxFlakyRate,
      message: passed
        ? `Flaky rate ${shown}% is within limit <= ${String(config.maxFlakyRate)}%.`
        : `Flaky rate ${shown}% exceeds maximum allowed ${String(config.maxFlakyRate)}%.`,
    });
  }

  if (config.maxFlakyCount !== undefined) {
    assertNonNegativeInt(config.maxFlakyCount, 'maxFlakyCount');
    const passed = metrics.flakyTests <= config.maxFlakyCount;
    checks.push({
      rule: 'maxFlakyCount',
      passed,
      actual: metrics.flakyTests,
      threshold: config.maxFlakyCount,
      message: passed
        ? `Flaky test count ${String(metrics.flakyTests)} is within limit <= ${String(config.maxFlakyCount)}.`
        : `Flaky test count ${String(metrics.flakyTests)} exceeds maximum allowed ${String(config.maxFlakyCount)}.`,
    });
  }

  if (config.maxNewFlakyCount !== undefined) {
    assertNonNegativeInt(config.maxNewFlakyCount, 'maxNewFlakyCount');
    if (!baseline) {
      throw new CliUsageError(
        'Quality gate "maxNewFlakyCount" requires --baseline or --quarantine to identify new flaky tests.',
      );
    }
    const passed = baseline.newFlakyCount <= config.maxNewFlakyCount;
    checks.push({
      rule: 'maxNewFlakyCount',
      passed,
      actual: baseline.newFlakyCount,
      threshold: config.maxNewFlakyCount,
      message: passed
        ? `New flaky test count ${String(baseline.newFlakyCount)} is within limit <= ${String(config.maxNewFlakyCount)}.`
        : `New flaky test count ${String(baseline.newFlakyCount)} exceeds maximum allowed ${String(config.maxNewFlakyCount)} (${String(baseline.knownFlakyCount)} baselined).`,
    });
  }

  if (config.maxNewFlakyRate !== undefined) {
    assertFiniteRange(config.maxNewFlakyRate, 'maxNewFlakyRate', 0, 100);
    if (!baseline) {
      throw new CliUsageError(
        'Quality gate "maxNewFlakyRate" requires --baseline or --quarantine to identify new flaky tests.',
      );
    }
    const rate = exactRate(baseline.newFlakyCount, metrics.executedLogicalTests);
    const passed = !exceedsRate(
      baseline.newFlakyCount,
      metrics.executedLogicalTests,
      config.maxNewFlakyRate,
    );
    const shown = formatRate(rate, config.maxNewFlakyRate, !passed);
    checks.push({
      rule: 'maxNewFlakyRate',
      passed,
      actual: reportedRate(rate),
      threshold: config.maxNewFlakyRate,
      message: passed
        ? `New flaky rate ${shown}% is within limit <= ${String(config.maxNewFlakyRate)}%.`
        : `New flaky rate ${shown}% exceeds maximum allowed ${String(config.maxNewFlakyRate)}%.`,
    });
  }

  if (config.maxFailureRate !== undefined) {
    assertFiniteRange(config.maxFailureRate, 'maxFailureRate', 0, 100);
    const rate = exactRate(metrics.failedTests, metrics.executedLogicalTests);
    const passed = !exceedsRate(
      metrics.failedTests,
      metrics.executedLogicalTests,
      config.maxFailureRate,
    );
    const shown = formatRate(rate, config.maxFailureRate, !passed);
    checks.push({
      rule: 'maxFailureRate',
      passed,
      actual: reportedRate(rate),
      threshold: config.maxFailureRate,
      message: passed
        ? `Failure rate ${shown}% is within limit <= ${String(config.maxFailureRate)}%.`
        : `Failure rate ${shown}% exceeds maximum allowed ${String(config.maxFailureRate)}%.`,
    });
  }

  if (config.maxFailedCount !== undefined) {
    assertNonNegativeInt(config.maxFailedCount, 'maxFailedCount');
    const passed = metrics.failedTests <= config.maxFailedCount;
    checks.push({
      rule: 'maxFailedCount',
      passed,
      actual: metrics.failedTests,
      threshold: config.maxFailedCount,
      message: passed
        ? `Failed test count ${String(metrics.failedTests)} is within limit <= ${String(config.maxFailedCount)}.`
        : `Failed test count ${String(metrics.failedTests)} exceeds maximum allowed ${String(config.maxFailedCount)}.`,
    });
  }

  if (config.failOnInterrupted) {
    const passed = metrics.interruptedTests === 0;
    checks.push({
      rule: 'failOnInterrupted',
      passed,
      actual: metrics.interruptedTests,
      threshold: 0,
      message: passed
        ? 'No interrupted tests detected.'
        : `Detected ${String(metrics.interruptedTests)} interrupted test(s).`,
    });
  }

  if (config.failOnInconclusive) {
    const passed = metrics.inconclusiveTests === 0;
    checks.push({
      rule: 'failOnInconclusive',
      passed,
      actual: metrics.inconclusiveTests,
      threshold: 0,
      message: passed
        ? 'No inconclusive tests detected.'
        : `Detected ${String(metrics.inconclusiveTests)} inconclusive test(s).`,
    });
  }

  // Fail closed: once any gate is configured, a run that executed nothing or that reports
  // global (non-test) errors cannot be certified as within thresholds. These checks are only
  // listed when they fail, and each has an explicit opt-out.
  if (checks.length > 0) {
    if (!config.allowEmpty && metrics.executedLogicalTests === 0) {
      checks.push({
        rule: 'requireExecutedTests',
        passed: false,
        actual: 0,
        threshold: 1,
        message: `No tests were executed (${String(metrics.totalLogicalTests)} logical test(s) in scope), so the configured thresholds cannot be verified. Check the report and any --project/--tag filters, or pass --allow-empty to accept an empty run.`,
      });
    }
    const globalErrorCount = context.globalErrorCount ?? 0;
    if (!config.allowGlobalErrors && globalErrorCount > 0) {
      checks.push({
        rule: 'noGlobalErrors',
        passed: false,
        actual: globalErrorCount,
        threshold: 0,
        message: `Report contains ${String(globalErrorCount)} top-level global error(s) outside individual tests (for example a failed global setup or a worker crash). Pass --allow-global-errors to ignore them.`,
      });
    }
  }

  const configured = checks.length > 0;
  const passed = checks.every((c) => c.passed);

  return {
    configured,
    passed,
    checks,
  };
}
