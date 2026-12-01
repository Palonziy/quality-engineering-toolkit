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

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

export function evaluateQualityGate(
  metrics: ReliabilityMetrics,
  config: QualityGateConfig = {},
  baseline?: BaselineComparison,
): QualityGateResult {
  const checks: QualityGateCheck[] = [];

  if (config.maxFlakyRate !== undefined) {
    assertFiniteRange(config.maxFlakyRate, 'maxFlakyRate', 0, 100);
    const passed = metrics.flakyRatePercent <= config.maxFlakyRate;
    checks.push({
      rule: 'maxFlakyRate',
      passed,
      actual: metrics.flakyRatePercent,
      threshold: config.maxFlakyRate,
      message: passed
        ? `Flaky rate ${metrics.flakyRatePercent.toFixed(2)}% is within limit <= ${String(config.maxFlakyRate)}%.`
        : `Flaky rate ${metrics.flakyRatePercent.toFixed(2)}% exceeds maximum allowed ${String(config.maxFlakyRate)}%.`,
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
    const newFlakyRate =
      metrics.executedLogicalTests > 0
        ? round2((baseline.newFlakyCount / metrics.executedLogicalTests) * 100)
        : 0;
    const passed = newFlakyRate <= config.maxNewFlakyRate;
    checks.push({
      rule: 'maxNewFlakyRate',
      passed,
      actual: newFlakyRate,
      threshold: config.maxNewFlakyRate,
      message: passed
        ? `New flaky rate ${newFlakyRate.toFixed(2)}% is within limit <= ${String(config.maxNewFlakyRate)}%.`
        : `New flaky rate ${newFlakyRate.toFixed(2)}% exceeds maximum allowed ${String(config.maxNewFlakyRate)}%.`,
    });
  }

  if (config.maxFailureRate !== undefined) {
    assertFiniteRange(config.maxFailureRate, 'maxFailureRate', 0, 100);
    const passed = metrics.failureRatePercent <= config.maxFailureRate;
    checks.push({
      rule: 'maxFailureRate',
      passed,
      actual: metrics.failureRatePercent,
      threshold: config.maxFailureRate,
      message: passed
        ? `Failure rate ${metrics.failureRatePercent.toFixed(2)}% is within limit <= ${String(config.maxFailureRate)}%.`
        : `Failure rate ${metrics.failureRatePercent.toFixed(2)}% exceeds maximum allowed ${String(config.maxFailureRate)}%.`,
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

  const configured = checks.length > 0;
  const passed = checks.every((c) => c.passed);

  return {
    configured,
    passed,
    checks,
  };
}
