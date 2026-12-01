import { CliUsageError } from '../domain/errors.js';
import type {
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

export function evaluateQualityGate(
  metrics: ReliabilityMetrics,
  config: QualityGateConfig = {},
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
