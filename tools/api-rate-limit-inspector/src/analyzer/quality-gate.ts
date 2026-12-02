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

  if (config.max429Count !== undefined) {
    assertNonNegativeInt(config.max429Count, 'max429Count');
    const passed = metrics.rateLimitedCount <= config.max429Count;
    checks.push({
      rule: 'max429Count',
      passed,
      actual: metrics.rateLimitedCount,
      threshold: config.max429Count,
      message: passed
        ? `HTTP 429 count ${String(metrics.rateLimitedCount)} is within limit <= ${String(config.max429Count)}.`
        : `HTTP 429 count ${String(metrics.rateLimitedCount)} exceeds maximum allowed ${String(config.max429Count)}.`,
    });
  }

  if (config.max429Rate !== undefined) {
    assertFiniteRange(config.max429Rate, 'max429Rate', 0, 100);
    const passed = metrics.rateLimitedPercent <= config.max429Rate;
    checks.push({
      rule: 'max429Rate',
      passed,
      actual: metrics.rateLimitedPercent,
      threshold: config.max429Rate,
      message: passed
        ? `HTTP 429 rate ${metrics.rateLimitedPercent.toFixed(2)}% is within limit <= ${String(config.max429Rate)}%.`
        : `HTTP 429 rate ${metrics.rateLimitedPercent.toFixed(2)}% exceeds maximum allowed ${String(config.max429Rate)}%.`,
    });
  }

  if (config.failOnSuspectedThrottle) {
    const passed = metrics.suspectedThrottleCount === 0;
    checks.push({
      rule: 'failOnSuspectedThrottle',
      passed,
      actual: metrics.suspectedThrottleCount,
      threshold: 0,
      message: passed
        ? 'No suspected non-429 throttle responses detected.'
        : `Detected ${String(metrics.suspectedThrottleCount)} suspected non-429 throttle response(s) (403/503 with Retry-After or quota exhaustion headers).`,
    });
  }

  return {
    configured: checks.length > 0,
    passed: checks.every((c) => c.passed),
    checks,
  };
}
