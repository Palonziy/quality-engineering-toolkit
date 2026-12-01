import { describe, expect, it } from 'vitest';
import { evaluateQualityGate } from '../../src/analyzer/quality-gate.js';
import type { ReliabilityMetrics } from '../../src/domain/types.js';

const baseMetrics: ReliabilityMetrics = {
  totalLogicalTests: 20,
  executedLogicalTests: 18,
  passedTests: 15,
  flakyTests: 2,
  failedTests: 1,
  expectedFailureTests: 0,
  skippedTests: 1,
  interruptedTests: 1,
  inconclusiveTests: 0,
  totalAttempts: 22,
  totalRetries: 3,
  flakyRatePercent: 11.11,
  failureRatePercent: 5.56,
  passRatePercent: 83.33,
  totalDurationMs: 5000,
  executedDurationMs: 4800,
  wastedRetryDurationMs: 600,
  averageTestDurationMs: 277.78,
  reportDurationMs: 3200,
};

describe('evaluateQualityGate', () => {
  it('marks gate unconfigured and passing when no thresholds are supplied', () => {
    const result = evaluateQualityGate(baseMetrics, {});
    expect(result.configured).toBe(false);
    expect(result.passed).toBe(true);
    expect(result.checks).toEqual([]);
  });

  it('passes when metrics are within or equal to configured thresholds', () => {
    const result = evaluateQualityGate(baseMetrics, {
      maxFlakyRate: 11.11,
      maxFlakyCount: 2,
      maxFailureRate: 6,
      maxFailedCount: 1,
    });
    expect(result.configured).toBe(true);
    expect(result.passed).toBe(true);
    expect(result.checks.every((c) => c.passed)).toBe(true);
  });

  it('fails when any configured threshold is breached', () => {
    const result = evaluateQualityGate(baseMetrics, {
      maxFlakyRate: 5,
      maxFailedCount: 1,
      failOnInterrupted: true,
    });
    expect(result.configured).toBe(true);
    expect(result.passed).toBe(false);
    expect(result.checks).toHaveLength(3);
    expect(result.checks[0]?.passed).toBe(false);
    expect(result.checks[1]?.passed).toBe(true);
    expect(result.checks[2]?.passed).toBe(false);
  });

  it('rejects invalid programmatic thresholds instead of silently failing NaN comparisons', () => {
    expect(() => evaluateQualityGate(baseMetrics, { maxFlakyRate: Number.NaN })).toThrow();
    expect(() => evaluateQualityGate(baseMetrics, { maxFlakyRate: 120 })).toThrow();
    expect(() => evaluateQualityGate(baseMetrics, { maxFlakyCount: -1 })).toThrow();
  });
});
