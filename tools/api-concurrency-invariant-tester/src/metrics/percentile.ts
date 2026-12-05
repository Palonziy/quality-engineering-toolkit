import type { LatencyDistribution } from '../domain/types.js';

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function computePercentile(sortedAsc: number[], p: number): number | null {
  if (sortedAsc.length === 0) {
    return null;
  }
  const idx = Math.ceil((p / 100) * sortedAsc.length) - 1;
  const clamped = Math.max(0, Math.min(sortedAsc.length - 1, idx));
  const val = sortedAsc[clamped];
  return val !== undefined ? round2(val) : null;
}

export function computeLatencyDistribution(samplesMs: number[]): LatencyDistribution {
  if (samplesMs.length === 0) {
    return {
      sampleCount: 0,
      min: null,
      mean: null,
      p50: null,
      p90: null,
      p95: null,
      max: null,
      omittedPercentiles: [
        { percentile: 'p90', reason: 'insufficient_samples' },
        { percentile: 'p95', reason: 'insufficient_samples' },
      ],
    };
  }

  const sorted = [...samplesMs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const omittedPercentiles: Array<{ percentile: 'p90' | 'p95'; reason: string }> = [];

  const p90 = sorted.length >= 10 ? computePercentile(sorted, 90) : null;
  if (p90 === null) {
    omittedPercentiles.push({
      percentile: 'p90',
      reason: `sampleCount=${String(sorted.length)} < 10`,
    });
  }

  const p95 = sorted.length >= 20 ? computePercentile(sorted, 95) : null;
  if (p95 === null) {
    omittedPercentiles.push({
      percentile: 'p95',
      reason: `sampleCount=${String(sorted.length)} < 20`,
    });
  }

  return {
    sampleCount: sorted.length,
    min: round2(sorted[0] ?? 0),
    mean: round2(sum / sorted.length),
    p50: computePercentile(sorted, 50),
    p90,
    p95,
    max: round2(sorted[sorted.length - 1] ?? 0),
    omittedPercentiles,
  };
}
