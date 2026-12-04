import type { LatencyDistribution } from '../domain/types.js';

export function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/**
 * Computes quantile using NIST R-7 linear interpolation on pre-sorted values.
 */
export function computeQuantileR7(sorted: ReadonlyArray<number>, q: number): number | null {
  const n = sorted.length;
  if (n === 0) return null;
  if (n === 1) return sorted[0] ?? null;

  const h = (n - 1) * q;
  const lo = Math.floor(h);
  const hi = Math.ceil(h);
  const frac = h - lo;
  const vLo = sorted[lo] ?? 0;
  const vHi = sorted[hi] ?? vLo;
  return vLo + frac * (vHi - vLo);
}

export function buildLatencyDistribution(
  convergedLatenciesMs: ReadonlyArray<number>,
  options: { forcePercentiles?: boolean } = {},
): LatencyDistribution {
  const sorted = [...convergedLatenciesMs].sort((a, b) => a - b);
  const k = sorted.length;

  if (k === 0) {
    return {
      sampleCount: 0,
      min: null,
      mean: null,
      p50: null,
      p90: null,
      p95: null,
      p99: null,
      max: null,
      omittedPercentiles: [
        { percentile: 'p90', reason: 'Zero converged samples.' },
        { percentile: 'p95', reason: 'Zero converged samples.' },
        { percentile: 'p99', reason: 'Zero converged samples.' },
      ],
    };
  }

  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = round2(sum / k);
  const min = round2(sorted[0] ?? 0);
  const max = round2(sorted[k - 1] ?? 0);
  const p50Raw = computeQuantileR7(sorted, 0.5);
  const p50 = p50Raw !== null ? round2(p50Raw) : null;

  const omittedPercentiles: LatencyDistribution['omittedPercentiles'] = [];
  const force = Boolean(options.forcePercentiles);

  let p90: number | null = null;
  if (k >= 10 || force) {
    const v = computeQuantileR7(sorted, 0.9);
    p90 = v !== null ? round2(v) : null;
  } else {
    omittedPercentiles.push({
      percentile: 'p90',
      reason: `Need >= 10 converged samples for P90 (have ${String(k)}).`,
    });
  }

  let p95: number | null = null;
  if (k >= 20 || force) {
    const v = computeQuantileR7(sorted, 0.95);
    p95 = v !== null ? round2(v) : null;
  } else {
    omittedPercentiles.push({
      percentile: 'p95',
      reason: `Need >= 20 converged samples for P95 (have ${String(k)}).`,
    });
  }

  let p99: number | null = null;
  if (k >= 100 || force) {
    const v = computeQuantileR7(sorted, 0.99);
    p99 = v !== null ? round2(v) : null;
  } else {
    omittedPercentiles.push({
      percentile: 'p99',
      reason: `Need >= 100 converged samples for P99 (have ${String(k)}).`,
    });
  }

  return {
    sampleCount: k,
    min,
    mean,
    p50,
    p90,
    p95,
    p99,
    max,
    omittedPercentiles,
  };
}
