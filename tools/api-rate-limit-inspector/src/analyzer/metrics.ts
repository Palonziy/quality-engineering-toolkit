import type {
  AnalyzedExecution,
  EndpointBreakdownEntry,
  ExecutionOutcomeClass,
  FolderBreakdownEntry,
  HostBreakdownEntry,
  IterationBreakdownEntry,
  LatencyDistribution,
  RateLimitQuotaSummaryEntry,
  ReliabilityMetrics,
  RetryAfterSummary,
} from '../domain/types.js';

export function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function computeLatencyDistribution(latencies: number[]): LatencyDistribution {
  if (latencies.length === 0) {
    return { timedCount: 0, minMs: null, avgMs: null, p95Ms: null, maxMs: null };
  }
  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const p95Idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
  return {
    timedCount: sorted.length,
    minMs: round2(sorted[0] ?? 0),
    avgMs: round2(sum / sorted.length),
    p95Ms: round2(sorted[p95Idx] ?? 0),
    maxMs: round2(sorted[sorted.length - 1] ?? 0),
  };
}

export function buildStatusDistribution(
  executions: AnalyzedExecution[],
): Record<ExecutionOutcomeClass, number> {
  const dist: Record<ExecutionOutcomeClass, number> = {
    rate_limited_429: 0,
    auth_or_forbidden_403: 0,
    service_unavailable_503: 0,
    request_timeout_408: 0,
    client_error_4xx: 0,
    server_error_5xx: 0,
    success_2xx_3xx: 0,
    transport_error: 0,
    incomplete_record: 0,
  };
  for (const e of executions) {
    dist[e.outcomeClass] += 1;
  }
  return dist;
}

export function buildRetryAfterSummary(executions: AnalyzedExecution[]): RetryAfterSummary {
  const rateLimited = executions.filter((e) => e.outcomeClass === 'rate_limited_429');
  let presentCount = 0;
  let validCount = 0;
  let invalidCount = 0;
  let pastHttpDateCount = 0;
  const waits: number[] = [];

  for (const e of rateLimited) {
    if (e.retryAfter.present) {
      presentCount += 1;
      if (e.retryAfter.pastHttpDate) {
        pastHttpDateCount += 1;
      }
      if (e.retryAfter.valid && e.retryAfter.waitSeconds !== null) {
        validCount += 1;
        waits.push(e.retryAfter.waitSeconds);
      } else if (!e.retryAfter.valid) {
        invalidCount += 1;
      }
    }
  }

  waits.sort((a, b) => a - b);
  const mid = Math.floor(waits.length / 2);
  const medianSeconds =
    waits.length === 0
      ? null
      : waits.length % 2 === 1
        ? (waits[mid] ?? null)
        : round2(((waits[mid - 1] ?? 0) + (waits[mid] ?? 0)) / 2);

  return {
    presentCount,
    validCount,
    invalidCount,
    pastHttpDateCount,
    coverageOn429Percent:
      rateLimited.length > 0 ? round2((presentCount / rateLimited.length) * 100) : 0,
    minSeconds: waits.length > 0 ? (waits[0] ?? null) : null,
    medianSeconds,
    maxSeconds: waits.length > 0 ? (waits[waits.length - 1] ?? null) : null,
    distinctWaitSeconds: Array.from(new Set(waits)).sort((a, b) => a - b),
  };
}

export function buildHostBreakdown(executions: AnalyzedExecution[]): HostBreakdownEntry[] {
  const map = new Map<
    string,
    {
      total: number;
      withResp: number;
      rateLimited: number;
      suspected: number;
      retryAfter: number;
      metadata: number;
      endpoints429: Set<string>;
      firstTrigger: number | null;
    }
  >();

  for (const e of executions) {
    let b = map.get(e.host);
    if (!b) {
      b = {
        total: 0,
        withResp: 0,
        rateLimited: 0,
        suspected: 0,
        retryAfter: 0,
        metadata: 0,
        endpoints429: new Set<string>(),
        firstTrigger: null,
      };
      map.set(e.host, b);
    }
    b.total += 1;
    if (e.statusCode !== null) b.withResp += 1;
    if (e.outcomeClass === 'rate_limited_429') {
      b.rateLimited += 1;
      b.endpoints429.add(e.endpointKey);
      if (b.firstTrigger === null) {
        b.firstTrigger = e.executionIndex;
      }
    }
    if (e.suspectedThrottleNon429) b.suspected += 1;
    if (e.retryAfter.present) b.retryAfter += 1;
    if (e.rateLimitMetadata.length > 0) b.metadata += 1;
  }

  return Array.from(map.entries())
    .map(([host, b]) => ({
      host,
      totalExecutions: b.total,
      executionsWithResponse: b.withResp,
      rateLimitedCount: b.rateLimited,
      rateLimitedPercent: b.withResp > 0 ? round2((b.rateLimited / b.withResp) * 100) : 0,
      suspectedThrottleCount: b.suspected,
      retryAfterCount: b.retryAfter,
      metadataHeaderCount: b.metadata,
      distinctAffectedEndpoints: b.endpoints429.size,
      firstTriggerIndex: b.firstTrigger,
    }))
    .sort((a, b) => {
      if (b.rateLimitedCount !== a.rateLimitedCount) {
        return b.rateLimitedCount - a.rateLimitedCount;
      }
      if (b.suspectedThrottleCount !== a.suspectedThrottleCount) {
        return b.suspectedThrottleCount - a.suspectedThrottleCount;
      }
      return compareCodeUnits(a.host, b.host);
    });
}

export function buildEndpointBreakdown(executions: AnalyzedExecution[]): EndpointBreakdownEntry[] {
  const map = new Map<
    string,
    {
      sample: AnalyzedExecution;
      total: number;
      withResp: number;
      rateLimited: number;
      suspected: number;
      waits: Set<number>;
      firstTrigger: number | null;
      latencies: number[];
    }
  >();

  for (const e of executions) {
    let b = map.get(e.endpointKey);
    if (!b) {
      b = {
        sample: e,
        total: 0,
        withResp: 0,
        rateLimited: 0,
        suspected: 0,
        waits: new Set<number>(),
        firstTrigger: null,
        latencies: [],
      };
      map.set(e.endpointKey, b);
    }
    b.total += 1;
    if (e.statusCode !== null) b.withResp += 1;
    if (e.responseTimeMs !== null) b.latencies.push(e.responseTimeMs);
    if (e.outcomeClass === 'rate_limited_429') {
      b.rateLimited += 1;
      if (b.firstTrigger === null) b.firstTrigger = e.executionIndex;
      if (e.retryAfter.valid && e.retryAfter.waitSeconds !== null) {
        b.waits.add(e.retryAfter.waitSeconds);
      }
    }
    if (e.suspectedThrottleNon429) b.suspected += 1;
  }

  return Array.from(map.entries())
    .map(([endpointKey, b]) => {
      const avgLatencyMs =
        b.latencies.length > 0
          ? round2(b.latencies.reduce((s, v) => s + v, 0) / b.latencies.length)
          : null;
      return {
        endpointKey,
        bucketKey: b.sample.bucketKey,
        method: b.sample.method,
        host: b.sample.host,
        normalizedPath: b.sample.normalizedPath || '/',
        sampleFolder: b.sample.folderLabel,
        totalExecutions: b.total,
        executionsWithResponse: b.withResp,
        rateLimitedCount: b.rateLimited,
        rateLimitedPercent: b.withResp > 0 ? round2((b.rateLimited / b.withResp) * 100) : 0,
        suspectedThrottleCount: b.suspected,
        retryAfterValuesSeconds: Array.from(b.waits).sort((a, b2) => a - b2),
        firstTriggerIndex: b.firstTrigger,
        avgLatencyMs,
      };
    })
    .filter((entry) => entry.rateLimitedCount > 0 || entry.suspectedThrottleCount > 0)
    .sort((a, b) => {
      if (b.rateLimitedCount !== a.rateLimitedCount) {
        return b.rateLimitedCount - a.rateLimitedCount;
      }
      if (b.suspectedThrottleCount !== a.suspectedThrottleCount) {
        return b.suspectedThrottleCount - a.suspectedThrottleCount;
      }
      return compareCodeUnits(a.endpointKey, b.endpointKey);
    });
}

export function buildFolderBreakdown(
  executions: AnalyzedExecution[],
  total429: number,
): FolderBreakdownEntry[] {
  const map = new Map<
    string,
    { total: number; withResp: number; rateLimited: number; suspected: number }
  >();

  for (const e of executions) {
    let b = map.get(e.folderLabel);
    if (!b) {
      b = { total: 0, withResp: 0, rateLimited: 0, suspected: 0 };
      map.set(e.folderLabel, b);
    }
    b.total += 1;
    if (e.statusCode !== null) b.withResp += 1;
    if (e.outcomeClass === 'rate_limited_429') b.rateLimited += 1;
    if (e.suspectedThrottleNon429) b.suspected += 1;
  }

  return Array.from(map.entries())
    .map(([folderLabel, b]) => ({
      folderLabel,
      totalExecutions: b.total,
      executionsWithResponse: b.withResp,
      rateLimitedCount: b.rateLimited,
      rateLimitedPercent: b.withResp > 0 ? round2((b.rateLimited / b.withResp) * 100) : 0,
      suspectedThrottleCount: b.suspected,
      shareOfAll429Percent: total429 > 0 ? round2((b.rateLimited / total429) * 100) : 0,
    }))
    .filter((entry) => entry.rateLimitedCount > 0 || entry.suspectedThrottleCount > 0)
    .sort((a, b) => {
      if (b.rateLimitedCount !== a.rateLimitedCount) {
        return b.rateLimitedCount - a.rateLimitedCount;
      }
      return compareCodeUnits(a.folderLabel, b.folderLabel);
    });
}

export function buildIterationBreakdown(
  executions: AnalyzedExecution[],
): IterationBreakdownEntry[] {
  const map = new Map<
    number,
    { total: number; withResp: number; rateLimited: number; suspected: number }
  >();

  for (const e of executions) {
    let b = map.get(e.iteration);
    if (!b) {
      b = { total: 0, withResp: 0, rateLimited: 0, suspected: 0 };
      map.set(e.iteration, b);
    }
    b.total += 1;
    if (e.statusCode !== null) b.withResp += 1;
    if (e.outcomeClass === 'rate_limited_429') b.rateLimited += 1;
    if (e.suspectedThrottleNon429) b.suspected += 1;
  }

  return Array.from(map.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([iteration, b]) => ({
      iteration,
      displayIteration: iteration + 1,
      totalExecutions: b.total,
      executionsWithResponse: b.withResp,
      rateLimitedCount: b.rateLimited,
      rateLimitedPercent: b.withResp > 0 ? round2((b.rateLimited / b.withResp) * 100) : 0,
      suspectedThrottleCount: b.suspected,
    }));
}

export function buildQuotaTelemetrySummary(
  executions: AnalyzedExecution[],
): RateLimitQuotaSummaryEntry[] {
  const map = new Map<
    string,
    {
      family: AnalyzedExecution['rateLimitMetadata'][number]['family'];
      providerHint?: Exclude<
        AnalyzedExecution['rateLimitMetadata'][number]['providerHint'],
        undefined
      >;
      resource?: string;
      policyName?: string;
      observationCount: number;
      exhaustedCount: number;
      minLimit?: number;
      maxLimit?: number;
      minRemaining?: number;
      windowSeconds?: number;
      maxResetSecondsEstimate?: number;
      sampleHeaders: Record<string, string>;
    }
  >();

  for (const exec of executions) {
    for (const meta of exec.rateLimitMetadata) {
      const key = `${meta.family}|${meta.providerHint ?? ''}|${meta.resource ?? ''}|${meta.policyName ?? ''}`;
      let acc = map.get(key);
      if (!acc) {
        acc = {
          family: meta.family,
          ...(meta.providerHint !== undefined ? { providerHint: meta.providerHint } : {}),
          ...(meta.resource !== undefined ? { resource: meta.resource } : {}),
          ...(meta.policyName !== undefined ? { policyName: meta.policyName } : {}),
          observationCount: 0,
          exhaustedCount: 0,
          sampleHeaders: { ...meta.sourceHeaders },
        };
        map.set(key, acc);
      }

      acc.observationCount += 1;
      if (meta.remaining === 0) {
        acc.exhaustedCount += 1;
      }
      if (meta.limit !== undefined) {
        acc.minLimit = acc.minLimit === undefined ? meta.limit : Math.min(acc.minLimit, meta.limit);
        acc.maxLimit = acc.maxLimit === undefined ? meta.limit : Math.max(acc.maxLimit, meta.limit);
      }
      if (meta.remaining !== undefined) {
        acc.minRemaining =
          acc.minRemaining === undefined
            ? meta.remaining
            : Math.min(acc.minRemaining, meta.remaining);
      }
      if (meta.windowSeconds !== undefined && acc.windowSeconds === undefined) {
        acc.windowSeconds = meta.windowSeconds;
      }
      if (
        meta.resetSecondsEstimate !== undefined &&
        meta.resetSecondsEstimate !== null &&
        (acc.maxResetSecondsEstimate === undefined ||
          meta.resetSecondsEstimate > acc.maxResetSecondsEstimate)
      ) {
        acc.maxResetSecondsEstimate = meta.resetSecondsEstimate;
      }
    }
  }

  return Array.from(map.values()).sort((a, b) => {
    if (b.observationCount !== a.observationCount) {
      return b.observationCount - a.observationCount;
    }
    return compareCodeUnits(a.family, b.family);
  });
}

export function computeMetrics(
  executions: AnalyzedExecution[],
  statusDist: Record<ExecutionOutcomeClass, number>,
  retrySummary: RetryAfterSummary,
  options: {
    runDurationMs: number | null;
    incompleteAdapterCount: number;
    affectedEndpointCount: number;
    affectedFolderCount: number;
    affectedHostCount: number;
    firstRateLimitIndex: number | null;
  },
): ReliabilityMetrics {
  const totalExecutions = executions.length;
  const executionsWithResponse = executions.filter((e) => e.statusCode !== null).length;
  const timedExecutionCount = executions.filter((e) => e.responseTimeMs !== null).length;
  const headerConflictCount = executions.filter((e) => e.headerConflict).length;
  const suspectedThrottleCount = executions.filter((e) => e.suspectedThrottleNon429).length;
  const rateLimitedCount = statusDist.rate_limited_429;

  return {
    totalExecutions,
    executionsWithResponse,
    transportErrorCount: statusDist.transport_error,
    incompleteRecordCount: options.incompleteAdapterCount,
    rateLimitedCount,
    rateLimitedPercent:
      executionsWithResponse > 0 ? round2((rateLimitedCount / executionsWithResponse) * 100) : 0,
    suspectedThrottleCount,
    forbidden403Count: statusDist.auth_or_forbidden_403,
    serviceUnavailable503Count: statusDist.service_unavailable_503,
    timeout408Count: statusDist.request_timeout_408,
    other4xxCount: statusDist.client_error_4xx,
    other5xxCount: statusDist.server_error_5xx,
    successCount: statusDist.success_2xx_3xx,
    affectedEndpointCount: options.affectedEndpointCount,
    affectedFolderCount: options.affectedFolderCount,
    affectedHostCount: options.affectedHostCount,
    firstRateLimitIndex: options.firstRateLimitIndex,
    runDurationMs: options.runDurationMs,
    timedExecutionCount,
    timingCoveragePercent:
      totalExecutions > 0 ? round2((timedExecutionCount / totalExecutions) * 100) : 0,
    headerConflictCount,
    retryAfterCoveragePercent: retrySummary.coverageOn429Percent,
  };
}
