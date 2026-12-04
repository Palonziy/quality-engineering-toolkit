import { setTimeout as delay } from 'node:timers/promises';
import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
import { createSampleTemplateContext, interpolateTemplateString } from '../config/template-vars.js';
import type {
  CacheDiagnosticsSummary,
  ConsistencyPolicyDocument,
  ExecutedProbeResult,
  ExecutedSampleResult,
  ReadProbeConfig,
} from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type TlsRequestOptions,
} from './http-client.js';
import { executeReadProbeWithDeadline, type ProbeCacheStats } from './probe-poller.js';
import {
  buildUrlWithParams,
  executeSetupSteps,
  executeWriteTrigger,
  type ConcurrencyLimiter,
  type RequestBudget,
} from './write-executor.js';

function createConcurrencyLimiter(maxConcurrent: number): ConcurrencyLimiter {
  let active = 0;
  const queue: Array<() => void> = [];
  const cap = Math.max(1, maxConcurrent);

  return {
    async run<T>(fn: () => Promise<T>): Promise<T> {
      if (active >= cap) {
        await new Promise<void>((resolve) => queue.push(resolve));
      }
      active += 1;
      try {
        return await fn();
      } finally {
        active -= 1;
        const next = queue.shift();
        if (next) next();
      }
    },
  };
}

function createRequestBudget(maxTotalRequests: number): RequestBudget {
  let used = 0;
  return {
    tryConsume(): boolean {
      if (used >= maxTotalRequests) return false;
      used += 1;
      return true;
    },
  };
}

export interface SuiteExecutionResult {
  samples: ExecutedSampleResult[];
  totalHttpRequests: number;
  durationMs: number;
  cacheTelemetryByProbe: Record<string, CacheDiagnosticsSummary>;
}

function buildProbeBatches(probes: ReadProbeConfig[]): ReadProbeConfig[][] {
  const remaining = new Map(probes.map((p) => [p.name, p]));
  const completed = new Set<string>();
  const batches: ReadProbeConfig[][] = [];

  while (remaining.size > 0) {
    const batch: ReadProbeConfig[] = [];
    for (const p of remaining.values()) {
      const deps = p.dependsOn ?? [];
      if (deps.every((d) => completed.has(d))) {
        batch.push(p);
      }
    }
    if (batch.length === 0) {
      batch.push(...remaining.values());
    }
    batches.push(batch);
    for (const b of batch) {
      remaining.delete(b.name);
      completed.add(b.name);
    }
  }
  return batches;
}

async function runSampleCleanup(options: {
  policy: ConsistencyPolicyDocument;
  authMap: Map<string, ResolvedAuthMaterial>;
  runtimeVars: Record<string, string>;
  tlsOptions: TlsRequestOptions;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
}): Promise<{ status: 'passed' | 'failed'; requestsSent: number }> {
  const { policy, authMap, runtimeVars, tlsOptions, limiter, budget, abortSignal } = options;
  const cleanup = policy.scenario.cleanup;
  if (!cleanup || !cleanup.enabled) {
    return { status: 'passed', requestsSent: 0 };
  }

  const authMat = (cleanup.auth ? authMap.get(cleanup.auth) : authMap.get('default')) ?? {
    headers: {},
    queryParams: {},
    secretValues: [],
  };
  await authMat.refreshIfExpired?.();

  let consumedBudget = false;
  try {
    const url = buildUrlWithParams(
      policy.target.baseUrl,
      cleanup.path,
      runtimeVars,
      cleanup.query,
      authMat.queryParams,
    );
    assertUrlSafetyPreFlight(
      url.toString(),
      policy.safety,
      policy.target.environment,
      'cleanup.url',
    );
    const pinned = await verifyTargetAddressPreConnect(
      url.toString(),
      policy.safety,
      policy.target.environment,
    );
    const headers: Record<string, string> = {
      accept: 'application/json, text/plain, */*',
      ...authMat.headers,
    };
    for (const [hk, hv] of Object.entries(cleanup.headers ?? {})) {
      headers[hk.toLowerCase()] = interpolateTemplateString(hv, runtimeVars, false);
    }

    if (budget && !budget.tryConsume()) {
      return { status: 'failed', requestsSent: 0 };
    }
    consumedBudget = true;

    const timeoutSig = AbortSignal.timeout(cleanup.timeoutMs);
    const signal = abortSignal ? AbortSignal.any([abortSignal, timeoutSig]) : timeoutSig;
    const dispatch = () =>
      dispatchPinnedHttpRequest({
        url,
        method: cleanup.method,
        headers,
        signal,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress: pinned,
        tlsOptions,
      });
    const res = limiter ? await limiter.run(dispatch) : await dispatch();
    return {
      status: cleanup.expectedStatus.includes(res.status) ? 'passed' : 'failed',
      requestsSent: 1,
    };
  } catch {
    return { status: 'failed', requestsSent: consumedBudget ? 1 : 0 };
  }
}

async function executeSingleSample(options: {
  sampleIndex: number;
  policy: ConsistencyPolicyDocument;
  authMap: Map<string, ResolvedAuthMaterial>;
  batches: ReadProbeConfig[][];
  tlsOptions: TlsRequestOptions;
  redact: boolean;
  limiter: ConcurrencyLimiter;
  budget: RequestBudget;
  abortSignal?: AbortSignal;
}): Promise<{
  sample: ExecutedSampleResult;
  requestsSent: number;
  cacheStatsByProbe: Record<string, ProbeCacheStats>;
}> {
  const {
    sampleIndex,
    policy,
    authMap,
    batches,
    tlsOptions,
    redact,
    limiter,
    budget,
    abortSignal,
  } = options;
  const templateVars = createSampleTemplateContext(sampleIndex);
  const sampleId = `${policy.scenario.id}#${String(sampleIndex)}`;
  const startedAtIso = new Date().toISOString();
  let requestsSent = 0;

  let setupVars: Record<string, string> = {};
  let setupTypedVars: Record<string, unknown> = {};
  let setupFailedOutcome: ExecutedSampleResult['write'] | undefined;

  if (policy.scenario.setup && policy.scenario.setup.length > 0) {
    const setupRes = await executeSetupSteps({
      steps: policy.scenario.setup,
      policy,
      authMap,
      templateVars,
      tlsOptions,
      redact,
      limiter,
      budget,
      ...(abortSignal ? { abortSignal } : {}),
    });
    requestsSent += setupRes.requestsSent;
    if (!setupRes.ok) {
      setupFailedOutcome = setupRes.failedOutcome;
    } else {
      setupVars = setupRes.extractedVars;
      setupTypedVars = setupRes.extractedTypedVars;
    }
  }

  const combinedInputVars: Record<string, string> = {
    ...templateVars,
    ...setupVars,
  };

  let writeOutcome: Awaited<ReturnType<typeof executeWriteTrigger>>;
  if (setupFailedOutcome) {
    writeOutcome = {
      writeResult: setupFailedOutcome,
      writeEndNs: process.hrtime.bigint(),
      extractedVars: {},
      extractedTypedVars: {},
      writeEtag: null,
      requestsSent: 0,
    };
  } else if (policy.scenario.write) {
    writeOutcome = await executeWriteTrigger({
      writeCfg: policy.scenario.write,
      policy,
      authMap,
      templateVars: combinedInputVars,
      tlsOptions,
      redact,
      limiter,
      budget,
      ...(abortSignal ? { abortSignal } : {}),
    });
    requestsSent += writeOutcome.requestsSent;
  } else {
    writeOutcome = {
      writeResult: {
        executed: false,
        outcome: 'skipped_readonly',
        status: null,
        durationMs: null,
        extractedKeys: [],
        errorMessage: null,
      },
      writeEndNs: process.hrtime.bigint(),
      extractedVars: {},
      extractedTypedVars: {},
      writeEtag: null,
      requestsSent: 0,
    };
  }

  const runtimeVars: Record<string, string> = {
    ...combinedInputVars,
    ...writeOutcome.extractedVars,
  };
  const runtimeTypedVars: Record<string, unknown> = {
    ...setupTypedVars,
    ...writeOutcome.extractedTypedVars,
  };

  const probeResults: Record<string, ExecutedProbeResult> = {};
  const cacheStatsByProbe: Record<string, ProbeCacheStats> = {};
  const writeOk =
    writeOutcome.writeResult.outcome === 'success' ||
    writeOutcome.writeResult.outcome === 'skipped_readonly';

  try {
    if (!writeOk) {
      for (const probe of policy.scenario.probes) {
        probeResults[probe.name] = {
          probeName: probe.name,
          outcome: 'skipped_write_failed',
          sloMet: null,
          convergenceMs: null,
          attempts: 0,
          transientCount: 0,
          pollStartedOffsetMs: 0,
          lastObservedStatus: null,
          lastStaleSummary: null,
          failureReason: 'Skipped because write trigger or identity extraction failed.',
          monotonicityEvent: null,
          milestones: [],
        };
      }
    } else {
      for (const batch of batches) {
        const snapshotVars = { ...runtimeVars };
        const snapshotTypedVars = { ...runtimeTypedVars };
        const batchOutputs = await Promise.all(
          batch.map(async (probe) => {
            const deps = probe.dependsOn ?? [];
            const failedDep = deps.find((d) => {
              const dr = probeResults[d];
              return (
                !dr ||
                (dr.outcome !== 'converged_within_slo' && dr.outcome !== 'converged_slo_breached')
              );
            });

            if (failedDep) {
              probeResults[probe.name] = {
                probeName: probe.name,
                outcome: 'skipped_dependency_failed',
                sloMet: null,
                convergenceMs: null,
                attempts: 0,
                transientCount: 0,
                pollStartedOffsetMs: 0,
                lastObservedStatus: null,
                lastStaleSummary: null,
                failureReason: `Skipped because dependency probe "${failedDep}" did not converge.`,
                monotonicityEvent: null,
                milestones: [],
              };
              return null;
            }

            const out = await executeReadProbeWithDeadline({
              probe,
              policy,
              authMap,
              runtimeVars: snapshotVars,
              runtimeTypedVars: snapshotTypedVars,
              writeEndNs: writeOutcome.writeEndNs,
              writeEtag: writeOutcome.writeEtag,
              tlsOptions,
              redact,
              limiter,
              budget,
              ...(abortSignal ? { abortSignal } : {}),
            });
            probeResults[probe.name] = out.result;
            return out;
          }),
        );
        for (const out of batchOutputs) {
          if (!out) continue;
          requestsSent += out.requestsSent;
          Object.assign(runtimeVars, out.extractedVars);
          Object.assign(runtimeTypedVars, out.extractedTypedVars);
          if (out.cacheStats) {
            cacheStatsByProbe[out.result.probeName] = out.cacheStats;
          }
        }
      }
    }
  } finally {
    // Cleanup only runs if configured & enabled and write actually executed or readonly cleanup wanted
    let cleanupStatus: ExecutedSampleResult['cleanupStatus'] = 'not_configured';
    if (policy.scenario.cleanup?.enabled) {
      if (
        writeOutcome.writeResult.executed &&
        writeOutcome.writeResult.outcome === 'failed_status'
      ) {
        cleanupStatus = 'skipped';
      } else {
        const cleanRes = await runSampleCleanup({
          policy,
          authMap,
          runtimeVars,
          tlsOptions,
          limiter,
          budget,
          ...(abortSignal ? { abortSignal } : {}),
        });
        requestsSent += cleanRes.requestsSent;
        cleanupStatus = cleanRes.status;
      }
    }
    // Attach cleanup status via outer return reference below
    Object.assign(runtimeVars, { __cleanupStatus: cleanupStatus });
  }

  const cleanupStatus = (runtimeVars['__cleanupStatus'] ??
    'not_configured') as ExecutedSampleResult['cleanupStatus'];

  return {
    sample: {
      sampleIndex,
      sampleId,
      startedAtIso,
      write: writeOutcome.writeResult,
      probes: probeResults,
      cleanupStatus,
    },
    requestsSent,
    cacheStatsByProbe,
  };
}

function mergeProbeCacheStats(
  acc: Map<
    string,
    {
      cacheHitCount: number;
      cacheMissCount: number;
      conditional304Count: number;
      maxObservedAgeSec: number | null;
      etags: Set<string>;
      headerSignals: Record<string, number>;
    }
  >,
  sampleCache: Record<string, ProbeCacheStats>,
): void {
  for (const [probeName, stats] of Object.entries(sampleCache)) {
    let bucket = acc.get(probeName);
    if (!bucket) {
      bucket = {
        cacheHitCount: 0,
        cacheMissCount: 0,
        conditional304Count: 0,
        maxObservedAgeSec: null,
        etags: new Set<string>(),
        headerSignals: {},
      };
      acc.set(probeName, bucket);
    }
    bucket.cacheHitCount += stats.cacheHitCount;
    bucket.cacheMissCount += stats.cacheMissCount;
    bucket.conditional304Count += stats.conditional304Count;
    if (stats.maxObservedAgeSec !== null) {
      bucket.maxObservedAgeSec =
        bucket.maxObservedAgeSec === null
          ? stats.maxObservedAgeSec
          : Math.max(bucket.maxObservedAgeSec, stats.maxObservedAgeSec);
    }
    for (const et of stats.etags) bucket.etags.add(et);
    for (const [hk, cnt] of Object.entries(stats.headerSignals)) {
      bucket.headerSignals[hk] = (bucket.headerSignals[hk] ?? 0) + cnt;
    }
  }
}

export async function executeConsistencySuite(
  policy: ConsistencyPolicyDocument,
  authMap: Map<string, ResolvedAuthMaterial>,
  options: { redact?: boolean; abortSignal?: AbortSignal } = {},
): Promise<SuiteExecutionResult> {
  const redact = options.redact ?? true;
  const tlsOptions = loadTlsRequestOptions(policy.safety.tls);
  const batches = buildProbeBatches(policy.scenario.probes);
  const limiter = createConcurrencyLimiter(policy.safety.requestConcurrency);
  const budget = createRequestBudget(policy.safety.maxTotalRequests);
  const totalSamples = policy.scenario.samples;
  const samples: Array<ExecutedSampleResult | undefined> = new Array<
    ExecutedSampleResult | undefined
  >(totalSamples);

  const suiteStartNs = process.hrtime.bigint();
  let totalHttpRequests = 0;
  let nextSampleIdx = 0;
  let nextDispatchTimeNs = suiteStartNs;
  const cacheAcc = new Map<
    string,
    {
      cacheHitCount: number;
      cacheMissCount: number;
      conditional304Count: number;
      maxObservedAgeSec: number | null;
      etags: Set<string>;
      headerSignals: Record<string, number>;
    }
  >();

  const workerCount = Math.min(policy.scenario.sampleConcurrency, totalSamples);

  async function paceSampleLaunch(): Promise<boolean> {
    if (policy.scenario.sampleDelayMs <= 0) return true;
    const intervalNs = BigInt(policy.scenario.sampleDelayMs) * 1_000_000n;
    const nowNs = process.hrtime.bigint();
    const scheduledNs = nowNs > nextDispatchTimeNs ? nowNs : nextDispatchTimeNs;
    nextDispatchTimeNs = scheduledNs + intervalNs;
    const waitMs = Number(scheduledNs - nowNs) / 1_000_000;
    if (waitMs > 0.5) {
      try {
        await delay(
          Math.ceil(waitMs),
          undefined,
          options.abortSignal ? { signal: options.abortSignal } : {},
        );
      } catch {
        return false;
      }
    }
    return true;
  }

  async function worker(): Promise<void> {
    while (nextSampleIdx < totalSamples) {
      if (options.abortSignal?.aborted) break;
      const idx = nextSampleIdx;
      nextSampleIdx += 1;

      if (idx > 0) {
        const proceeded = await paceSampleLaunch();
        if (!proceeded) break;
      }

      const out = await executeSingleSample({
        sampleIndex: idx + 1,
        policy,
        authMap,
        batches,
        tlsOptions,
        redact,
        limiter,
        budget,
        ...(options.abortSignal ? { abortSignal: options.abortSignal } : {}),
      });
      samples[idx] = out.sample;
      totalHttpRequests += out.requestsSent;
      mergeProbeCacheStats(cacheAcc, out.cacheStatsByProbe);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  const durationMs = Number(process.hrtime.bigint() - suiteStartNs) / 1_000_000;

  const cacheTelemetryByProbe: Record<string, CacheDiagnosticsSummary> = {};
  for (const [probeName, b] of cacheAcc.entries()) {
    cacheTelemetryByProbe[probeName] = {
      cacheHitCount: b.cacheHitCount,
      cacheMissCount: b.cacheMissCount,
      conditional304Count: b.conditional304Count,
      maxObservedAgeSec: b.maxObservedAgeSec,
      distinctEtagsCount: b.etags.size,
      headerSignals: b.headerSignals,
    };
  }

  return {
    samples: samples.filter((s): s is ExecutedSampleResult => s !== undefined),
    totalHttpRequests,
    durationMs,
    cacheTelemetryByProbe,
  };
}
