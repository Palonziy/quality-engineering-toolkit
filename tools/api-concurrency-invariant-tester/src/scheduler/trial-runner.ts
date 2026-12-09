import { randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { resolveAllAuthMaterial, type ResolvedAuthMaterial } from '../auth/auth-provider.js';
import { createTrialTemplateContext } from '../config/template-vars.js';
import type {
  ConcurrentOperationConfig,
  OperationRecord,
  RacePolicyDocument,
  RaceReport,
  TrialRecord,
  TrialVerdict,
} from '../domain/types.js';
import { buildRaceReport } from '../metrics/stats-aggregator.js';
import { formatSafeSummary } from '../security/redaction.js';
import {
  assertPolicySafetyPreFlight,
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import { classifyHttpOperation, extractOperationFields } from '../verifier/classifier.js';
import { evaluateInvariants } from '../verifier/invariant-engine.js';
import { reconcileUnknownOutcomes } from '../verifier/reconciler.js';
import {
  abortableDelay,
  executeCleanupStep,
  executeSetupSteps,
  executeStateCheck,
  resolveHttpSpecMaterial,
  type ExecutedRequestContext,
} from '../verifier/state-fetcher.js';
import { ReleaseBarrier, RequestBudget } from './barrier.js';
import {
  createPinnedLookup,
  dispatchPinnedHttpRequest,
  getSniServername,
  loadTlsRequestOptions,
  type HttpDispatchResult,
  type LoadedTlsOptions,
} from './http1-client.js';
import { executeHttp1LastByteBatch } from './http1-last-byte.js';
import { executeHttp2SinglePacketBatch, type BatchHttpRequestItem } from './http2-single-packet.js';

export interface RunRaceOptions {
  allowWrites?: boolean;
  policyBaseDir?: string;
  initialSecretValues?: ReadonlyArray<string>;
  signal?: AbortSignal;
  env?: Record<string, string | undefined>;
}

interface PreparedOperation {
  opId: string;
  workerIndex: number;
  iterationIndex: number;
  idempotencyKey?: string;
  item: BatchHttpRequestItem;
}

function mutatePayloadField(
  baseBody: unknown,
  fieldPath: string | undefined,
  mutationValue: string,
): unknown {
  if (!fieldPath || baseBody === null || typeof baseBody !== 'object' || Array.isArray(baseBody)) {
    return baseBody;
  }
  const clone = structuredClone(baseBody) as Record<string, unknown>;
  const parts = fieldPath
    .replace(/^\$\.?/, '')
    .split('.')
    .filter(Boolean);
  if (parts.length === 0) {
    return clone;
  }
  let cursor: Record<string, unknown> = clone;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (!key) continue;
    const next = cursor[key];
    if (next === null || typeof next !== 'object' || Array.isArray(next)) {
      return clone;
    }
    cursor = next as Record<string, unknown>;
  }
  const leaf = parts[parts.length - 1];
  if (leaf) {
    cursor[leaf] = mutationValue;
  }
  return clone;
}

function injectIdempotencyBodyField(
  baseBody: unknown,
  bodyField: string | undefined,
  key: string,
): unknown {
  if (!bodyField || baseBody === null || typeof baseBody !== 'object' || Array.isArray(baseBody)) {
    return baseBody;
  }
  const clone = structuredClone(baseBody) as Record<string, unknown>;
  clone[bodyField] = key;
  return clone;
}

async function prepareIterationOperations(params: {
  operation: ConcurrentOperationConfig;
  workers: number;
  iterationIndex: number;
  trialSharedKey: string;
  ctx: ExecutedRequestContext;
}): Promise<PreparedOperation[]> {
  const { operation, workers, iterationIndex, trialSharedKey, ctx } = params;
  const prepared: PreparedOperation[] = [];

  for (let w = 0; w < workers; w += 1) {
    const opId = `w${String(w)}-i${String(iterationIndex)}`;
    let idempotencyKey: string | undefined;
    let overrideBody: unknown = undefined;
    const overrideHeaders: Record<string, string> = {};

    const idem = operation.idempotency;
    if (idem && idem.mode !== 'none') {
      if (idem.mode === 'same-key' || idem.mode === 'same-key-different-payload') {
        idempotencyKey = trialSharedKey;
      } else {
        idempotencyKey = `${trialSharedKey}-${opId}-${randomUUID().slice(0, 8)}`;
      }
      overrideHeaders[idem.headerName] = idempotencyKey;
      if (idem.bodyField) {
        overrideBody = injectIdempotencyBodyField(operation.body, idem.bodyField, idempotencyKey);
      }
      if (idem.mode === 'same-key-different-payload' && w > 0) {
        overrideBody = mutatePayloadField(
          overrideBody !== undefined ? overrideBody : operation.body,
          idem.mutateField,
          `mutated-${opId}`,
        );
      }
    }

    const perOpVars: Record<string, string> = {
      ...ctx.templateVars,
      WORKER_INDEX: String(w),
      ITERATION_INDEX: String(iterationIndex),
      OP_ID: opId,
      ...(idempotencyKey !== undefined ? { IDEMPOTENCY_KEY: idempotencyKey } : {}),
    };
    const perOpTypedVars: Record<string, unknown> = {
      ...ctx.runtimeTypedVars,
      WORKER_INDEX: w,
      ITERATION_INDEX: iterationIndex,
      OP_ID: opId,
      ...(idempotencyKey !== undefined ? { IDEMPOTENCY_KEY: idempotencyKey } : {}),
    };

    const row = operation.workerData?.[w % operation.workerData.length];
    if (row) {
      for (const [k, v] of Object.entries(row)) {
        perOpVars[k] = String(v);
        perOpTypedVars[k] = v;
      }
    }

    const poolAuthName = operation.authPool
      ? operation.authPool[w % operation.authPool.length]
      : undefined;

    const perOpCtx: ExecutedRequestContext = {
      ...ctx,
      templateVars: perOpVars,
      runtimeTypedVars: perOpTypedVars,
    };

    const material = await resolveHttpSpecMaterial(
      operation,
      perOpCtx,
      overrideBody,
      overrideHeaders,
      poolAuthName,
    );

    prepared.push({
      opId,
      workerIndex: w,
      iterationIndex,
      ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      item: {
        url: material.url,
        method: operation.method,
        headers: material.headers,
        ...(material.bodyText !== undefined ? { body: material.bodyText } : {}),
        timeoutMs: operation.timeoutMs,
      },
    });
  }

  return prepared;
}

async function runSingleTrial(params: {
  trialIndex: number;
  policy: RacePolicyDocument;
  policyBaseDir: string;
  authMap: Map<string, ResolvedAuthMaterial>;
  tlsOptions: LoadedTlsOptions;
  budget: RequestBudget;
  secretSet: Set<string>;
  pinnedTarget: VerifiedTargetAddress | null;
  keepAliveAgent: http.Agent | https.Agent;
  parentSignal?: AbortSignal;
}): Promise<TrialRecord> {
  const {
    trialIndex,
    policy,
    policyBaseDir,
    authMap,
    tlsOptions,
    budget,
    secretSet,
    pinnedTarget,
    keepAliveAgent,
    parentSignal,
  } = params;

  const trialId = `trial-${String(trialIndex + 1)}-${randomUUID().slice(0, 8)}`;
  const startedAtIso = new Date().toISOString();
  const trialStartMs = performance.now();
  const concurrency = policy.scenario.concurrency;

  const trialAbort = new AbortController();
  const timeoutState = { timedOut: false };
  const trialTimer = setTimeout(() => {
    timeoutState.timedOut = true;
    trialAbort.abort();
  }, concurrency.trialTimeoutMs);

  const onParentAbort = (): void => {
    trialAbort.abort();
  };
  if (parentSignal) {
    if (parentSignal.aborted) {
      trialAbort.abort();
    } else {
      parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  const templateVars = createTrialTemplateContext(trialIndex);
  const ctx: ExecutedRequestContext = {
    policy,
    policyBaseDir,
    authMap,
    templateVars,
    runtimeTypedVars: {
      TRIAL_INDEX: trialIndex,
      TRIAL_UUID: templateVars['TRIAL_UUID'] ?? '',
    },
    tlsOptions,
    budget,
    secretSet,
    agent: keepAliveAgent,
    signal: trialAbort.signal,
  };

  let preconditionStatus: TrialRecord['preconditionStatus'] = 'not_configured';
  let cleanupStatus: TrialRecord['cleanupStatus'];

  const operations: OperationRecord[] = [];
  const iterationSkews: number[] = [];

  try {
    const setupRes = await executeSetupSteps(policy.scenario.setup, ctx);
    if (!setupRes.passed) {
      preconditionStatus = 'failed';
      cleanupStatus = await executeCleanupStep(policy.scenario.cleanup, ctx);
      return {
        trialIndex,
        trialId,
        startedAtIso,
        durationMs: Math.round((performance.now() - trialStartMs) * 100) / 100,
        releaseMode: concurrency.releaseMode,
        clientStartSkewMs: 0,
        preconditionStatus,
        operations,
        invariantResults: [],
        cleanupStatus,
        trialVerdict: 'precondition_failed',
        verdictReason: setupRes.errorMessage,
      };
    }

    const initialCheck = await executeStateCheck(policy.scenario.initialState, ctx, 'initialState');
    if (policy.scenario.initialState) {
      preconditionStatus = initialCheck.snapshot.passed ? 'passed' : 'failed';
    }

    if (!initialCheck.snapshot.passed) {
      cleanupStatus = await executeCleanupStep(policy.scenario.cleanup, ctx);
      return {
        trialIndex,
        trialId,
        startedAtIso,
        durationMs: Math.round((performance.now() - trialStartMs) * 100) / 100,
        releaseMode: concurrency.releaseMode,
        clientStartSkewMs: 0,
        preconditionStatus,
        initialState: initialCheck.snapshot,
        operations,
        invariantResults: [],
        cleanupStatus,
        trialVerdict: 'precondition_failed',
        verdictReason: initialCheck.snapshot.errorMessage,
      };
    }

    const trialSharedKey = `idem-${trialId}`;

    for (let iter = 0; iter < concurrency.iterationsPerWorker; iter += 1) {
      if (trialAbort.signal.aborted) {
        break;
      }

      const prepared = await prepareIterationOperations({
        operation: policy.scenario.operation,
        workers: concurrency.workers,
        iterationIndex: iter,
        trialSharedKey,
        ctx,
      });

      ctx.budget.consume(prepared.length);

      let dispatches: HttpDispatchResult[];
      if (concurrency.releaseMode === 'http2-single-packet') {
        dispatches = await executeHttp2SinglePacketBatch(
          prepared.map((p) => p.item),
          {
            safety: policy.safety,
            environment: policy.target.environment,
            tlsOptions,
            signal: trialAbort.signal,
          },
        );
      } else if (concurrency.releaseMode === 'http1-last-byte') {
        dispatches = await executeHttp1LastByteBatch(
          prepared.map((p) => p.item),
          {
            safety: policy.safety,
            environment: policy.target.environment,
            tlsOptions,
            signal: trialAbort.signal,
          },
        );
      } else {
        const barrier = new ReleaseBarrier(prepared.length);
        dispatches = await Promise.all(
          prepared.map(async (p) => {
            if (concurrency.synchronizedStart) {
              await barrier.arriveAndWait(trialAbort.signal);
            }
            return dispatchPinnedHttpRequest({
              url: p.item.url,
              method: p.item.method,
              headers: p.item.headers,
              ...(p.item.body !== undefined ? { body: p.item.body } : {}),
              timeoutMs: p.item.timeoutMs,
              safety: policy.safety,
              environment: policy.target.environment,
              tlsOptions,
              pinnedAddress: pinnedTarget,
              agent: keepAliveAgent,
              budget: ctx.budget,
              signal: trialAbort.signal,
            });
          }),
        );
      }

      const iterStartTimestamps: number[] = [];
      const secrets = Array.from(secretSet);
      for (let i = 0; i < prepared.length; i += 1) {
        const meta = prepared[i];
        const dispatch = dispatches[i];
        if (!meta || !dispatch) {
          continue;
        }
        iterStartTimestamps.push(dispatch.invokedAtMs);
        const classification = classifyHttpOperation(dispatch, policy.scenario.operation);
        const extracted = extractOperationFields(dispatch, policy.scenario.operation.extract);
        const opRecord: OperationRecord = {
          opId: meta.opId,
          workerIndex: meta.workerIndex,
          iterationIndex: meta.iterationIndex,
          invokedAtMs: Math.round(dispatch.invokedAtMs * 100) / 100,
          completedAtMs: Math.round(dispatch.completedAtMs * 100) / 100,
          latencyMs: Math.round((dispatch.completedAtMs - dispatch.invokedAtMs) * 100) / 100,
          ...(meta.idempotencyKey !== undefined ? { idempotencyKey: meta.idempotencyKey } : {}),
          httpStatus: dispatch.status,
          classification,
          extracted,
          ...(dispatch.transportError
            ? {
                errorSummary: formatSafeSummary(dispatch.transportError, true, secrets),
              }
            : {}),
        };
        operations.push(opRecord);
      }

      if (iterStartTimestamps.length > 1) {
        const skew = Math.max(...iterStartTimestamps) - Math.min(...iterStartTimestamps);
        iterationSkews.push(skew);
      }
    }

    const reconcileRes = await reconcileUnknownOutcomes(
      operations,
      policy.scenario.reconcile,
      ctx,
      policy.scenario.invariants,
    );

    const finalCheck = await executeStateCheck(policy.scenario.finalState, ctx, 'finalState');

    const secretsNow = Array.from(secretSet);
    const invariantResults = evaluateInvariants(policy.scenario.invariants, {
      operations,
      ...(policy.scenario.initialState ? { initialState: initialCheck.snapshot } : {}),
      initialStateHeaders: initialCheck.headers,
      initialStateJson: initialCheck.parsedJson,
      initialStateHasJson: initialCheck.hasValidJson,
      ...(policy.scenario.finalState ? { finalState: finalCheck.snapshot } : {}),
      finalStateHeaders: finalCheck.headers,
      finalStateJson: finalCheck.parsedJson,
      finalStateHasJson: finalCheck.hasValidJson,
      reconcileEffectCount: reconcileRes.summary.observedEffectCount,
      runtimeVars: ctx.templateVars,
      runtimeTypedVars: ctx.runtimeTypedVars,
      secretValues: secretsNow,
    });

    cleanupStatus = await executeCleanupStep(policy.scenario.cleanup, ctx);

    const clientStartSkewMs =
      iterationSkews.length > 0 ? Math.round(Math.max(...iterationSkews) * 100) / 100 : 0;

    let trialVerdict: TrialVerdict = 'passed';
    let verdictReason: string | null = null;

    if (parentSignal?.aborted || timeoutState.timedOut) {
      trialVerdict = 'cancelled';
      verdictReason = timeoutState.timedOut ? 'Trial timed out' : 'Run cancelled';
    } else if (invariantResults.some((r) => !r.passed && !r.inconclusive)) {
      const failedInv = invariantResults.find((r) => !r.passed && !r.inconclusive);
      trialVerdict = 'invariant_violated';
      verdictReason = failedInv?.message ?? 'Business invariant violated';
    } else if (policy.scenario.finalState && !finalCheck.snapshot.passed) {
      trialVerdict = 'inconclusive';
      verdictReason = finalCheck.snapshot.errorMessage ?? 'finalState check failed';
    } else if (invariantResults.some((r) => !r.passed && r.inconclusive)) {
      const inc = invariantResults.find((r) => !r.passed && r.inconclusive);
      trialVerdict = 'inconclusive';
      verdictReason = inc?.message ?? 'Invariant evaluation inconclusive';
    }

    return {
      trialIndex,
      trialId,
      startedAtIso,
      durationMs: Math.round((performance.now() - trialStartMs) * 100) / 100,
      releaseMode: concurrency.releaseMode,
      clientStartSkewMs,
      preconditionStatus,
      ...(policy.scenario.initialState ? { initialState: initialCheck.snapshot } : {}),
      operations,
      ...(policy.scenario.finalState ? { finalState: finalCheck.snapshot } : {}),
      ...(reconcileRes.summary.unknownCount > 0 || reconcileRes.summary.observedEffectCount !== null
        ? { reconciliationSummary: reconcileRes.summary }
        : {}),
      invariantResults,
      cleanupStatus,
      trialVerdict,
      verdictReason,
    };
  } catch (err) {
    cleanupStatus = await executeCleanupStep(policy.scenario.cleanup, ctx);
    const msg = err instanceof Error ? err.message : 'Unexpected trial error';
    return {
      trialIndex,
      trialId,
      startedAtIso,
      durationMs: Math.round((performance.now() - trialStartMs) * 100) / 100,
      releaseMode: concurrency.releaseMode,
      clientStartSkewMs: 0,
      preconditionStatus,
      operations,
      invariantResults: [],
      cleanupStatus,
      trialVerdict: parentSignal?.aborted || timeoutState.timedOut ? 'cancelled' : 'error',
      verdictReason: formatSafeSummary(msg, true, Array.from(secretSet)),
    };
  } finally {
    clearTimeout(trialTimer);
    if (parentSignal) {
      parentSignal.removeEventListener('abort', onParentAbort);
    }
  }
}

export async function executeRaceSuite(
  policy: RacePolicyDocument,
  options: RunRaceOptions = {},
): Promise<RaceReport> {
  const allowWrites = options.allowWrites ?? false;
  assertPolicySafetyPreFlight(policy, { allowWrites });

  const env = options.env ?? process.env;
  const policyBaseDir = options.policyBaseDir ?? process.cwd();
  const secretSet = new Set<string>(options.initialSecretValues ?? []);
  const authMap = await resolveAllAuthMaterial(policy, env, {
    policyBaseDir,
    secretSink: secretSet,
  });
  const tlsOptions = loadTlsRequestOptions(policy.safety.tls, policyBaseDir);

  const pinnedTarget = await verifyTargetAddressPreConnect(
    policy.target.baseUrl,
    policy.safety,
    policy.target.environment,
  );
  const parsedTarget = new URL(policy.target.baseUrl);
  const isHttps = parsedTarget.protocol === 'https:';
  const lookup = createPinnedLookup(pinnedTarget);
  const sni = isHttps ? getSniServername(parsedTarget.hostname) : undefined;
  const maxSockets = Math.max(10, policy.scenario.concurrency.workers + 2);

  const keepAliveAgent: http.Agent | https.Agent = isHttps
    ? new https.Agent({
        keepAlive: true,
        maxSockets,
        ...(lookup ? { lookup } : {}),
        ...(sni !== undefined ? { servername: sni } : {}),
        rejectUnauthorized: tlsOptions.rejectUnauthorized,
        ...(tlsOptions.ca ? { ca: tlsOptions.ca } : {}),
        ...(tlsOptions.cert ? { cert: tlsOptions.cert } : {}),
        ...(tlsOptions.key ? { key: tlsOptions.key } : {}),
      })
    : new http.Agent({
        keepAlive: true,
        maxSockets,
        ...(lookup ? { lookup } : {}),
      });

  const budget = new RequestBudget(policy.safety.maxTotalRequests);
  const suiteStartMs = performance.now();
  const trials: TrialRecord[] = [];
  const warnings: string[] = [];

  if (policy.scenario.concurrency.releaseMode === 'http2-single-packet') {
    warnings.push(
      'http2-single-packet multiplexes streams with final-byte cork/flush over one HTTP/2 session; server-side arrival still depends on TLS record and kernel socket buffering.',
    );
  }

  try {
    for (let t = 0; t < policy.scenario.concurrency.trials; t += 1) {
      if (options.signal?.aborted) {
        break;
      }

      const trial = await runSingleTrial({
        trialIndex: t,
        policy,
        policyBaseDir,
        authMap,
        tlsOptions,
        budget,
        secretSet,
        pinnedTarget,
        keepAliveAgent,
        ...(options.signal ? { parentSignal: options.signal } : {}),
      });
      trials.push(trial);

      if (
        t + 1 < policy.scenario.concurrency.trials &&
        policy.scenario.concurrency.interTrialDelayMs > 0 &&
        !options.signal?.aborted
      ) {
        await abortableDelay(policy.scenario.concurrency.interTrialDelayMs, options.signal);
      }
    }
  } finally {
    keepAliveAgent.destroy();
  }

  const totalDurationMs = performance.now() - suiteStartMs;

  return buildRaceReport({
    policy,
    writesEnabled: allowWrites,
    trials,
    totalHttpRequests: budget.getUsed(),
    totalDurationMs,
    warnings,
  });
}
