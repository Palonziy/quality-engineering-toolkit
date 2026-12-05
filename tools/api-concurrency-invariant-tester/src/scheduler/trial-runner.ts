import { randomUUID } from 'node:crypto';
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
import { assertPolicySafetyPreFlight } from '../security/safety-guards.js';
import { classifyHttpOperation, extractOperationFields } from '../verifier/classifier.js';
import { evaluateInvariants } from '../verifier/invariant-engine.js';
import { reconcileUnknownOutcomes } from '../verifier/reconciler.js';
import {
  executeCleanupStep,
  executeSetupSteps,
  executeStateCheck,
  resolveHttpSpecMaterial,
  type ExecutedRequestContext,
} from '../verifier/state-fetcher.js';
import { ReleaseBarrier, RequestBudget } from './barrier.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type HttpDispatchResult,
  type LoadedTlsOptions,
} from './http1-client.js';
import { executeHttp1LastByteBatch } from './http1-last-byte.js';
import { executeHttp2SinglePacketBatch, type BatchHttpRequestItem } from './http2-single-packet.js';

export interface RunRaceOptions {
  allowWrites?: boolean;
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
  clone[fieldPath] = mutationValue;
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
      if (idem.mode === 'same-key-different-payload') {
        overrideBody = mutatePayloadField(
          overrideBody !== undefined ? overrideBody : operation.body,
          idem.mutateField,
          `mutated-${opId}`,
        );
      }
    }

    const material = await resolveHttpSpecMaterial(operation, ctx, overrideBody, overrideHeaders);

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
  authMap: Map<string, ResolvedAuthMaterial>;
  tlsOptions: LoadedTlsOptions;
  budget: RequestBudget;
  secretValues: string[];
  parentSignal?: AbortSignal;
}): Promise<TrialRecord> {
  const { trialIndex, policy, authMap, tlsOptions, budget, secretValues, parentSignal } = params;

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
    authMap,
    templateVars,
    tlsOptions,
    budget,
    secretValues,
    signal: trialAbort.signal,
  };

  let preconditionStatus: TrialRecord['preconditionStatus'] = 'not_configured';
  let cleanupStatus: TrialRecord['cleanupStatus'];

  const operations: OperationRecord[] = [];
  const startTimestamps: number[] = [];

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
              signal: trialAbort.signal,
            });
          }),
        );
      }

      for (let i = 0; i < prepared.length; i += 1) {
        const meta = prepared[i];
        const dispatch = dispatches[i];
        if (!meta || !dispatch) {
          continue;
        }
        startTimestamps.push(dispatch.invokedAtMs);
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
                errorSummary: formatSafeSummary(dispatch.transportError, true, secretValues),
              }
            : {}),
        };
        operations.push(opRecord);
      }
    }

    const reconcileRes = await reconcileUnknownOutcomes(operations, policy.scenario.reconcile, ctx);

    const finalCheck = await executeStateCheck(policy.scenario.finalState, ctx, 'finalState');

    const invariantResults = evaluateInvariants(policy.scenario.invariants, {
      operations,
      ...(policy.scenario.initialState ? { initialState: initialCheck.snapshot } : {}),
      initialStateJson: initialCheck.parsedJson,
      initialStateHasJson: initialCheck.hasValidJson,
      ...(policy.scenario.finalState ? { finalState: finalCheck.snapshot } : {}),
      finalStateJson: finalCheck.parsedJson,
      finalStateHasJson: finalCheck.hasValidJson,
      reconcileEffectCount: reconcileRes.summary.observedEffectCount,
    });

    cleanupStatus = await executeCleanupStep(policy.scenario.cleanup, ctx);

    const clientStartSkewMs =
      startTimestamps.length > 1
        ? Math.round((Math.max(...startTimestamps) - Math.min(...startTimestamps)) * 100) / 100
        : 0;

    let trialVerdict: TrialVerdict = 'passed';
    let verdictReason: string | null = null;

    if (parentSignal?.aborted || timeoutState.timedOut) {
      trialVerdict = 'cancelled';
      verdictReason = timeoutState.timedOut ? 'Trial timed out' : 'Run cancelled';
    } else if (policy.scenario.finalState && !finalCheck.snapshot.passed) {
      trialVerdict = 'inconclusive';
      verdictReason = finalCheck.snapshot.errorMessage ?? 'finalState check failed';
    } else if (invariantResults.some((r) => !r.passed && r.inconclusive)) {
      const inc = invariantResults.find((r) => !r.passed && r.inconclusive);
      trialVerdict = 'inconclusive';
      verdictReason = inc?.message ?? 'Invariant evaluation inconclusive';
    } else if (invariantResults.some((r) => !r.passed)) {
      const failedInv = invariantResults.find((r) => !r.passed);
      trialVerdict = 'invariant_violated';
      verdictReason = failedInv?.message ?? 'Business invariant violated';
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
      ...(reconcileRes.summary.unknownCount > 0 || policy.scenario.reconcile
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
      verdictReason: formatSafeSummary(msg, true, secretValues),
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
  const authMap = await resolveAllAuthMaterial(policy, env);
  const tlsOptions = loadTlsRequestOptions(policy.safety.tls);

  const secretValues: string[] = [];
  for (const auth of authMap.values()) {
    for (const s of auth.secretValues) {
      secretValues.push(s);
    }
  }

  const budget = new RequestBudget(policy.safety.maxTotalRequests);
  const suiteStartMs = performance.now();
  const trials: TrialRecord[] = [];
  const warnings: string[] = [];

  if (policy.scenario.concurrency.releaseMode === 'http2-single-packet') {
    warnings.push(
      'http2-single-packet multiplexes streams over one HTTP/2 connection; actual wire packing depends on TLS/OS socket buffering.',
    );
  }

  for (let t = 0; t < policy.scenario.concurrency.trials; t += 1) {
    if (options.signal?.aborted) {
      break;
    }

    const trial = await runSingleTrial({
      trialIndex: t,
      policy,
      authMap,
      tlsOptions,
      budget,
      secretValues,
      ...(options.signal ? { parentSignal: options.signal } : {}),
    });
    trials.push(trial);

    if (
      t + 1 < policy.scenario.concurrency.trials &&
      policy.scenario.concurrency.interTrialDelayMs > 0 &&
      !options.signal?.aborted
    ) {
      await new Promise<void>((resolve) =>
        setTimeout(resolve, policy.scenario.concurrency.interTrialDelayMs),
      );
    }
  }

  const totalDurationMs = performance.now() - suiteStartMs;
  const writesEnabled = allowWrites || policy.scenario.operation.readOnly === true;

  return buildRaceReport({
    policy,
    writesEnabled,
    trials,
    totalHttpRequests: budget.getUsed(),
    totalDurationMs,
    warnings,
  });
}
