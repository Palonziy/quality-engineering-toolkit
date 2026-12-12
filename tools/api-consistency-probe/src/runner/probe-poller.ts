import { setTimeout as delay } from 'node:timers/promises';
import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
import {
  assertTemplateRefsResolved,
  interpolateTemplateString,
  interpolateTemplateValue,
} from '../config/template-vars.js';
import type {
  ConsistencyPolicyDocument,
  ExecutedProbeResult,
  ObservationClassification,
  ProbeObservationSummary,
  ProbeOutcome,
  ReadProbeConfig,
} from '../domain/types.js';
import { round2 } from '../metrics/percentile.js';
import { formatSafeSummary } from '../security/redaction.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
  type AddressVerifier,
} from '../security/safety-guards.js';
import { extractSelectorTypedValue, normalizeEtag } from './assertions.js';
import { classifyProbeResponse } from './classifier.js';
import {
  dispatchPinnedHttpRequest,
  type RawHttpResponse,
  type TlsRequestOptions,
} from './http-client.js';
import { createMonotonicityState } from './monotonicity.js';
import {
  buildUrlWithParams,
  runWithLimiter,
  type ConcurrencyLimiter,
  type RequestBudget,
} from './write-executor.js';

const MAX_REDIRECT_HOPS = 3;
/** Smallest head start (ms) the final read gets before the overall deadline. */
const MIN_FINAL_READ_RESERVE_MS = 10;

function nsToMs(ns: bigint): number {
  return Number(ns) / 1_000_000;
}

function msToNs(ms: number): bigint {
  return BigInt(Math.max(0, Math.round(ms * 1_000_000)));
}

function parseRetryAfterMs(raw: string | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return Number(trimmed) * 1000;
  }
  const ts = Date.parse(trimmed);
  if (!Number.isNaN(ts)) {
    const diff = ts - Date.now();
    return diff > 0 ? diff : 0;
  }
  return null;
}

async function interruptibleSleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return false;
  if (ms <= 0) return true;
  try {
    await delay(ms, undefined, signal ? { signal } : {});
    return true;
  } catch {
    return false;
  }
}

type HttpFailureKind =
  'aborted' | 'timeout' | 'deadline' | 'redirect_blocked' | 'safety_blocked' | 'network';

/** Stops an attempt after a concurrency slot was granted but before anything was sent. */
class PreDispatchStop extends Error {
  readonly kind: HttpFailureKind;

  constructor(kind: HttpFailureKind, message: string) {
    super(message);
    this.name = 'PreDispatchStop';
    this.kind = kind;
  }
}

type HttpOnceResult =
  | { ok: true; response: RawHttpResponse; requestsSent: number; queueWaitMs: number }
  | {
      ok: false;
      kind: HttpFailureKind;
      message: string;
      requestsSent: number;
      queueWaitMs: number;
    };

async function executeSafeHttpOnce(options: {
  initialUrl: URL;
  method: string;
  initialHeaders: Record<string, string>;
  initialBody?: string;
  requestTimeoutMs: number;
  /** Absolute monotonic deadline; the request timeout never extends past it. */
  deadlineNs?: bigint;
  policy: ConsistencyPolicyDocument;
  tlsOptions: TlsRequestOptions;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
  verifyAddress: AddressVerifier;
}): Promise<HttpOnceResult> {
  const {
    initialUrl,
    method,
    initialHeaders,
    initialBody,
    requestTimeoutMs,
    deadlineNs,
    policy,
    tlsOptions,
    limiter,
    budget,
    abortSignal,
    verifyAddress,
  } = options;

  let currentUrl = initialUrl;
  let currentMethod = method;
  const headers = { ...initialHeaders };
  let currentBody = initialBody;
  let requestsSent = 0;
  let queueWaitMs = 0;
  // Created when the first hop leaves the queue: time spent waiting for a
  // safety.requestConcurrency slot must not eat into the per-request timeout.
  let timeoutSig: AbortSignal | undefined;
  let effectiveTimeoutMs = requestTimeoutMs;

  const fail = (kind: HttpFailureKind, message: string): HttpOnceResult => ({
    ok: false,
    kind,
    message,
    requestsSent,
    queueWaitMs,
  });

  try {
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      if (abortSignal?.aborted) {
        return fail('aborted', 'Execution cancelled by user/signal.');
      }

      let pinned: Awaited<ReturnType<AddressVerifier>>;
      try {
        assertUrlSafetyPreFlight(
          currentUrl.toString(),
          policy.safety,
          policy.target.environment,
          'probe.url',
        );
        pinned = await verifyAddress(currentUrl.toString());
      } catch (err) {
        const errObj = err as NodeJS.ErrnoException;
        // A resolver failure (ENOTFOUND, EAI_AGAIN) is a network problem; everything else raised
        // here is a deliberate safety refusal.
        return fail(typeof errObj.code === 'string' ? 'network' : 'safety_blocked', errObj.message);
      }

      const hopUrl = currentUrl;
      const hopMethod = currentMethod;
      const hopBody = currentBody;
      const res = await runWithLimiter(
        limiter,
        (slot) => {
          queueWaitMs += slot.queueWaitMs;
          if (abortSignal?.aborted) {
            throw new PreDispatchStop('aborted', 'Execution cancelled by user/signal.');
          }
          if (!timeoutSig) {
            if (deadlineNs !== undefined) {
              const remainingMs = nsToMs(deadlineNs - process.hrtime.bigint());
              if (remainingMs <= 0) {
                throw new PreDispatchStop(
                  'deadline',
                  `Overall deadline passed while waiting ${slot.queueWaitMs.toFixed(1)}ms for a safety.requestConcurrency slot; no request was sent.`,
                );
              }
              effectiveTimeoutMs = Math.min(requestTimeoutMs, remainingMs);
            }
            timeoutSig = AbortSignal.timeout(Math.max(1, Math.ceil(effectiveTimeoutMs)));
          }
          if (budget && !budget.tryConsume()) {
            throw new PreDispatchStop(
              'safety_blocked',
              `Safety refusal: exceeded runtime safety.maxTotalRequests (${String(policy.safety.maxTotalRequests)}).`,
            );
          }
          requestsSent += 1;
          return dispatchPinnedHttpRequest({
            url: hopUrl,
            method: hopMethod,
            headers,
            ...(hopBody !== undefined ? { body: hopBody } : {}),
            signal: abortSignal ? AbortSignal.any([abortSignal, timeoutSig]) : timeoutSig,
            maxResponseBytes: policy.safety.maxResponseBytes,
            pinnedAddress: pinned,
            tlsOptions,
          });
        },
        abortSignal,
      );

      const isRedirect = res.status >= 300 && res.status < 400;
      if (!isRedirect || policy.safety.followRedirects === 'never') {
        return { ok: true, response: res, requestsSent, queueWaitMs };
      }

      const loc = res.headers['location'];
      if (!loc) {
        return { ok: true, response: res, requestsSent, queueWaitMs };
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(loc, currentUrl);
      } catch {
        return fail('redirect_blocked', 'Malformed redirect Location URL.');
      }
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        return fail(
          'redirect_blocked',
          `Blocked redirect to disallowed protocol "${nextUrl.protocol}".`,
        );
      }
      if (nextUrl.origin !== currentUrl.origin) {
        return fail(
          'redirect_blocked',
          `Blocked cross-origin redirect from "${currentUrl.origin}" to "${nextUrl.origin}".`,
        );
      }

      if (
        (res.status === 301 || res.status === 302 || res.status === 303) &&
        currentMethod !== 'GET' &&
        currentMethod !== 'HEAD' &&
        currentMethod !== 'OPTIONS'
      ) {
        currentMethod = 'GET';
        currentBody = undefined;
        delete headers['content-length'];
        delete headers['content-type'];
      }

      currentUrl = nextUrl;
      if (hop === MAX_REDIRECT_HOPS) {
        return fail(
          'redirect_blocked',
          `Exceeded maximum safe redirect hops (${String(MAX_REDIRECT_HOPS)}).`,
        );
      }
    }
    return fail('network', 'No response received.');
  } catch (err) {
    if (err instanceof PreDispatchStop) {
      return fail(err.kind, err.message);
    }
    const errObj = err as Error;
    if (abortSignal?.aborted) {
      return fail('aborted', 'Execution cancelled by user/signal.');
    }
    const armedTimeout = timeoutSig;
    const isTimeout =
      Boolean(armedTimeout?.aborted) ||
      errObj.name === 'TimeoutError' ||
      errObj.name === 'AbortError';
    if (isTimeout) {
      return fail(
        'timeout',
        `HTTP attempt timed out after ${String(Math.ceil(effectiveTimeoutMs))}ms.`,
      );
    }
    const msg = errObj.message;
    if (msg.includes('Safety refusal') || msg.includes('allowedHosts')) {
      return fail('safety_blocked', msg);
    }
    return fail('network', msg);
  }
}

export interface ProbeCacheStats {
  cacheHitCount: number;
  cacheMissCount: number;
  conditional304Count: number;
  maxObservedAgeSec: number | null;
  etags: string[];
  headerSignals: Record<string, number>;
}

export interface ProbeExecutionOutput {
  result: ExecutedProbeResult;
  extractedVars: Record<string, string>;
  extractedTypedVars: Record<string, unknown>;
  requestsSent: number;
  cacheStats?: ProbeCacheStats;
}

function failureKindToClassification(kind: HttpFailureKind): ObservationClassification {
  if (kind === 'timeout') return 'TRANSIENT_REQ_TIMEOUT';
  if (kind === 'redirect_blocked') return 'TERMINAL_REDIRECT_BLOCKED';
  if (kind === 'safety_blocked') return 'TERMINAL_SAFETY_BLOCKED';
  return 'TERMINAL_NETWORK_ERROR';
}

/**
 * How long before the overall deadline the last read is dispatched. Derived from the slowest
 * response seen so far (doubled, plus a small constant), capped by the per-request timeout and by
 * half of the remaining budget so the read is never scheduled in the past.
 */
function computeFinalReadReserveMs(
  maxObservedRttMs: number,
  requestTimeoutMs: number,
  remainingMs: number,
): number {
  const estimate = Math.max(MIN_FINAL_READ_RESERVE_MS, 2 * maxObservedRttMs + 5);
  return Math.min(estimate, requestTimeoutMs, remainingMs / 2);
}

export async function executeReadProbeWithDeadline(options: {
  probe: ReadProbeConfig;
  policy: ConsistencyPolicyDocument;
  authMap: Map<string, ResolvedAuthMaterial>;
  runtimeVars: Record<string, string>;
  runtimeTypedVars?: Record<string, unknown>;
  writeEndNs: bigint;
  writeEtag: string | null;
  tlsOptions: TlsRequestOptions;
  redact: boolean;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
  verifyAddress?: AddressVerifier;
}): Promise<ProbeExecutionOutput> {
  const {
    probe,
    policy,
    authMap,
    runtimeVars,
    runtimeTypedVars,
    writeEndNs,
    writeEtag,
    tlsOptions,
    redact,
    limiter,
    budget,
    abortSignal,
  } = options;
  const cfg = probe.consistency;
  const verifyAddress: AddressVerifier =
    options.verifyAddress ??
    ((rawUrl) => verifyTargetAddressPreConnect(rawUrl, policy.safety, policy.target.environment));

  const pollStartNs = process.hrtime.bigint();
  const pollStartedOffsetMs = Math.max(0, nsToMs(pollStartNs - writeEndNs));
  const overallDeadlineNs = writeEndNs + msToNs(cfg.overallTimeoutMs);
  const elapsedSinceWriteMs = (atNs: bigint = process.hrtime.bigint()): number =>
    Math.max(0, nsToMs(atNs - writeEndNs));
  const remainingBudgetMs = (): number => nsToMs(overallDeadlineNs - process.hrtime.bigint());

  const authMat = (probe.auth ? authMap.get(probe.auth) : authMap.get('default')) ?? {
    headers: {},
    queryParams: {},
    secretValues: [],
  };

  const monotonicState = createMonotonicityState();
  const milestones: ProbeObservationSummary[] = [];
  let attempts = 0;
  let totalRequestsSent = 0;
  let transientCount = 0;
  let lastStatus: number | null = null;
  let lastStaleSummary: string | null = null;
  let currentIntervalMs = cfg.pollIntervalMs;
  let queueWaitMsTotal = 0;
  let truncatedResponses = 0;
  let maxObservedRttMs = 0;
  // Dispatch time of the most recent read that was still not converged (0 = none yet).
  let lastNonConvergedElapsedMs = 0;
  const staleEtags = new Set<string>();
  let activeIfNoneMatch: string | null = cfg.useConditionalEtag && writeEtag ? writeEtag : null;
  const cacheStats: ProbeCacheStats = {
    cacheHitCount: 0,
    cacheMissCount: 0,
    conditional304Count: 0,
    maxObservedAgeSec: null,
    etags: [],
    headerSignals: {},
  };

  const recordHeaderTelemetry = (resStatus: number, resHeaders: Record<string, string>) => {
    if (resStatus === 304) cacheStats.conditional304Count += 1;
    const etag = resHeaders['etag'];
    if (etag && !cacheStats.etags.includes(etag)) {
      cacheStats.etags.push(etag);
    }
    const ageRaw = resHeaders['age'];
    if (ageRaw !== undefined) {
      const ageNum = Number(ageRaw.trim());
      if (Number.isFinite(ageNum) && ageNum >= 0) {
        cacheStats.maxObservedAgeSec =
          cacheStats.maxObservedAgeSec === null
            ? ageNum
            : Math.max(cacheStats.maxObservedAgeSec, ageNum);
      }
    }
    for (const hName of ['x-cache', 'cf-cache-status', 'x-cache-status']) {
      const hv = resHeaders[hName];
      if (!hv) continue;
      const upper = hv.trim().toUpperCase();
      const key = `${hName}:${upper}`;
      cacheStats.headerSignals[key] = (cacheStats.headerSignals[key] ?? 0) + 1;
      if (upper.includes('HIT')) cacheStats.cacheHitCount += 1;
      else if (upper.includes('MISS') || upper.includes('BYPASS') || upper.includes('DYNAMIC')) {
        cacheStats.cacheMissCount += 1;
      }
    }
  };

  const hasObservedCacheTelemetry = (): boolean =>
    cacheStats.cacheHitCount > 0 ||
    cacheStats.cacheMissCount > 0 ||
    cacheStats.conditional304Count > 0 ||
    cacheStats.maxObservedAgeSec !== null ||
    cacheStats.etags.length > 0;

  const recordMilestone = (m: ProbeObservationSummary) => {
    if (milestones.length < 10 || m.classification !== 'TRANSIENT_STALE_DATA') {
      milestones.push(m);
    } else {
      milestones[milestones.length - 1] = m;
    }
  };

  const finish = (fields: {
    outcome: ProbeOutcome;
    sloMet: boolean | null;
    failureReason: string | null;
    convergenceMs?: number;
    monotonicityEvent?: string | null;
    lastObservedStatus?: number | null;
    lastStaleSummary?: string | null;
    extractedVars?: Record<string, string>;
    extractedTypedVars?: Record<string, unknown>;
  }): ProbeExecutionOutput => ({
    result: {
      probeName: probe.name,
      outcome: fields.outcome,
      sloMet: fields.sloMet,
      convergenceMs: fields.convergenceMs ?? null,
      attempts,
      transientCount,
      pollStartedOffsetMs,
      lastObservedStatus:
        fields.lastObservedStatus !== undefined ? fields.lastObservedStatus : lastStatus,
      lastStaleSummary:
        fields.lastStaleSummary !== undefined ? fields.lastStaleSummary : lastStaleSummary,
      failureReason: fields.failureReason,
      monotonicityEvent: fields.monotonicityEvent ?? null,
      milestones,
      convergenceLowerBoundMs:
        fields.convergenceMs !== undefined ? round2(lastNonConvergedElapsedMs) : null,
      queueWaitMs: round2(queueWaitMsTotal),
      truncatedResponses,
    },
    extractedVars: fields.extractedVars ?? {},
    extractedTypedVars: fields.extractedTypedVars ?? {},
    requestsSent: totalRequestsSent,
    ...(hasObservedCacheTelemetry() ? { cacheStats } : {}),
  });

  const timedOut = (reason?: string): ProbeExecutionOutput =>
    finish({
      outcome: 'timed_out',
      sloMet: false,
      failureReason:
        reason ??
        `Probe did not converge within overallTimeoutMs (${String(cfg.overallTimeoutMs)}ms).`,
    });

  const safe = (text: string, maxLength = 220): string =>
    formatSafeSummary(text, redact, authMat.secretValues, maxLength);

  // Build the request once. A placeholder nothing produced, or a path that would traverse out of
  // the configured route, is reported against the probe without sending anything.
  let targetUrl: URL;
  const reqHeaders: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...authMat.headers,
  };
  let bodyStr: string | undefined;
  try {
    assertTemplateRefsResolved(
      [probe.headers ?? {}, probe.body, probe.assertions, probe.terminalConditions ?? []],
      runtimeVars,
      `probe "${probe.name}"`,
    );
    targetUrl = buildUrlWithParams(
      policy.target.baseUrl,
      probe.path,
      runtimeVars,
      probe.query,
      authMat.queryParams,
    );
    for (const [hk, hv] of Object.entries(probe.headers ?? {})) {
      reqHeaders[hk.toLowerCase()] = interpolateTemplateString(hv, runtimeVars, false);
    }
    if (probe.body !== undefined && probe.method !== 'GET' && probe.method !== 'HEAD') {
      const resolvedBody = interpolateTemplateValue(probe.body, runtimeVars);
      bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
      if (!('content-type' in reqHeaders)) {
        reqHeaders['content-type'] = 'application/json';
      }
    }
  } catch (err) {
    return finish({
      outcome: 'terminal_error',
      sloMet: null,
      failureReason: `Probe request could not be built: ${safe(err instanceof Error ? err.message : String(err), 400)}`,
    });
  }

  /** Refreshes auth; returns a redacted reason when the credentials can no longer be renewed. */
  const refreshAuth = async (): Promise<string | null> => {
    try {
      await authMat.refreshIfExpired?.();
    } catch (err) {
      return safe(err instanceof Error ? err.message : String(err), 300);
    }
    if (authMat.headers['authorization']) {
      reqHeaders['authorization'] = authMat.headers['authorization'];
    }
    return null;
  };

  if (cfg.initialDelayMs > 0) {
    const slept = await interruptibleSleep(
      Math.min(cfg.initialDelayMs, Math.max(0, remainingBudgetMs() - 5)),
      abortSignal,
    );
    if (!slept) {
      return finish({
        outcome: 'terminal_error',
        sloMet: null,
        failureReason: 'Probe cancelled during initialDelayMs.',
      });
    }
  }

  let finalReadDone = false;

  for (;;) {
    if (abortSignal?.aborted) {
      return finish({
        outcome: 'terminal_error',
        sloMet: null,
        failureReason: 'Execution cancelled by user/signal.',
      });
    }
    if (remainingBudgetMs() <= 0) {
      return timedOut();
    }

    const authFailure = await refreshAuth();
    if (authFailure !== null) {
      recordMilestone({
        attempt: attempts + 1,
        elapsedMs: elapsedSinceWriteMs(),
        status: null,
        classification: 'TERMINAL_AUTH_ERROR',
        etag: null,
        lastModified: null,
        detail: authFailure,
      });
      return finish({ outcome: 'terminal_error', sloMet: null, failureReason: authFailure });
    }

    const sentIfNoneMatch = activeIfNoneMatch;
    const pollHeaders = sentIfNoneMatch
      ? { ...reqHeaders, 'if-none-match': sentIfNoneMatch }
      : reqHeaders;

    attempts += 1;
    const httpOutcome = await executeSafeHttpOnce({
      initialUrl: targetUrl,
      method: probe.method,
      initialHeaders: pollHeaders,
      ...(bodyStr !== undefined ? { initialBody: bodyStr } : {}),
      requestTimeoutMs: cfg.requestTimeoutMs,
      deadlineNs: overallDeadlineNs,
      policy,
      tlsOptions,
      ...(limiter ? { limiter } : {}),
      ...(budget ? { budget } : {}),
      ...(abortSignal ? { abortSignal } : {}),
      verifyAddress,
    });
    totalRequestsSent += httpOutcome.requestsSent;
    queueWaitMsTotal += httpOutcome.queueWaitMs;
    const queueInfo =
      httpOutcome.queueWaitMs > 0 ? { queueWaitMs: round2(httpOutcome.queueWaitMs) } : {};

    let retryAfterMs: number | null = null;

    if (!httpOutcome.ok) {
      const safeMsg = safe(httpOutcome.message);
      const elapsedMs = elapsedSinceWriteMs();
      if (httpOutcome.kind === 'deadline') {
        // Nothing was sent: the budget ran out while the read was queued.
        attempts -= 1;
        return timedOut(
          `Probe did not converge within overallTimeoutMs (${String(cfg.overallTimeoutMs)}ms): ${safeMsg}`,
        );
      }
      if (httpOutcome.kind === 'aborted') {
        recordMilestone({
          attempt: attempts,
          elapsedMs,
          status: null,
          classification: 'TERMINAL_NETWORK_ERROR',
          etag: null,
          lastModified: null,
          detail: safeMsg,
          ...queueInfo,
        });
        return finish({ outcome: 'terminal_error', sloMet: null, failureReason: safeMsg });
      }
      if (httpOutcome.kind === 'timeout' && !cfg.stopOnRequestTimeout) {
        transientCount += 1;
        lastStaleSummary = safeMsg;
        recordMilestone({
          attempt: attempts,
          elapsedMs,
          status: null,
          classification: 'TRANSIENT_REQ_TIMEOUT',
          etag: null,
          lastModified: null,
          detail: safeMsg,
          ...queueInfo,
        });
      } else {
        recordMilestone({
          attempt: attempts,
          elapsedMs,
          status: null,
          classification: failureKindToClassification(
            httpOutcome.kind === 'timeout' ? 'network' : httpOutcome.kind,
          ),
          etag: null,
          lastModified: null,
          detail: safeMsg,
          ...queueInfo,
        });
        return finish({
          outcome: 'terminal_error',
          sloMet: null,
          failureReason: safeMsg,
          lastStaleSummary: safeMsg,
        });
      }
    } else {
      const res = httpOutcome.response;
      lastStatus = res.status;
      maxObservedRttMs = Math.max(maxObservedRttMs, nsToMs(res.endNs - res.startNs));
      if (res.truncated) truncatedResponses += 1;
      recordHeaderTelemetry(res.status, res.headers);
      const obsElapsedMs = elapsedSinceWriteMs(res.endNs);
      const classified = classifyProbeResponse({
        probe,
        status: res.status,
        headers: res.headers,
        bodyText: res.bodyText,
        runtimeVars,
        ...(runtimeTypedVars ? { runtimeTypedVars } : {}),
        initialEtag: writeEtag,
        monotonicState,
        redact,
        secretValues: authMat.secretValues,
        truncated: res.truncated,
        maxResponseBytes: policy.safety.maxResponseBytes,
        conditional: { sentIfNoneMatch, staleEtags },
      });

      recordMilestone({
        attempt: attempts,
        elapsedMs: obsElapsedMs,
        status: res.status,
        classification: classified.classification,
        etag: res.headers['etag'] ?? null,
        lastModified: res.headers['last-modified'] ?? null,
        detail: classified.detail,
        ...queueInfo,
        ...(res.truncated ? { truncated: true } : {}),
      });

      if (classified.classification === 'VERSION_REGRESSION') {
        return finish({
          outcome: 'version_regressed',
          sloMet: false,
          failureReason: classified.detail,
          monotonicityEvent: classified.detail,
          lastObservedStatus: res.status,
          lastStaleSummary: classified.staleSummary,
        });
      }

      if (classified.terminal) {
        return finish({
          outcome: 'terminal_error',
          sloMet: null,
          failureReason: classified.detail,
          lastObservedStatus: res.status,
          lastStaleSummary: classified.staleSummary,
        });
      }

      if (classified.converged) {
        const extractedVars: Record<string, string> = {};
        const extractedTypedVars: Record<string, unknown> = {};
        for (const [varName, selector] of Object.entries(probe.extract ?? {})) {
          const val = extractSelectorTypedValue(
            selector,
            res.status,
            res.headers,
            classified.parsedJson,
            classified.hasValidJson,
          );
          if (val !== null && val.stringValue !== '') {
            extractedVars[varName] = val.stringValue;
            extractedTypedVars[varName] = val.typedValue;
          }
        }

        // Post-convergence stability window. Each configured check must observe a converged
        // read. A transient status or request timeout says nothing about the data, so the check
        // is repeated (spaced by at least pollIntervalMs) until the overall deadline; only a read
        // that is served but no longer satisfies the assertions counts as a regression.
        let passedChecks = 0;
        let nextStabilityWaitMs = cfg.stabilityCheckIntervalMs;
        let lastInconclusive: string | null = null;
        const stabilityTimedOut = (): ProbeExecutionOutput =>
          timedOut(
            `Post-convergence stability window could not be confirmed within overallTimeoutMs (${String(cfg.overallTimeoutMs)}ms)${lastInconclusive ? `; last check was inconclusive: ${lastInconclusive}` : ''}.`,
          );

        while (passedChecks < cfg.stabilityWindowChecks) {
          const checkNo = passedChecks + 1;
          const remBeforeSleep = remainingBudgetMs();
          if (remBeforeSleep <= 1) return stabilityTimedOut();
          const slept = await interruptibleSleep(
            Math.min(nextStabilityWaitMs, remBeforeSleep - 1),
            abortSignal,
          );
          if (!slept) {
            return finish({
              outcome: 'terminal_error',
              sloMet: null,
              failureReason: 'Execution cancelled during stability window check.',
            });
          }
          if (remainingBudgetMs() <= 1) return stabilityTimedOut();

          const stabAuthFailure = await refreshAuth();
          if (stabAuthFailure !== null) {
            return finish({
              outcome: 'terminal_error',
              sloMet: null,
              failureReason: `Post-convergence stability check #${String(checkNo)} failed (${stabAuthFailure}).`,
            });
          }

          attempts += 1;
          const stabOutcome = await executeSafeHttpOnce({
            initialUrl: targetUrl,
            method: probe.method,
            initialHeaders: reqHeaders,
            ...(bodyStr !== undefined ? { initialBody: bodyStr } : {}),
            requestTimeoutMs: cfg.requestTimeoutMs,
            deadlineNs: overallDeadlineNs,
            policy,
            tlsOptions,
            ...(limiter ? { limiter } : {}),
            ...(budget ? { budget } : {}),
            ...(abortSignal ? { abortSignal } : {}),
            verifyAddress,
          });
          totalRequestsSent += stabOutcome.requestsSent;
          queueWaitMsTotal += stabOutcome.queueWaitMs;
          const inconclusiveWaitMs = Math.max(cfg.pollIntervalMs, cfg.stabilityCheckIntervalMs);

          if (!stabOutcome.ok) {
            const safeStabErr = safe(stabOutcome.message);
            if (stabOutcome.kind === 'deadline') {
              attempts -= 1;
              lastInconclusive = safeStabErr;
              return stabilityTimedOut();
            }
            const isTransientTimeout = stabOutcome.kind === 'timeout' && !cfg.stopOnRequestTimeout;
            recordMilestone({
              attempt: attempts,
              elapsedMs: elapsedSinceWriteMs(),
              status: null,
              classification: isTransientTimeout
                ? 'TRANSIENT_REQ_TIMEOUT'
                : failureKindToClassification(
                    stabOutcome.kind === 'timeout' ? 'network' : stabOutcome.kind,
                  ),
              etag: null,
              lastModified: null,
              detail: `Stability check #${String(checkNo)} failed: ${safeStabErr}`,
            });
            if (isTransientTimeout) {
              transientCount += 1;
              lastInconclusive = safeStabErr;
              nextStabilityWaitMs = inconclusiveWaitMs;
              continue;
            }
            return finish({
              outcome: 'terminal_error',
              sloMet: null,
              failureReason:
                stabOutcome.kind === 'aborted'
                  ? 'Execution cancelled during stability window check.'
                  : `Post-convergence stability check #${String(checkNo)} failed (${safeStabErr}).`,
              lastStaleSummary: safeStabErr,
            });
          }

          const stabRes = stabOutcome.response;
          lastStatus = stabRes.status;
          if (stabRes.truncated) truncatedResponses += 1;
          recordHeaderTelemetry(stabRes.status, stabRes.headers);
          const stabClass = classifyProbeResponse({
            probe,
            status: stabRes.status,
            headers: stabRes.headers,
            bodyText: stabRes.bodyText,
            runtimeVars,
            ...(runtimeTypedVars ? { runtimeTypedVars } : {}),
            initialEtag: writeEtag,
            monotonicState,
            redact,
            secretValues: authMat.secretValues,
            truncated: stabRes.truncated,
            maxResponseBytes: policy.safety.maxResponseBytes,
          });
          recordMilestone({
            attempt: attempts,
            elapsedMs: elapsedSinceWriteMs(stabRes.endNs),
            status: stabRes.status,
            classification: stabClass.classification,
            etag: stabRes.headers['etag'] ?? null,
            lastModified: stabRes.headers['last-modified'] ?? null,
            detail: stabClass.detail,
            ...(stabRes.truncated ? { truncated: true } : {}),
          });

          if (stabClass.converged) {
            passedChecks += 1;
            nextStabilityWaitMs = cfg.stabilityCheckIntervalMs;
            continue;
          }
          if (stabClass.classification === 'VERSION_REGRESSION') {
            return finish({
              outcome: 'version_regressed',
              sloMet: false,
              failureReason: stabClass.detail,
              monotonicityEvent: stabClass.detail,
              lastStaleSummary: stabClass.staleSummary,
            });
          }
          if (stabClass.terminal) {
            return finish({
              outcome: 'terminal_error',
              sloMet: null,
              failureReason: `Post-convergence stability check #${String(checkNo)} failed (${stabClass.detail}).`,
              lastStaleSummary: stabClass.staleSummary,
            });
          }
          if (stabClass.classification === 'TRANSIENT_STATUS') {
            // Declared-transient status (e.g. 503/429): inconclusive, not a data regression.
            transientCount += 1;
            lastInconclusive = stabClass.detail;
            nextStabilityWaitMs = inconclusiveWaitMs;
            if (cfg.honorRetryAfter) {
              const raMs = parseRetryAfterMs(stabRes.headers['retry-after']);
              if (raMs !== null && raMs > nextStabilityWaitMs) nextStabilityWaitMs = raMs;
            }
            continue;
          }
          // Served with the expected status but the assertions no longer hold: the data reverted.
          const eventMsg = `Post-convergence stability check #${String(checkNo)} reverted (${stabClass.detail}).`;
          return finish({
            outcome: 'version_regressed',
            sloMet: false,
            failureReason: eventMsg,
            monotonicityEvent: eventMsg,
            lastStaleSummary: stabClass.staleSummary,
          });
        }

        const sloMet = obsElapsedMs <= cfg.maxStalenessMs;
        return finish({
          outcome: sloMet ? 'converged_within_slo' : 'converged_slo_breached',
          sloMet,
          convergenceMs: obsElapsedMs,
          failureReason: sloMet
            ? null
            : `Converged at ${obsElapsedMs.toFixed(2)}ms, breaching maxStalenessMs (${String(cfg.maxStalenessMs)}ms).`,
          lastObservedStatus: res.status,
          extractedVars,
          extractedTypedVars,
        });
      }

      // Stale / transient observation.
      transientCount += 1;
      lastStaleSummary = classified.staleSummary;
      lastNonConvergedElapsedMs = elapsedSinceWriteMs(res.startNs);
      const observedEtag = res.headers['etag'];
      if (res.status !== 304 && observedEtag) {
        staleEtags.add(normalizeEtag(observedEtag));
        if (cfg.useConditionalEtag) activeIfNoneMatch = observedEtag;
      }
      if (cfg.honorRetryAfter) {
        retryAfterMs = parseRetryAfterMs(res.headers['retry-after']);
      }
    }

    // Schedule the next read. The interval (or a longer Retry-After) is clamped so that one last
    // read is always dispatched shortly before the overall deadline instead of giving up early.
    if (finalReadDone) {
      return timedOut();
    }
    const remainingMs = remainingBudgetMs();
    if (remainingMs <= 1) {
      return timedOut();
    }
    let waitMs = currentIntervalMs;
    if (retryAfterMs !== null && retryAfterMs > waitMs) {
      waitMs = retryAfterMs;
    }
    const latestStartMs =
      remainingMs - computeFinalReadReserveMs(maxObservedRttMs, cfg.requestTimeoutMs, remainingMs);
    if (waitMs >= latestStartMs) {
      waitMs = Math.max(0, latestStartMs);
      finalReadDone = true;
    }
    currentIntervalMs = Math.min(
      cfg.maxPollIntervalMs ?? 60_000,
      Math.round(currentIntervalMs * cfg.backoffFactor),
    );
    await interruptibleSleep(waitMs, abortSignal);
  }
}
