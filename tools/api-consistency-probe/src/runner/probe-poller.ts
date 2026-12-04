import { setTimeout as delay } from 'node:timers/promises';
import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
import { interpolateTemplateString, interpolateTemplateValue } from '../config/template-vars.js';
import type {
  ConsistencyPolicyDocument,
  ExecutedProbeResult,
  ProbeObservationSummary,
  ReadProbeConfig,
} from '../domain/types.js';
import { formatSafeSummary } from '../security/redaction.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import { extractSelectorTypedValue } from './assertions.js';
import { classifyProbeResponse } from './classifier.js';
import {
  dispatchPinnedHttpRequest,
  type RawHttpResponse,
  type TlsRequestOptions,
} from './http-client.js';
import { createMonotonicityState } from './monotonicity.js';
import {
  buildUrlWithParams,
  type ConcurrencyLimiter,
  type RequestBudget,
} from './write-executor.js';

const MAX_REDIRECT_HOPS = 3;

function nsToMs(ns: bigint): number {
  return Number(ns) / 1_000_000;
}

function msToNs(ms: number): bigint {
  return BigInt(Math.max(0, Math.round(ms * 1_000_000)));
}

function parseRetryAfterMs(raw: string | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const num = Number(trimmed);
  if (Number.isFinite(num) && num >= 0) {
    return num * 1000;
  }
  const ts = Date.parse(trimmed);
  if (!Number.isNaN(ts)) {
    const diff = ts - Date.now();
    return diff > 0 ? diff : 0;
  }
  return null;
}

async function interruptibleSleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (ms <= 0) return true;
  if (signal?.aborted) return false;
  try {
    await delay(ms, undefined, signal ? { signal } : {});
    return true;
  } catch {
    return false;
  }
}

async function executeSafeHttpOnce(options: {
  initialUrl: URL;
  method: string;
  initialHeaders: Record<string, string>;
  initialBody?: string;
  timeoutMs: number;
  policy: ConsistencyPolicyDocument;
  tlsOptions: TlsRequestOptions;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
}): Promise<
  | { ok: true; response: RawHttpResponse; requestsSent: number }
  | {
      ok: false;
      kind: 'aborted' | 'timeout' | 'redirect_blocked' | 'safety_blocked' | 'network';
      message: string;
      requestsSent: number;
    }
> {
  const {
    initialUrl,
    method,
    initialHeaders,
    initialBody,
    timeoutMs,
    policy,
    tlsOptions,
    limiter,
    budget,
    abortSignal,
  } = options;
  const timeoutSig = AbortSignal.timeout(Math.max(1, Math.floor(timeoutMs)));
  const signal = abortSignal ? AbortSignal.any([abortSignal, timeoutSig]) : timeoutSig;

  let currentUrl = initialUrl;
  let currentMethod = method;
  const headers = { ...initialHeaders };
  let currentBody = initialBody;
  let requestsSent = 0;

  try {
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      if (abortSignal?.aborted) {
        return {
          ok: false,
          kind: 'aborted',
          message: 'Execution cancelled by user/signal.',
          requestsSent,
        };
      }
      assertUrlSafetyPreFlight(
        currentUrl.toString(),
        policy.safety,
        policy.target.environment,
        'probe.url',
      );
      const pinned = await verifyTargetAddressPreConnect(
        currentUrl.toString(),
        policy.safety,
        policy.target.environment,
      );
      if (budget && !budget.tryConsume()) {
        return {
          ok: false,
          kind: 'safety_blocked',
          message: `Safety refusal: exceeded runtime safety.maxTotalRequests (${String(policy.safety.maxTotalRequests)}).`,
          requestsSent,
        };
      }

      requestsSent += 1;
      const dispatch = () =>
        dispatchPinnedHttpRequest({
          url: currentUrl,
          method: currentMethod,
          headers,
          ...(currentBody !== undefined ? { body: currentBody } : {}),
          signal,
          maxResponseBytes: policy.safety.maxResponseBytes,
          pinnedAddress: pinned,
          tlsOptions,
        });
      const res = limiter ? await limiter.run(dispatch) : await dispatch();

      const isRedirect = res.status >= 300 && res.status < 400;
      if (!isRedirect || policy.safety.followRedirects === 'never') {
        return { ok: true, response: res, requestsSent };
      }

      const loc = res.headers['location'];
      if (!loc) {
        return { ok: true, response: res, requestsSent };
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(loc, currentUrl);
      } catch {
        return {
          ok: false,
          kind: 'redirect_blocked',
          message: 'Malformed redirect Location URL.',
          requestsSent,
        };
      }
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        return {
          ok: false,
          kind: 'redirect_blocked',
          message: `Blocked redirect to disallowed protocol "${nextUrl.protocol}".`,
          requestsSent,
        };
      }
      if (nextUrl.origin !== currentUrl.origin) {
        return {
          ok: false,
          kind: 'redirect_blocked',
          message: `Blocked cross-origin redirect from "${currentUrl.origin}" to "${nextUrl.origin}".`,
          requestsSent,
        };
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
        return {
          ok: false,
          kind: 'redirect_blocked',
          message: `Exceeded maximum safe redirect hops (${String(MAX_REDIRECT_HOPS)}).`,
          requestsSent,
        };
      }
    }
    return { ok: false, kind: 'network', message: 'No response received.', requestsSent };
  } catch (err) {
    const errObj = err as Error;
    if (abortSignal?.aborted) {
      return {
        ok: false,
        kind: 'aborted',
        message: 'Execution cancelled by user/signal.',
        requestsSent,
      };
    }
    const isTimeout =
      timeoutSig.aborted || errObj.name === 'TimeoutError' || errObj.name === 'AbortError';
    if (isTimeout) {
      return {
        ok: false,
        kind: 'timeout',
        message: `HTTP attempt timed out after ${String(Math.floor(timeoutMs))}ms.`,
        requestsSent,
      };
    }
    const msg = errObj.message;
    if (msg.includes('Safety refusal') || msg.includes('allowedHosts')) {
      return { ok: false, kind: 'safety_blocked', message: msg, requestsSent };
    }
    return { ok: false, kind: 'network', message: msg, requestsSent };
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

  const pollStartNs = process.hrtime.bigint();
  const pollStartedOffsetMs = Math.max(0, nsToMs(pollStartNs - writeEndNs));
  const overallDeadlineNs = writeEndNs + msToNs(probe.consistency.overallTimeoutMs);

  const authMat = (probe.auth ? authMap.get(probe.auth) : authMap.get('default')) ?? {
    headers: {},
    queryParams: {},
    secretValues: [],
  };

  const targetUrl = buildUrlWithParams(
    policy.target.baseUrl,
    probe.path,
    runtimeVars,
    probe.query,
    authMat.queryParams,
  );

  const reqHeaders: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...authMat.headers,
  };
  for (const [hk, hv] of Object.entries(probe.headers ?? {})) {
    reqHeaders[hk.toLowerCase()] = interpolateTemplateString(hv, runtimeVars, false);
  }

  let bodyStr: string | undefined;
  if (probe.body !== undefined && probe.method !== 'GET' && probe.method !== 'HEAD') {
    const resolvedBody = interpolateTemplateValue(probe.body, runtimeVars);
    bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
    if (!('content-type' in reqHeaders)) {
      reqHeaders['content-type'] = 'application/json';
    }
  }

  if (probe.consistency.initialDelayMs > 0) {
    const remainingBeforeDelay = nsToMs(overallDeadlineNs - process.hrtime.bigint());
    const slept = await interruptibleSleep(
      Math.min(probe.consistency.initialDelayMs, Math.max(0, remainingBeforeDelay - 5)),
      abortSignal,
    );
    if (!slept) {
      return {
        result: {
          probeName: probe.name,
          outcome: 'terminal_error',
          sloMet: null,
          convergenceMs: null,
          attempts: 0,
          transientCount: 0,
          pollStartedOffsetMs,
          lastObservedStatus: null,
          lastStaleSummary: null,
          failureReason: 'Probe cancelled during initialDelayMs.',
          monotonicityEvent: null,
          milestones: [],
        },
        extractedVars: {},
        extractedTypedVars: {},
        requestsSent: 0,
      };
    }
  }

  const monotonicState = createMonotonicityState();
  const milestones: ProbeObservationSummary[] = [];
  let attempts = 0;
  let totalRequestsSent = 0;
  let transientCount = 0;
  let lastStatus: number | null = null;
  let lastStaleSummary: string | null = null;
  let currentIntervalMs = probe.consistency.pollIntervalMs;
  let activeIfNoneMatch: string | null =
    probe.consistency.useConditionalEtag && writeEtag ? writeEtag : null;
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

  for (;;) {
    if (abortSignal?.aborted) {
      return {
        result: {
          probeName: probe.name,
          outcome: 'terminal_error',
          sloMet: null,
          convergenceMs: null,
          attempts,
          transientCount,
          pollStartedOffsetMs,
          lastObservedStatus: lastStatus,
          lastStaleSummary,
          failureReason: 'Execution cancelled by user/signal.',
          monotonicityEvent: null,
          milestones,
        },
        extractedVars: {},
        extractedTypedVars: {},
        requestsSent: totalRequestsSent,
      };
    }

    const nowNs = process.hrtime.bigint();
    const remainingMs = nsToMs(overallDeadlineNs - nowNs);
    if (remainingMs <= 0) {
      return {
        result: {
          probeName: probe.name,
          outcome: 'timed_out',
          sloMet: false,
          convergenceMs: null,
          attempts,
          transientCount,
          pollStartedOffsetMs,
          lastObservedStatus: lastStatus,
          lastStaleSummary,
          failureReason: `Probe did not converge within overallTimeoutMs (${String(probe.consistency.overallTimeoutMs)}ms).`,
          monotonicityEvent: null,
          milestones,
        },
        extractedVars: {},
        extractedTypedVars: {},
        requestsSent: totalRequestsSent,
      };
    }

    await authMat.refreshIfExpired?.();
    if (authMat.headers['authorization']) {
      reqHeaders['authorization'] = authMat.headers['authorization'];
    }
    const pollHeaders = activeIfNoneMatch
      ? { ...reqHeaders, 'if-none-match': activeIfNoneMatch }
      : reqHeaders;

    attempts += 1;
    const reqBudgetMs = Math.min(probe.consistency.requestTimeoutMs, remainingMs);
    const httpOutcome = await executeSafeHttpOnce({
      initialUrl: targetUrl,
      method: probe.method,
      initialHeaders: pollHeaders,
      ...(bodyStr !== undefined ? { initialBody: bodyStr } : {}),
      timeoutMs: reqBudgetMs,
      policy,
      tlsOptions,
      ...(limiter ? { limiter } : {}),
      ...(budget ? { budget } : {}),
      ...(abortSignal ? { abortSignal } : {}),
    });
    totalRequestsSent += httpOutcome.requestsSent;

    const elapsedMs = Math.max(0, nsToMs(process.hrtime.bigint() - writeEndNs));

    if (!httpOutcome.ok) {
      const safeMsg = formatSafeSummary(httpOutcome.message, redact, authMat.secretValues);
      if (httpOutcome.kind === 'aborted') {
        recordMilestone({
          attempt: attempts,
          elapsedMs,
          status: null,
          classification: 'TERMINAL_NETWORK_ERROR',
          etag: null,
          lastModified: null,
          detail: safeMsg,
        });
        return {
          result: {
            probeName: probe.name,
            outcome: 'terminal_error',
            sloMet: null,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: lastStatus,
            lastStaleSummary,
            failureReason: safeMsg,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
        };
      }
      if (httpOutcome.kind === 'timeout' && !probe.consistency.stopOnRequestTimeout) {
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
        });
      } else {
        const cls =
          httpOutcome.kind === 'redirect_blocked'
            ? 'TERMINAL_REDIRECT_BLOCKED'
            : httpOutcome.kind === 'safety_blocked'
              ? 'TERMINAL_SAFETY_BLOCKED'
              : 'TERMINAL_NETWORK_ERROR';
        recordMilestone({
          attempt: attempts,
          elapsedMs,
          status: null,
          classification: cls,
          etag: null,
          lastModified: null,
          detail: safeMsg,
        });
        return {
          result: {
            probeName: probe.name,
            outcome: 'terminal_error',
            sloMet: null,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: lastStatus,
            lastStaleSummary: safeMsg,
            failureReason: safeMsg,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
        };
      }
    } else {
      const res = httpOutcome.response;
      lastStatus = res.status;
      recordHeaderTelemetry(res.status, res.headers);
      if (probe.consistency.useConditionalEtag && res.status !== 304 && res.headers['etag']) {
        activeIfNoneMatch = res.headers['etag'];
      }
      const obsElapsedMs = Math.max(0, nsToMs(res.endNs - writeEndNs));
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
      });

      recordMilestone({
        attempt: attempts,
        elapsedMs: obsElapsedMs,
        status: res.status,
        classification: classified.classification,
        etag: res.headers['etag'] ?? null,
        lastModified: res.headers['last-modified'] ?? null,
        detail: classified.detail,
      });

      if (classified.classification === 'VERSION_REGRESSION') {
        return {
          result: {
            probeName: probe.name,
            outcome: 'version_regressed',
            sloMet: false,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: res.status,
            lastStaleSummary: classified.staleSummary,
            failureReason: classified.detail,
            monotonicityEvent: classified.detail,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
        };
      }

      if (classified.terminal) {
        return {
          result: {
            probeName: probe.name,
            outcome: 'terminal_error',
            sloMet: null,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: res.status,
            lastStaleSummary: classified.staleSummary,
            failureReason: classified.detail,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
        };
      }

      if (classified.converged) {
        // Extract probe variables if configured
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

        // Post-convergence stability checks (bounded by overallDeadlineNs, never swallow failures/aborts)
        let extraAttempts = 0;
        for (let sIdx = 0; sIdx < probe.consistency.stabilityWindowChecks; sIdx += 1) {
          const remBeforeSleep = nsToMs(overallDeadlineNs - process.hrtime.bigint());
          if (remBeforeSleep <= 1) {
            return {
              result: {
                probeName: probe.name,
                outcome: 'timed_out',
                sloMet: false,
                convergenceMs: null,
                attempts: attempts + extraAttempts,
                transientCount,
                pollStartedOffsetMs,
                lastObservedStatus: lastStatus,
                lastStaleSummary,
                failureReason: `Post-convergence stability window exceeded overallTimeoutMs (${String(probe.consistency.overallTimeoutMs)}ms).`,
                monotonicityEvent: null,
                milestones,
              },
              extractedVars: {},
              extractedTypedVars: {},
              requestsSent: totalRequestsSent,
            };
          }
          const stabSleepMs = Math.min(
            probe.consistency.stabilityCheckIntervalMs,
            remBeforeSleep - 1,
          );
          const slept = await interruptibleSleep(stabSleepMs, abortSignal);
          if (!slept) {
            return {
              result: {
                probeName: probe.name,
                outcome: 'terminal_error',
                sloMet: null,
                convergenceMs: null,
                attempts: attempts + extraAttempts,
                transientCount,
                pollStartedOffsetMs,
                lastObservedStatus: lastStatus,
                lastStaleSummary,
                failureReason: 'Execution cancelled during stability window check.',
                monotonicityEvent: null,
                milestones,
              },
              extractedVars: {},
              extractedTypedVars: {},
              requestsSent: totalRequestsSent,
            };
          }

          const remBeforeReq = nsToMs(overallDeadlineNs - process.hrtime.bigint());
          if (remBeforeReq <= 1) {
            return {
              result: {
                probeName: probe.name,
                outcome: 'timed_out',
                sloMet: false,
                convergenceMs: null,
                attempts: attempts + extraAttempts,
                transientCount,
                pollStartedOffsetMs,
                lastObservedStatus: lastStatus,
                lastStaleSummary,
                failureReason: `Post-convergence stability window exceeded overallTimeoutMs (${String(probe.consistency.overallTimeoutMs)}ms).`,
                monotonicityEvent: null,
                milestones,
              },
              extractedVars: {},
              extractedTypedVars: {},
              requestsSent: totalRequestsSent,
            };
          }

          extraAttempts += 1;
          await authMat.refreshIfExpired?.();
          if (authMat.headers['authorization']) {
            reqHeaders['authorization'] = authMat.headers['authorization'];
          }

          const stabOutcome = await executeSafeHttpOnce({
            initialUrl: targetUrl,
            method: probe.method,
            initialHeaders: reqHeaders,
            ...(bodyStr !== undefined ? { initialBody: bodyStr } : {}),
            timeoutMs: Math.min(probe.consistency.requestTimeoutMs, remBeforeReq),
            policy,
            tlsOptions,
            ...(limiter ? { limiter } : {}),
            ...(budget ? { budget } : {}),
            ...(abortSignal ? { abortSignal } : {}),
          });
          totalRequestsSent += stabOutcome.requestsSent;
          const stabElapsedMs = Math.max(0, nsToMs(process.hrtime.bigint() - writeEndNs));

          if (!stabOutcome.ok) {
            const safeStabErr = formatSafeSummary(
              stabOutcome.message,
              redact,
              authMat.secretValues,
            );
            recordMilestone({
              attempt: attempts + extraAttempts,
              elapsedMs: stabElapsedMs,
              status: null,
              classification:
                stabOutcome.kind === 'timeout'
                  ? 'TRANSIENT_REQ_TIMEOUT'
                  : stabOutcome.kind === 'redirect_blocked'
                    ? 'TERMINAL_REDIRECT_BLOCKED'
                    : stabOutcome.kind === 'safety_blocked'
                      ? 'TERMINAL_SAFETY_BLOCKED'
                      : 'TERMINAL_NETWORK_ERROR',
              etag: null,
              lastModified: null,
              detail: `Stability check #${String(sIdx + 1)} failed: ${safeStabErr}`,
            });
            return {
              result: {
                probeName: probe.name,
                outcome: stabOutcome.kind === 'timeout' ? 'timed_out' : 'terminal_error',
                sloMet: stabOutcome.kind === 'timeout' ? false : null,
                convergenceMs: null,
                attempts: attempts + extraAttempts,
                transientCount,
                pollStartedOffsetMs,
                lastObservedStatus: lastStatus,
                lastStaleSummary: safeStabErr,
                failureReason: `Post-convergence stability check #${String(sIdx + 1)} failed (${safeStabErr}).`,
                monotonicityEvent: null,
                milestones,
              },
              extractedVars: {},
              extractedTypedVars: {},
              requestsSent: totalRequestsSent,
            };
          }

          const stabRes = stabOutcome.response;
          lastStatus = stabRes.status;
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
          });
          recordMilestone({
            attempt: attempts + extraAttempts,
            elapsedMs: Math.max(0, nsToMs(stabRes.endNs - writeEndNs)),
            status: stabRes.status,
            classification: stabClass.classification,
            etag: stabRes.headers['etag'] ?? null,
            lastModified: stabRes.headers['last-modified'] ?? null,
            detail: stabClass.detail,
          });
          if (!stabClass.converged) {
            const eventMsg =
              stabClass.classification === 'VERSION_REGRESSION'
                ? stabClass.detail
                : `Post-convergence stability check #${String(sIdx + 1)} reverted (${stabClass.detail}).`;
            return {
              result: {
                probeName: probe.name,
                outcome: 'version_regressed',
                sloMet: false,
                convergenceMs: null,
                attempts: attempts + extraAttempts,
                transientCount,
                pollStartedOffsetMs,
                lastObservedStatus: stabRes.status,
                lastStaleSummary: stabClass.staleSummary,
                failureReason: eventMsg,
                monotonicityEvent: eventMsg,
                milestones,
              },
              extractedVars: {},
              extractedTypedVars: {},
              requestsSent: totalRequestsSent,
            };
          }
        }

        const sloMet = obsElapsedMs <= probe.consistency.maxStalenessMs;
        return {
          result: {
            probeName: probe.name,
            outcome: sloMet ? 'converged_within_slo' : 'converged_slo_breached',
            sloMet,
            convergenceMs: obsElapsedMs,
            attempts: attempts + extraAttempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: res.status,
            lastStaleSummary,
            failureReason: sloMet
              ? null
              : `Converged at ${obsElapsedMs.toFixed(2)}ms, breaching maxStalenessMs (${String(probe.consistency.maxStalenessMs)}ms).`,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars,
          extractedTypedVars,
          requestsSent: totalRequestsSent,
          ...(hasObservedCacheTelemetry() ? { cacheStats } : {}),
        };
      }

      // Stale / transient observation
      transientCount += 1;
      lastStaleSummary = classified.staleSummary;

      let waitMs = currentIntervalMs;
      if (probe.consistency.honorRetryAfter) {
        const raMs = parseRetryAfterMs(res.headers['retry-after']);
        if (raMs !== null && raMs > waitMs) {
          waitMs = raMs;
        }
      }
      const remAfterMs = nsToMs(overallDeadlineNs - process.hrtime.bigint());
      if (remAfterMs <= waitMs || remAfterMs <= 1) {
        return {
          result: {
            probeName: probe.name,
            outcome: 'timed_out',
            sloMet: false,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: lastStatus,
            lastStaleSummary,
            failureReason: `Probe did not converge within overallTimeoutMs (${String(probe.consistency.overallTimeoutMs)}ms).`,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
          ...(hasObservedCacheTelemetry() ? { cacheStats } : {}),
        };
      }
      const maxCap = probe.consistency.maxPollIntervalMs ?? 60_000;
      currentIntervalMs = Math.min(
        maxCap,
        Math.round(currentIntervalMs * probe.consistency.backoffFactor),
      );
      const slept = await interruptibleSleep(waitMs, abortSignal);
      if (!slept) continue;
    }

    if (!httpOutcome.ok) {
      const remAfterMs = nsToMs(overallDeadlineNs - process.hrtime.bigint());
      const maxCap = probe.consistency.maxPollIntervalMs ?? 60_000;
      const waitMs = currentIntervalMs;
      currentIntervalMs = Math.min(
        maxCap,
        Math.round(currentIntervalMs * probe.consistency.backoffFactor),
      );
      if (remAfterMs <= waitMs || remAfterMs <= 1) {
        return {
          result: {
            probeName: probe.name,
            outcome: 'timed_out',
            sloMet: false,
            convergenceMs: null,
            attempts,
            transientCount,
            pollStartedOffsetMs,
            lastObservedStatus: lastStatus,
            lastStaleSummary,
            failureReason: `Probe did not converge within overallTimeoutMs (${String(probe.consistency.overallTimeoutMs)}ms).`,
            monotonicityEvent: null,
            milestones,
          },
          extractedVars: {},
          extractedTypedVars: {},
          requestsSent: totalRequestsSent,
          ...(hasObservedCacheTelemetry() ? { cacheStats } : {}),
        };
      }
      await interruptibleSleep(waitMs, abortSignal);
    }
  }
}
