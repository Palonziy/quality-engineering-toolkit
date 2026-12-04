import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
import { interpolateTemplateString, interpolateTemplateValue } from '../config/template-vars.js';
import type {
  ConsistencyPolicyDocument,
  ExecutedWriteResult,
  SetupStepConfig,
  WriteOperationConfig,
} from '../domain/types.js';
import { formatSafeSummary } from '../security/redaction.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import { extractSelectorTypedValue } from './assertions.js';
import { dispatchPinnedHttpRequest, type TlsRequestOptions } from './http-client.js';

export interface ConcurrencyLimiter {
  run<T>(fn: () => Promise<T>): Promise<T>;
}

export interface RequestBudget {
  tryConsume(): boolean;
}

export interface WriteExecutionOutput {
  writeResult: ExecutedWriteResult;
  writeEndNs: bigint;
  extractedVars: Record<string, string>;
  extractedTypedVars: Record<string, unknown>;
  writeEtag: string | null;
  requestsSent: number;
}

export function buildUrlWithParams(
  baseUrl: string,
  pathTemplate: string,
  templateVars: Record<string, string>,
  extraQuery?: Record<string, string>,
  authQuery?: Record<string, string>,
): URL {
  const baseObj = new URL(baseUrl);
  const url = new URL(baseUrl);
  const singleVarMatch = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/.exec(pathTemplate.trim());
  const singleVarVal = singleVarMatch?.[1] ? templateVars[singleVarMatch[1]] : undefined;

  if (singleVarVal && (singleVarVal.startsWith('/') || /^https?:\/\//i.test(singleVarVal))) {
    if (singleVarVal.includes('..') || singleVarVal.includes('\0')) {
      throw new Error(`Unsafe traversal sequence in extracted Location "${singleVarVal}".`);
    }
    const resolved = new URL(singleVarVal, baseObj);
    if (resolved.origin !== baseObj.origin) {
      throw new Error(
        `Extracted Location "${resolved.origin}" escapes target origin "${baseObj.origin}".`,
      );
    }
    url.pathname = resolved.pathname;
    for (const [k, v] of resolved.searchParams.entries()) {
      url.searchParams.append(k, v);
    }
  } else {
    const interpolatedPath = interpolateTemplateString(pathTemplate, templateVars, true);
    if (/^https?:\/\//i.test(interpolatedPath)) {
      const abs = new URL(interpolatedPath);
      if (abs.origin !== baseObj.origin) {
        throw new Error(`Probe URL "${abs.origin}" escapes target origin "${baseObj.origin}".`);
      }
      url.pathname = abs.pathname;
      for (const [k, v] of abs.searchParams.entries()) {
        url.searchParams.append(k, v);
      }
    } else {
      const qIdx = interpolatedPath.indexOf('?');
      const pathOnly = qIdx >= 0 ? interpolatedPath.slice(0, qIdx) : interpolatedPath;
      const rawQuery = qIdx >= 0 ? interpolatedPath.slice(qIdx + 1) : '';
      const baseClean = url.pathname.replace(/\/+$/, '');
      const relClean = pathOnly.replace(/^\/+/, '');
      url.pathname = relClean ? `${baseClean}/${relClean}` : baseClean || '/';
      if (rawQuery) {
        const qs = new URLSearchParams(rawQuery);
        for (const [k, v] of qs.entries()) {
          url.searchParams.append(k, v);
        }
      }
    }
  }

  for (const [k, v] of Object.entries(extraQuery ?? {})) {
    url.searchParams.set(k, interpolateTemplateString(v, templateVars, false));
  }
  for (const [k, v] of Object.entries(authQuery ?? {})) {
    url.searchParams.set(k, v);
  }
  return url;
}

export async function executeWriteTrigger(options: {
  writeCfg: WriteOperationConfig;
  policy: ConsistencyPolicyDocument;
  authMap: Map<string, ResolvedAuthMaterial>;
  templateVars: Record<string, string>;
  tlsOptions: TlsRequestOptions;
  redact: boolean;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
  labelPrefix?: string;
}): Promise<WriteExecutionOutput> {
  const {
    writeCfg,
    policy,
    authMap,
    templateVars,
    tlsOptions,
    redact,
    limiter,
    budget,
    abortSignal,
    labelPrefix = 'write',
  } = options;

  if (!writeCfg.enabled) {
    return {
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

  const authMat = (writeCfg.auth ? authMap.get(writeCfg.auth) : authMap.get('default')) ?? {
    headers: {},
    queryParams: {},
    secretValues: [],
  };
  await authMat.refreshIfExpired?.();

  const url = buildUrlWithParams(
    policy.target.baseUrl,
    writeCfg.path,
    templateVars,
    writeCfg.query,
    authMat.queryParams,
  );

  const headers: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...authMat.headers,
  };
  for (const [hk, hv] of Object.entries(writeCfg.headers ?? {})) {
    headers[hk.toLowerCase()] = interpolateTemplateString(hv, templateVars, false);
  }

  let bodyStr: string | undefined;
  if (writeCfg.body !== undefined && writeCfg.method !== 'GET' && writeCfg.method !== 'HEAD') {
    const resolvedBody = interpolateTemplateValue(writeCfg.body, templateVars);
    bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
    if (!('content-type' in headers)) {
      headers['content-type'] = 'application/json';
    }
  }

  const startNs = process.hrtime.bigint();
  let timeoutSig: AbortSignal | undefined;
  try {
    assertUrlSafetyPreFlight(
      url.toString(),
      policy.safety,
      policy.target.environment,
      `${labelPrefix}.url`,
    );
    const pinned = await verifyTargetAddressPreConnect(
      url.toString(),
      policy.safety,
      policy.target.environment,
    );
    if (budget && !budget.tryConsume()) {
      throw new Error(
        `Safety budget exhausted: exceeded safety.maxTotalRequests (${String(policy.safety.maxTotalRequests)}).`,
      );
    }
    timeoutSig = AbortSignal.timeout(writeCfg.timeoutMs);
    const signal = abortSignal ? AbortSignal.any([abortSignal, timeoutSig]) : timeoutSig;

    // Invariant: mutations execute strictly once — NEVER automatically retried
    const dispatch = () =>
      dispatchPinnedHttpRequest({
        url,
        method: writeCfg.method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        signal,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress: pinned,
        tlsOptions,
      });
    const res = limiter ? await limiter.run(dispatch) : await dispatch();

    const durationMs = Number(res.endNs - startNs) / 1_000_000;
    if (!writeCfg.expectedStatus.includes(res.status)) {
      return {
        writeResult: {
          executed: true,
          outcome: 'failed_status',
          status: res.status,
          durationMs,
          extractedKeys: [],
          errorMessage: `Expected status [${writeCfg.expectedStatus.join(', ')}], got ${String(res.status)}: ${formatSafeSummary(res.bodyText, redact, authMat.secretValues)}`,
        },
        writeEndNs: res.endNs,
        extractedVars: {},
        extractedTypedVars: {},
        writeEtag: res.headers['etag'] ?? null,
        requestsSent: 1,
      };
    }

    let parsedJson: unknown = undefined;
    let hasValidJson = false;
    if (res.bodyText.trim().length > 0) {
      try {
        parsedJson = JSON.parse(res.bodyText);
        hasValidJson = true;
      } catch {
        hasValidJson = false;
      }
    }

    const extractedVars: Record<string, string> = {};
    const extractedTypedVars: Record<string, unknown> = {};
    const extractedKeys: string[] = [];
    for (const [varName, selector] of Object.entries(writeCfg.extract ?? {})) {
      const val = extractSelectorTypedValue(
        selector,
        res.status,
        res.headers,
        parsedJson,
        hasValidJson,
      );
      if (val === null || val.stringValue === '') {
        return {
          writeResult: {
            executed: true,
            outcome: 'failed_extract',
            status: res.status,
            durationMs,
            extractedKeys,
            errorMessage: `${labelPrefix} succeeded (${String(res.status)}) but failed to extract "${varName}" via "${selector}".`,
          },
          writeEndNs: res.endNs,
          extractedVars: {},
          extractedTypedVars: {},
          writeEtag: res.headers['etag'] ?? null,
          requestsSent: 1,
        };
      }
      extractedVars[varName] = val.stringValue;
      extractedTypedVars[varName] = val.typedValue;
      extractedKeys.push(varName);
    }

    return {
      writeResult: {
        executed: true,
        outcome: 'success',
        status: res.status,
        durationMs,
        extractedKeys,
        errorMessage: null,
      },
      writeEndNs: res.endNs,
      extractedVars,
      extractedTypedVars,
      writeEtag: res.headers['etag'] ?? null,
      requestsSent: 1,
    };
  } catch (err) {
    const endNs = process.hrtime.bigint();
    const durationMs = Number(endNs - startNs) / 1_000_000;
    const isUserAbort = Boolean(abortSignal?.aborted);
    const isTimeout =
      !isUserAbort &&
      (Boolean(timeoutSig?.aborted) ||
        (err instanceof DOMException && err.name === 'TimeoutError') ||
        (err instanceof Error && err.name === 'TimeoutError'));
    return {
      writeResult: {
        executed: true,
        outcome: isTimeout ? 'timeout' : 'error',
        status: null,
        durationMs,
        extractedKeys: [],
        errorMessage: isUserAbort
          ? `${labelPrefix} cancelled by abort signal.`
          : formatSafeSummary((err as Error).message, redact, authMat.secretValues),
      },
      writeEndNs: endNs,
      extractedVars: {},
      extractedTypedVars: {},
      writeEtag: null,
      requestsSent: 1,
    };
  }
}

export async function executeSetupSteps(options: {
  steps: SetupStepConfig[];
  policy: ConsistencyPolicyDocument;
  authMap: Map<string, ResolvedAuthMaterial>;
  templateVars: Record<string, string>;
  tlsOptions: TlsRequestOptions;
  redact: boolean;
  limiter?: ConcurrencyLimiter;
  budget?: RequestBudget;
  abortSignal?: AbortSignal;
}): Promise<{
  ok: boolean;
  extractedVars: Record<string, string>;
  extractedTypedVars: Record<string, unknown>;
  requestsSent: number;
  failedOutcome?: ExecutedWriteResult;
}> {
  const { steps, policy, authMap, templateVars, tlsOptions, redact, limiter, budget, abortSignal } =
    options;
  const vars: Record<string, string> = { ...templateVars };
  const typedVars: Record<string, unknown> = {};
  let requestsSent = 0;

  for (let i = 0; i < steps.length; i += 1) {
    const step = steps[i];
    if (!step) continue;
    const stepName = step.name ?? `#${String(i + 1)}`;
    const out = await executeWriteTrigger({
      writeCfg: { ...step, enabled: true },
      policy,
      authMap,
      templateVars: vars,
      tlsOptions,
      redact,
      ...(limiter ? { limiter } : {}),
      ...(budget ? { budget } : {}),
      ...(abortSignal ? { abortSignal } : {}),
      labelPrefix: `setup.${stepName}`,
    });
    requestsSent += out.requestsSent;
    if (out.writeResult.outcome !== 'success') {
      return {
        ok: false,
        extractedVars: {},
        extractedTypedVars: {},
        requestsSent,
        failedOutcome: {
          ...out.writeResult,
          errorMessage: `Setup step "${stepName}" failed: ${out.writeResult.errorMessage ?? out.writeResult.outcome}`,
        },
      };
    }
    Object.assign(vars, out.extractedVars);
    Object.assign(typedVars, out.extractedTypedVars);
  }

  return {
    ok: true,
    extractedVars: vars,
    extractedTypedVars: typedVars,
    requestsSent,
  };
}
