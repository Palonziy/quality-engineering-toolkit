import type http from 'node:http';
import type https from 'node:https';
import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
import { EXIT_CODES } from '../cli/exit-codes.js';
import { interpolateTemplateString, interpolateTemplateValue } from '../config/template-vars.js';
import { RaceGuardError } from '../domain/errors.js';
import type {
  CleanupOperationConfig,
  HttpRequestSpec,
  RacePolicyDocument,
  SetupStepConfig,
  StateCheckConfig,
  StateSnapshotRecord,
} from '../domain/types.js';
import {
  DEFAULT_BODY_MAX_BYTES,
  readBoundedTextFile,
  resolveContainedFilePath,
} from '../input/file-reader.js';
import type { RequestBudget } from '../scheduler/barrier.js';
import {
  buildSafeTargetUrl,
  dispatchPinnedHttpRequest,
  type HttpDispatchResult,
  type LoadedTlsOptions,
} from '../scheduler/http1-client.js';
import { formatSafeSummary } from '../security/redaction.js';
import { evaluateAssertionRules, extractSelectorTypedValue } from './assertions.js';

export interface ExecutedRequestContext {
  policy: RacePolicyDocument;
  policyBaseDir: string;
  authMap: Map<string, ResolvedAuthMaterial>;
  templateVars: Record<string, string>;
  runtimeTypedVars: Record<string, unknown>;
  tlsOptions: LoadedTlsOptions;
  budget: RequestBudget;
  secretSet: Set<string>;
  agent?: http.Agent | https.Agent;
  signal?: AbortSignal;
}

export async function abortableDelay(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (ms <= 0) {
    return !signal?.aborted;
  }
  if (signal?.aborted) {
    return false;
  }
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export async function resolveHttpSpecMaterial(
  spec: HttpRequestSpec,
  ctx: ExecutedRequestContext,
  overrideBody?: unknown,
  overrideHeaders?: Record<string, string>,
  overrideAuthName?: string,
): Promise<{
  url: string;
  headers: Record<string, string>;
  bodyText?: string;
}> {
  const resolvedPath = interpolateTemplateString(spec.path, ctx.templateVars);
  const query: Record<string, string> = {};

  if (spec.query) {
    for (const [k, v] of Object.entries(spec.query)) {
      query[k] = interpolateTemplateString(v, ctx.templateVars);
    }
  }

  const headers: Record<string, string> = {};
  if (spec.headers) {
    for (const [k, v] of Object.entries(spec.headers)) {
      headers[k] = interpolateTemplateString(v, ctx.templateVars);
    }
  }

  const effectiveAuth = overrideAuthName ?? spec.auth;
  if (effectiveAuth && effectiveAuth !== 'none') {
    const authMaterial = ctx.authMap.get(effectiveAuth);
    if (!authMaterial) {
      throw new RaceGuardError(`Unknown auth profile "${effectiveAuth}"`, EXIT_CODES.INPUT_ERROR);
    }
    if (authMaterial.refreshIfExpired) {
      await authMaterial.refreshIfExpired();
    }
    for (const s of authMaterial.secretValues) {
      ctx.secretSet.add(s);
    }
    for (const [k, v] of Object.entries(authMaterial.headers)) {
      headers[k] = v;
    }
    for (const [k, v] of Object.entries(authMaterial.queryParams)) {
      query[k] = v;
    }
  }

  if (overrideHeaders) {
    for (const [k, v] of Object.entries(overrideHeaders)) {
      headers[k] = v;
    }
  }

  let bodyText: string | undefined;
  const effectiveBody = overrideBody !== undefined ? overrideBody : spec.body;

  if (effectiveBody !== undefined) {
    if (typeof effectiveBody === 'string') {
      bodyText = interpolateTemplateString(effectiveBody, ctx.templateVars);
    } else {
      const interpolated = interpolateTemplateValue(
        effectiveBody,
        ctx.templateVars,
        ctx.runtimeTypedVars,
      );
      bodyText = JSON.stringify(interpolated);
      const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === 'content-type');
      if (!hasContentType) {
        headers['Content-Type'] = 'application/json';
      }
    }
  } else if (spec.bodyFile) {
    const resolvedFile = resolveContainedFilePath(spec.bodyFile, ctx.policyBaseDir, 'bodyFile');
    const rawFile = readBoundedTextFile(resolvedFile, 'bodyFile', DEFAULT_BODY_MAX_BYTES).content;
    bodyText = interpolateTemplateString(rawFile, ctx.templateVars);
    const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === 'content-type');
    if (!hasContentType) {
      headers['Content-Type'] = 'application/json';
    }
  }

  const url = buildSafeTargetUrl(ctx.policy.target.baseUrl, resolvedPath, query);
  return {
    url,
    headers,
    ...(bodyText !== undefined ? { bodyText } : {}),
  };
}

export async function dispatchSpecRequest(
  spec: HttpRequestSpec,
  ctx: ExecutedRequestContext,
  options: { bypassBudget?: boolean; overrideSignal?: AbortSignal } = {},
): Promise<HttpDispatchResult> {
  // Cleanup bypasses the budget limit (it must run even when the budget is exhausted) but
  // is still counted, so the reported request total includes it.
  ctx.budget.consume(1, options.bypassBudget ?? false);
  const material = await resolveHttpSpecMaterial(spec, ctx);
  const sig = options.overrideSignal ?? ctx.signal;
  return dispatchPinnedHttpRequest({
    url: material.url,
    method: spec.method,
    headers: material.headers,
    ...(material.bodyText !== undefined ? { body: material.bodyText } : {}),
    timeoutMs: spec.timeoutMs,
    safety: ctx.policy.safety,
    environment: ctx.policy.target.environment,
    tlsOptions: ctx.tlsOptions,
    budget: ctx.budget,
    ...(options.bypassBudget ? { budgetForce: true } : {}),
    ...(ctx.agent ? { agent: ctx.agent } : {}),
    ...(sig ? { signal: sig } : {}),
  });
}

function extractVariablesFromResponse(
  extractMap: Record<string, string> | undefined,
  dispatch: HttpDispatchResult,
  templateVars: Record<string, string>,
  runtimeTypedVars: Record<string, unknown>,
): Record<string, unknown> {
  const extractedValues: Record<string, unknown> = {};
  if (!extractMap) {
    return extractedValues;
  }

  const status = dispatch.status ?? 0;
  for (const [varName, selector] of Object.entries(extractMap)) {
    const val = extractSelectorTypedValue(
      selector,
      status,
      dispatch.headers,
      dispatch.parsedJson,
      dispatch.hasValidJson,
    );
    if (val !== null) {
      extractedValues[varName] = val.typedValue;
      templateVars[varName] = val.stringValue;
      runtimeTypedVars[varName] = val.typedValue;
    }
  }
  return extractedValues;
}

export async function executeSetupSteps(
  steps: SetupStepConfig[] | undefined,
  ctx: ExecutedRequestContext,
): Promise<{ passed: boolean; errorMessage: string | null }> {
  if (!steps || steps.length === 0) {
    return { passed: true, errorMessage: null };
  }

  const secrets = Array.from(ctx.secretSet);
  for (let i = 0; i < steps.length; i += 1) {
    const step = steps[i];
    if (!step) {
      continue;
    }
    const label = step.name ?? `setup[${String(i)}]`;
    const res = await dispatchSpecRequest(step, ctx);
    if (res.transportError !== null || res.status === null) {
      return {
        passed: false,
        errorMessage: `Setup step "${label}" failed: ${formatSafeSummary(res.transportError ?? 'no response', true, secrets)}`,
      };
    }
    if (!step.expectedStatus.includes(res.status)) {
      return {
        passed: false,
        errorMessage: `Setup step "${label}" returned status ${String(res.status)}, expected [${step.expectedStatus.join(', ')}]`,
      };
    }
    extractVariablesFromResponse(step.extract, res, ctx.templateVars, ctx.runtimeTypedVars);
  }

  return { passed: true, errorMessage: null };
}

export async function executeStateCheck(
  stateConfig: StateCheckConfig | undefined,
  ctx: ExecutedRequestContext,
  label: 'initialState' | 'finalState',
): Promise<{
  snapshot: StateSnapshotRecord;
  headers: Record<string, string>;
  parsedJson: unknown;
  hasValidJson: boolean;
}> {
  if (!stateConfig) {
    return {
      snapshot: {
        executed: false,
        passed: true,
        status: null,
        bodySummary: null,
        extracted: {},
        errorMessage: null,
      },
      headers: {},
      parsedJson: undefined,
      hasValidJson: false,
    };
  }

  if (stateConfig.settleDelayMs && stateConfig.settleDelayMs > 0) {
    const proceeded = await abortableDelay(stateConfig.settleDelayMs, ctx.signal);
    if (!proceeded) {
      return {
        snapshot: {
          executed: false,
          passed: false,
          status: null,
          bodySummary: null,
          extracted: {},
          errorMessage: `${label} cancelled during settleDelayMs`,
        },
        headers: {},
        parsedJson: undefined,
        hasValidJson: false,
      };
    }
  }

  const pollDeadlineMs = stateConfig.poll ? performance.now() + stateConfig.poll.timeoutMs : 0;

  for (let attempt = 0; attempt < 200; attempt += 1) {
    const secrets = Array.from(ctx.secretSet);
    const res = await dispatchSpecRequest(stateConfig.request, ctx);
    const bodySummary = res.bodyText
      ? formatSafeSummary(res.bodyText.slice(0, 400), true, secrets)
      : null;

    let failureReason: string | null = null;
    let extracted: Record<string, unknown> = {};

    if (res.transportError !== null || res.status === null) {
      failureReason = `${label} request failed: ${formatSafeSummary(res.transportError ?? 'no response', true, secrets)}`;
    } else if (!stateConfig.expectedStatus.includes(res.status)) {
      failureReason = `${label} returned status ${String(res.status)}, expected [${stateConfig.expectedStatus.join(', ')}]`;
    } else {
      extracted = extractVariablesFromResponse(
        stateConfig.extract,
        res,
        ctx.templateVars,
        ctx.runtimeTypedVars,
      );

      if (stateConfig.assertions.length > 0) {
        const assertionRes = evaluateAssertionRules(stateConfig.assertions, {
          status: res.status,
          headers: res.headers,
          parsedJson: res.parsedJson,
          hasValidJson: res.hasValidJson,
          runtimeVars: ctx.templateVars,
          runtimeTypedVars: ctx.runtimeTypedVars,
        });
        if (!assertionRes.passed) {
          failureReason = `${label} assertion failed: ${formatSafeSummary(assertionRes.failedDetail ?? 'unknown mismatch', true, secrets)}`;
        }
      }
    }

    if (failureReason === null) {
      return {
        snapshot: {
          executed: true,
          passed: true,
          status: res.status,
          bodySummary,
          extracted,
          errorMessage: null,
        },
        headers: res.headers,
        parsedJson: res.parsedJson,
        hasValidJson: res.hasValidJson,
      };
    }

    const canPollAgain =
      stateConfig.poll !== undefined && !ctx.signal?.aborted && performance.now() < pollDeadlineMs;

    if (!canPollAgain) {
      return {
        snapshot: {
          executed: true,
          passed: false,
          status: res.status,
          bodySummary,
          extracted,
          errorMessage: failureReason,
        },
        headers: res.headers,
        parsedJson: res.parsedJson,
        hasValidJson: res.hasValidJson,
      };
    }

    const waitMs = Math.min(
      stateConfig.poll?.intervalMs ?? 100,
      Math.max(1, Math.round(pollDeadlineMs - performance.now())),
    );
    const proceeded = await abortableDelay(waitMs, ctx.signal);
    if (!proceeded) {
      return {
        snapshot: {
          executed: true,
          passed: false,
          status: res.status,
          bodySummary,
          extracted,
          errorMessage: `${label} cancelled during polling`,
        },
        headers: res.headers,
        parsedJson: res.parsedJson,
        hasValidJson: res.hasValidJson,
      };
    }
  }

  return {
    snapshot: {
      executed: true,
      passed: false,
      status: null,
      bodySummary: null,
      extracted: {},
      errorMessage: `${label} exceeded maximum poll attempts (200)`,
    },
    headers: {},
    parsedJson: undefined,
    hasValidJson: false,
  };
}

export async function executeCleanupStep(
  cleanup: CleanupOperationConfig | undefined,
  ctx: ExecutedRequestContext,
): Promise<'not_configured' | 'skipped' | 'passed' | 'failed'> {
  if (!cleanup) {
    return 'not_configured';
  }
  if (!cleanup.enabled) {
    return 'skipped';
  }

  const cleanupController = new AbortController();
  const cleanupTimer = setTimeout(() => {
    cleanupController.abort();
  }, cleanup.timeoutMs);

  try {
    const res = await dispatchSpecRequest(cleanup, ctx, {
      bypassBudget: true,
      overrideSignal: cleanupController.signal,
    });
    if (res.status !== null && cleanup.expectedStatus.includes(res.status)) {
      return 'passed';
    }
    return 'failed';
  } catch {
    return 'failed';
  } finally {
    clearTimeout(cleanupTimer);
  }
}
