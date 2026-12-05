import { EXIT_CODES } from '../cli/exit-codes.js';
import type { ResolvedAuthMaterial } from '../auth/auth-provider.js';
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
  readBoundedTextFile,
  resolveContainedFilePath,
  DEFAULT_BODY_MAX_BYTES,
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
  authMap: Map<string, ResolvedAuthMaterial>;
  templateVars: Record<string, string>;
  tlsOptions: LoadedTlsOptions;
  budget: RequestBudget;
  secretValues: string[];
  signal?: AbortSignal;
}

export async function resolveHttpSpecMaterial(
  spec: HttpRequestSpec,
  ctx: ExecutedRequestContext,
  overrideBody?: unknown,
  overrideHeaders?: Record<string, string>,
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

  if (spec.auth && spec.auth !== 'none') {
    const authMaterial = ctx.authMap.get(spec.auth);
    if (!authMaterial) {
      throw new RaceGuardError(`Unknown auth profile "${spec.auth}"`, EXIT_CODES.INPUT_ERROR);
    }
    if (authMaterial.refreshIfExpired) {
      await authMaterial.refreshIfExpired();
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
      const interpolated = interpolateTemplateValue(effectiveBody, ctx.templateVars);
      bodyText = JSON.stringify(interpolated);
      if (!headers['Content-Type'] && !headers['content-type']) {
        headers['Content-Type'] = 'application/json';
      }
    }
  } else if (spec.bodyFile) {
    const resolvedFile = resolveContainedFilePath(spec.bodyFile, process.cwd(), 'bodyFile');
    const rawFile = readBoundedTextFile(resolvedFile, 'bodyFile', DEFAULT_BODY_MAX_BYTES).content;
    bodyText = interpolateTemplateString(rawFile, ctx.templateVars);
    if (!headers['Content-Type'] && !headers['content-type']) {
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
): Promise<HttpDispatchResult> {
  ctx.budget.consume(1);
  const material = await resolveHttpSpecMaterial(spec, ctx);
  return dispatchPinnedHttpRequest({
    url: material.url,
    method: spec.method,
    headers: material.headers,
    ...(material.bodyText !== undefined ? { body: material.bodyText } : {}),
    timeoutMs: spec.timeoutMs,
    safety: ctx.policy.safety,
    environment: ctx.policy.target.environment,
    tlsOptions: ctx.tlsOptions,
    ...(ctx.signal ? { signal: ctx.signal } : {}),
  });
}

function extractVariablesFromResponse(
  extractMap: Record<string, string> | undefined,
  dispatch: HttpDispatchResult,
  templateVars: Record<string, string>,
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
        errorMessage: `Setup step "${label}" failed: ${formatSafeSummary(res.transportError ?? 'no response', true, ctx.secretValues)}`,
      };
    }
    if (!step.expectedStatus.includes(res.status)) {
      return {
        passed: false,
        errorMessage: `Setup step "${label}" returned status ${String(res.status)}, expected [${step.expectedStatus.join(', ')}]`,
      };
    }
    extractVariablesFromResponse(step.extract, res, ctx.templateVars);
  }

  return { passed: true, errorMessage: null };
}

export async function executeStateCheck(
  stateConfig: StateCheckConfig | undefined,
  ctx: ExecutedRequestContext,
  label: 'initialState' | 'finalState',
): Promise<{
  snapshot: StateSnapshotRecord;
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
      parsedJson: undefined,
      hasValidJson: false,
    };
  }

  if (stateConfig.settleDelayMs && stateConfig.settleDelayMs > 0) {
    await new Promise<void>((resolve) => setTimeout(resolve, stateConfig.settleDelayMs));
  }

  const res = await dispatchSpecRequest(stateConfig.request, ctx);
  const bodySummary = res.bodyText
    ? formatSafeSummary(res.bodyText.slice(0, 400), true, ctx.secretValues)
    : null;

  if (res.transportError !== null || res.status === null) {
    return {
      snapshot: {
        executed: true,
        passed: false,
        status: res.status,
        bodySummary,
        extracted: {},
        errorMessage: `${label} request failed: ${formatSafeSummary(res.transportError ?? 'no response', true, ctx.secretValues)}`,
      },
      parsedJson: res.parsedJson,
      hasValidJson: res.hasValidJson,
    };
  }

  if (!stateConfig.expectedStatus.includes(res.status)) {
    return {
      snapshot: {
        executed: true,
        passed: false,
        status: res.status,
        bodySummary,
        extracted: {},
        errorMessage: `${label} returned status ${String(res.status)}, expected [${stateConfig.expectedStatus.join(', ')}]`,
      },
      parsedJson: res.parsedJson,
      hasValidJson: res.hasValidJson,
    };
  }

  const extracted = extractVariablesFromResponse(stateConfig.extract, res, ctx.templateVars);

  if (stateConfig.assertions.length > 0) {
    const assertionRes = evaluateAssertionRules(stateConfig.assertions, {
      status: res.status,
      headers: res.headers,
      parsedJson: res.parsedJson,
      hasValidJson: res.hasValidJson,
      runtimeVars: ctx.templateVars,
    });
    if (!assertionRes.passed) {
      return {
        snapshot: {
          executed: true,
          passed: false,
          status: res.status,
          bodySummary,
          extracted,
          errorMessage: `${label} assertion failed: ${assertionRes.failedDetail ?? 'unknown mismatch'}`,
        },
        parsedJson: res.parsedJson,
        hasValidJson: res.hasValidJson,
      };
    }
  }

  return {
    snapshot: {
      executed: true,
      passed: true,
      status: res.status,
      bodySummary,
      extracted,
      errorMessage: null,
    },
    parsedJson: res.parsedJson,
    hasValidJson: res.hasValidJson,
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

  try {
    const res = await dispatchSpecRequest(cleanup, ctx);
    if (res.status !== null && cleanup.expectedStatus.includes(res.status)) {
      return 'passed';
    }
    return 'failed';
  } catch {
    return 'failed';
  }
}
