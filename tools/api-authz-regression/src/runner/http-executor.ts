import { buildSafeReproductionHint, type ResolvedActorMaterial } from '../auth/auth-provider.js';
import { CliUsageError } from '../domain/errors.js';
import type {
  AuthzPolicyDocument,
  ExecutedTestResult,
  FailureType,
  LifecycleStep,
  OpenApiOperationIndex,
  ResolvedTestCase,
} from '../domain/types.js';
import { formatSafeErrorSummary } from '../security/redaction.js';
import {
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import {
  evaluateResponseAssertions,
  getJsonPathValues,
  type HttpResponseCapture,
} from './assertions.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type RawHttpResponse,
  type TlsRequestOptions,
} from './http-client.js';
import { RateLimiter } from './rate-limiter.js';

const MAX_REDIRECT_HOPS = 3;
const RUNTIME_VAR_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
const ENCODED_RUNTIME_VAR_REGEX = /(?:%24|\$)(?:%7B|\{)([A-Za-z_][A-Za-z0-9_]*)(?:%7D|\})/gi;

function substituteRuntimeString(
  raw: string,
  runtimeVars: Record<string, string>,
  encodeValues: boolean,
): string {
  const replaceFn = (_full: string, name: string): string => {
    const val = runtimeVars[name];
    if (val === undefined) return _full;
    if (encodeValues && (val.includes('..') || val.includes('\0'))) {
      throw new CliUsageError(`Unsafe path traversal sequence in runtime variable "${name}".`);
    }
    return encodeValues ? encodeURIComponent(val) : val;
  };
  return raw.replace(ENCODED_RUNTIME_VAR_REGEX, replaceFn).replace(RUNTIME_VAR_REGEX, replaceFn);
}

function substituteRuntimeBody(val: unknown, runtimeVars: Record<string, string>): unknown {
  if (typeof val === 'string') {
    return substituteRuntimeString(val, runtimeVars, false);
  }
  if (Array.isArray(val)) {
    return val.map((item) => substituteRuntimeBody(item, runtimeVars));
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = substituteRuntimeBody(v, runtimeVars);
    }
    return out;
  }
  return val;
}

function applyRuntimeVarsToCase(
  tc: ResolvedTestCase,
  runtimeVars: Record<string, string>,
): ResolvedTestCase {
  if (Object.keys(runtimeVars).length === 0) return tc;

  const resolvedPath = substituteRuntimeString(tc.resolvedPath, runtimeVars, true);
  const queryParams: Record<string, string> = {};
  for (const [k, v] of Object.entries(tc.queryParams)) {
    queryParams[k] = substituteRuntimeString(v, runtimeVars, false);
  }
  const extraHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(tc.extraHeaders)) {
    extraHeaders[k] = substituteRuntimeString(v, runtimeVars, false);
  }

  const parsed = new URL(tc.fullUrl);
  const origQueryKeys = Object.keys(tc.queryParams);
  parsed.pathname = parsed.pathname.replace(ENCODED_RUNTIME_VAR_REGEX, (full, name: string) => {
    const val = runtimeVars[name];
    if (val === undefined) return full;
    if (val.includes('..') || val.includes('\0')) {
      throw new CliUsageError(`Unsafe path traversal sequence in runtime variable "${name}".`);
    }
    return encodeURIComponent(val);
  });
  for (const qk of origQueryKeys) {
    const resolvedQ = queryParams[qk];
    if (resolvedQ !== undefined) {
      parsed.searchParams.set(qk, resolvedQ);
    }
  }

  return {
    ...tc,
    resolvedPath,
    fullUrl: parsed.toString(),
    queryParams,
    extraHeaders,
    ...(tc.requestBody !== undefined
      ? { requestBody: substituteRuntimeBody(tc.requestBody, runtimeVars) }
      : {}),
  };
}

async function runLifecycleStep(
  step: LifecycleStep,
  kind: 'setup' | 'teardown',
  secretsMap: Map<string, ResolvedActorMaterial>,
  policy: AuthzPolicyDocument,
  tlsOptions: TlsRequestOptions,
  runtimeVars: Record<string, string>,
  openApiIndex?: OpenApiOperationIndex,
): Promise<void> {
  const op = step.operationId ? openApiIndex?.byOperationId.get(step.operationId) : undefined;
  const rawMethod = step.method ?? op?.method ?? (kind === 'setup' ? 'POST' : 'DELETE');
  const rawPath = step.path ?? op?.pathTemplate;
  if (!rawPath) {
    throw new CliUsageError(
      `Lifecycle ${kind} step "${step.id}" could not resolve a path (provide path or valid operationId).`,
    );
  }

  const resolvedPath = substituteRuntimeString(
    rawPath.startsWith('/') ? rawPath : `/${rawPath}`,
    runtimeVars,
    true,
  );
  const targetUrl = new URL(policy.target.baseUrl);
  const basePathClean = targetUrl.pathname.replace(/\/+$/, '');
  const relPathClean = resolvedPath.replace(/^\/+/, '');
  targetUrl.pathname = relPathClean ? `${basePathClean}/${relPathClean}` : basePathClean || '/';

  const actorMat = secretsMap.get(step.actor) ?? {
    headers: {},
    queryParams: {},
    secretValues: [],
  };
  for (const [qk, qv] of Object.entries(step.query ?? {})) {
    targetUrl.searchParams.set(qk, substituteRuntimeString(qv, runtimeVars, false));
  }
  for (const [qk, qv] of Object.entries(actorMat.queryParams)) {
    targetUrl.searchParams.set(qk, qv);
  }

  const headers: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...actorMat.headers,
  };
  for (const [hk, hv] of Object.entries(step.headers ?? {})) {
    headers[hk.toLowerCase()] = substituteRuntimeString(hv, runtimeVars, false);
  }

  let bodyStr: string | undefined;
  if (step.body !== undefined && rawMethod !== 'GET' && rawMethod !== 'HEAD') {
    const resolvedBody = substituteRuntimeBody(step.body, runtimeVars);
    bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
    if (!('content-type' in headers)) {
      headers['content-type'] = 'application/json';
    }
  }

  const pinned = await verifyTargetAddressPreConnect(
    targetUrl.toString(),
    policy.safety,
    policy.target.environment,
  );
  const res = await dispatchPinnedHttpRequest({
    url: targetUrl,
    method: rawMethod,
    headers,
    ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    timeoutMs: policy.safety.timeoutMs,
    maxResponseBytes: policy.safety.maxResponseBytes,
    pinnedAddress: pinned,
    tlsOptions,
  });

  const okStatuses = step.expectedStatus ?? [200, 201, 202, 204];
  if (!okStatuses.includes(res.status)) {
    if (kind === 'setup') {
      throw new CliUsageError(
        `Setup step "${step.id}" (${rawMethod} ${resolvedPath}) returned HTTP ${String(res.status)}; expected [${okStatuses.join(', ')}].`,
      );
    }
    return;
  }

  if (step.extract && Object.keys(step.extract).length > 0) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(res.bodyText);
    } catch {
      throw new CliUsageError(
        `Setup step "${step.id}" did not return valid JSON for extract variables.`,
      );
    }
    for (const [varName, jsonPath] of Object.entries(step.extract)) {
      const lookup = getJsonPathValues(parsedJson, jsonPath);
      const val = lookup.values[0];
      if (!lookup.found || val === undefined || val === null) {
        throw new CliUsageError(
          `Setup step "${step.id}" could not extract "${varName}" at "${jsonPath}".`,
        );
      }
      runtimeVars[varName] =
        typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean'
          ? String(val)
          : JSON.stringify(val);
    }
  }
}

function makeErrorResult(
  tc: ResolvedTestCase,
  failureType: FailureType,
  reason: string,
  latencyMs: number | null,
): ExecutedTestResult {
  return {
    caseId: tc.caseId,
    policyId: tc.policyId,
    policyName: tc.policyName,
    actorId: tc.actorId,
    actorRoles: tc.actorRoles,
    actorTenant: tc.actorTenant,
    resourceId: tc.resourceId,
    method: tc.method,
    resolvedPath: tc.resolvedPath,
    operationId: tc.operationId,
    expectedDecision: tc.expectedDecision,
    expectedStatus: tc.expectedStatus,
    inferredCategory: tc.inferredCategory,
    verdict: 'error',
    failureType,
    owaspCategory: null,
    actualStatus: null,
    actualContentType: null,
    latencyMs,
    reason,
    reproductionHint: buildSafeReproductionHint(tc),
    responseTruncated: false,
  };
}

async function executeSingleTestCase(
  tc: ResolvedTestCase,
  actorMaterial: ResolvedActorMaterial,
  policy: AuthzPolicyDocument,
  limiter: RateLimiter,
  redact: boolean,
  tlsOptions: TlsRequestOptions,
): Promise<ExecutedTestResult> {
  const startMs = Date.now();
  await limiter.waitTurn();

  let pinnedAddress: VerifiedTargetAddress | null;
  try {
    pinnedAddress = await verifyTargetAddressPreConnect(
      tc.fullUrl,
      policy.safety,
      policy.target.environment,
    );
  } catch (err) {
    return makeErrorResult(
      tc,
      'ERROR_SAFETY_BLOCKED',
      `Safety pre-connect check blocked request: ${(err as Error).message}`,
      Date.now() - startMs,
    );
  }

  let currentUrl = new URL(tc.fullUrl);
  for (const [qk, qv] of Object.entries(actorMaterial.queryParams)) {
    currentUrl.searchParams.set(qk, qv);
  }

  let currentMethod = tc.method;
  let headers: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...tc.extraHeaders,
    ...actorMaterial.headers,
  };

  let bodyStr: string | undefined;
  if (tc.requestBody !== undefined && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
    bodyStr = typeof tc.requestBody === 'string' ? tc.requestBody : JSON.stringify(tc.requestBody);
    if (!Object.keys(headers).some((h) => h.toLowerCase() === 'content-type')) {
      headers['content-type'] = 'application/json';
    }
  }

  try {
    let response: RawHttpResponse | null = null;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      response = await dispatchPinnedHttpRequest({
        url: currentUrl,
        method: currentMethod,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        timeoutMs: policy.safety.timeoutMs,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress,
        tlsOptions,
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      if (!isRedirect || policy.safety.followRedirects === 'never') {
        break;
      }

      const loc = response.location;
      if (!loc) break;

      let nextUrl: URL;
      try {
        nextUrl = new URL(loc, currentUrl);
      } catch {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked malformed redirect location header.`,
          Date.now() - startMs,
        );
      }

      if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked redirect to disallowed protocol "${nextUrl.protocol}".`,
          Date.now() - startMs,
        );
      }

      if (nextUrl.origin !== currentUrl.origin) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked cross-origin redirect from "${currentUrl.origin}" to "${nextUrl.origin}".`,
          Date.now() - startMs,
        );
      }

      try {
        pinnedAddress = await verifyTargetAddressPreConnect(
          nextUrl.toString(),
          policy.safety,
          policy.target.environment,
        );
      } catch (err) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked redirect to unapproved/unsafe destination: ${(err as Error).message}`,
          Date.now() - startMs,
        );
      }

      if (response.status === 301 || response.status === 302 || response.status === 303) {
        currentMethod = 'GET';
        bodyStr = undefined;
        const nextHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(headers)) {
          if (k.toLowerCase() !== 'content-type' && k.toLowerCase() !== 'content-length') {
            nextHeaders[k] = v;
          }
        }
        headers = nextHeaders;
      }

      currentUrl = nextUrl;
      if (hop === MAX_REDIRECT_HOPS) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Exceeded maximum safe redirect hops (${String(MAX_REDIRECT_HOPS)}).`,
          Date.now() - startMs,
        );
      }
    }

    if (!response) {
      return makeErrorResult(
        tc,
        'ERROR_NETWORK',
        'No HTTP response received.',
        Date.now() - startMs,
      );
    }

    const capture: HttpResponseCapture = {
      status: response.status,
      contentType: response.contentType,
      bodyText: response.bodyText,
      truncated: response.truncated,
      latencyMs: Date.now() - startMs,
    };
    return evaluateResponseAssertions(tc, capture, redact, actorMaterial.secretValues);
  } catch (err) {
    const isTimeout =
      (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) ||
      (err instanceof Error && err.name === 'TimeoutError');
    return makeErrorResult(
      tc,
      isTimeout ? 'ERROR_TIMEOUT' : 'ERROR_NETWORK',
      formatSafeErrorSummary(
        isTimeout
          ? `Request timed out after ${String(policy.safety.timeoutMs)}ms`
          : (err as Error).message,
        redact,
        actorMaterial.secretValues,
      ),
      Date.now() - startMs,
    );
  }
}

export async function executeAuthorizationSuite(
  cases: ResolvedTestCase[],
  secretsMap: Map<string, ResolvedActorMaterial>,
  policy: AuthzPolicyDocument,
  options: { redact?: boolean; openApiIndex?: OpenApiOperationIndex } = {},
): Promise<ExecutedTestResult[]> {
  const redact = options.redact ?? true;
  const tlsOptions = loadTlsRequestOptions(policy.safety.tls);
  const runtimeVars: Record<string, string> = {};

  try {
    for (const step of policy.setup ?? []) {
      await runLifecycleStep(
        step,
        'setup',
        secretsMap,
        policy,
        tlsOptions,
        runtimeVars,
        options.openApiIndex,
      );
    }

    const effectiveCases = cases.map((tc) => applyRuntimeVarsToCase(tc, runtimeVars));
    const limiter = new RateLimiter(policy.safety.rateLimitRps);
    const results: ExecutedTestResult[] = new Array<ExecutedTestResult>(effectiveCases.length);
    let nextIdx = 0;

    const workerCount = Math.min(policy.safety.concurrency, Math.max(1, effectiveCases.length));

    async function worker(): Promise<void> {
      while (nextIdx < effectiveCases.length) {
        const current = nextIdx;
        nextIdx += 1;
        const tc = effectiveCases[current];
        if (!tc) continue;
        const actorMat = secretsMap.get(tc.actorId) ?? {
          headers: {},
          queryParams: {},
          secretValues: [],
        };
        results[current] = await executeSingleTestCase(
          tc,
          actorMat,
          policy,
          limiter,
          redact,
          tlsOptions,
        );
      }
    }

    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    return results.sort((a, b) => a.caseId.localeCompare(b.caseId));
  } finally {
    for (const step of policy.teardown ?? []) {
      try {
        await runLifecycleStep(
          step,
          'teardown',
          secretsMap,
          policy,
          tlsOptions,
          runtimeVars,
          options.openApiIndex,
        );
      } catch {
        // Best-effort teardown cleanup; never mask primary setup/execution result
      }
    }
  }
}
