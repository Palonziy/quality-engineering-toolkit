import {
  acquireDynamicActorMaterial,
  buildSafeReproductionHint,
  isDynamicAuth,
  type ResolvedActorMaterial,
} from '../auth/auth-provider.js';
import { AuthzError, CliUsageError, ExecutionError } from '../domain/errors.js';
import type {
  AuthzPolicyDocument,
  ExecutedTestResult,
  FailureType,
  LifecycleStep,
  OpenApiOperationIndex,
  RedirectHop,
  ResolvedTestCase,
} from '../domain/types.js';
import { buildTargetUrl } from '../matrix/matrix-builder.js';
import {
  formatSafeErrorSummary,
  isSecretLikeName,
  maskKnownSecrets,
  sanitizeText,
} from '../security/redaction.js';
import {
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import { evaluateResponseAssertions, type HttpResponseCapture } from './assertions.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type RawHttpResponse,
  type TlsRequestOptions,
} from './http-client.js';
import { getJsonPathValues } from './json-path.js';
import { RateLimiter } from './rate-limiter.js';

const MAX_REDIRECT_HOPS = 3;
/** A 401 only triggers re-authentication when the credential is at least this old. */
const DEFAULT_REAUTH_MIN_AGE_MS = 10_000;
/** Upper bound on 401-triggered re-authentications per actor and run. */
const MAX_REAUTH_ON_401_PER_ACTOR = 3;
const EXPIRY_SKEW_MS = 5_000;
const RUNTIME_VAR_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
const ENCODED_RUNTIME_VAR_REGEX = /(?:%24|\$)(?:%7B|\{)([A-Za-z_][A-Za-z0-9_]*)(?:%7D|\})/gi;
const LOGIN_PATH_SEGMENT_REGEX =
  /^(?:log[-_]?in|sign[-_]?in|sso|saml2?|oauth2?|authorize|authenticate|auth|cas|openid|oidc|idp)$/i;

export interface ExecuteSuiteOptions {
  redact?: boolean;
  openApiIndex?: OpenApiOperationIndex;
  /** Additional values (e.g. environment values substituted into requests) to mask in output. */
  extraSecretValues?: readonly string[];
  env?: Record<string, string | undefined>;
  /** Receives non-fatal runtime warnings (teardown failures, re-authentication problems). */
  onWarning?: (message: string) => void;
  /** Minimum credential age before an unexpected 401 triggers one re-authentication. */
  reauthMinAgeMs?: number;
}

interface SuiteContext {
  policy: AuthzPolicyDocument;
  materials: Map<string, ResolvedActorMaterial>;
  limiter: RateLimiter;
  redact: boolean;
  tlsOptions: TlsRequestOptions;
  env: Record<string, string | undefined>;
  secrets: Set<string>;
  warn: (message: string) => void;
  reauthMinAgeMs: number;
  refreshInFlight: Map<string, Promise<boolean>>;
  reauthOn401Count: Map<string, number>;
  openApiIndex: OpenApiOperationIndex | undefined;
}

const EMPTY_MATERIAL: ResolvedActorMaterial = { headers: {}, queryParams: {}, secretValues: [] };

function substituteRuntimeString(
  raw: string,
  runtimeVars: Record<string, string>,
  encodeValues: boolean,
): string {
  const replaceFn = (_full: string, name: string): string => {
    const val = Object.hasOwn(runtimeVars, name) ? runtimeVars[name] : undefined;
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

function collectPlaceholderNames(val: unknown, into: Set<string>): void {
  if (typeof val === 'string') {
    for (const match of val.matchAll(RUNTIME_VAR_REGEX)) {
      if (match[1]) into.add(match[1]);
    }
  } else if (Array.isArray(val)) {
    for (const item of val) collectPlaceholderNames(item, into);
  } else if (val !== null && typeof val === 'object') {
    for (const v of Object.values(val)) collectPlaceholderNames(v, into);
  }
}

/**
 * Names of setup-extracted variables that are placed into request headers, query strings or
 * bodies (as opposed to URL paths). Their values may be credentials (CSRF tokens, session ids),
 * so they are masked in report output.
 */
function collectNonPathRuntimeVarUsage(
  policy: AuthzPolicyDocument,
  cases: ResolvedTestCase[],
): Set<string> {
  const names = new Set<string>();
  for (const tc of cases) {
    collectPlaceholderNames(tc.queryParams, names);
    collectPlaceholderNames(tc.extraHeaders, names);
    collectPlaceholderNames(tc.requestBody, names);
  }
  for (const step of [...(policy.setup ?? []), ...(policy.teardown ?? [])]) {
    collectPlaceholderNames(step.query, names);
    collectPlaceholderNames(step.headers, names);
    collectPlaceholderNames(step.body, names);
  }
  return names;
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
    const val = Object.hasOwn(runtimeVars, name) ? runtimeVars[name] : undefined;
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

  // templateQueryParams/templateHeaders/templateBody are deliberately left untouched: display
  // surfaces keep showing ${VAR} for values that were extracted at run time.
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

function secretList(ctx: SuiteContext): string[] {
  return Array.from(ctx.secrets);
}

function safeMessage(ctx: SuiteContext, err: unknown): string {
  return formatSafeErrorSummary(
    err instanceof Error ? err.message : String(err),
    ctx.redact,
    secretList(ctx),
  );
}

/**
 * Re-acquires credentials for a dynamic-auth actor. Concurrent callers share one request.
 * Returns false (after emitting a warning) when the refresh failed.
 */
async function refreshActorMaterial(ctx: SuiteContext, actorId: string): Promise<boolean> {
  const pending = ctx.refreshInFlight.get(actorId);
  if (pending) return pending;
  const actor = Object.hasOwn(ctx.policy.actors, actorId) ? ctx.policy.actors[actorId] : undefined;
  if (!actor || !isDynamicAuth(actor.auth)) return false;

  const task = (async (): Promise<boolean> => {
    try {
      await ctx.limiter.waitTurn();
      const fresh = await acquireDynamicActorMaterial(
        actorId,
        actor,
        ctx.policy,
        ctx.env,
        ctx.tlsOptions,
      );
      for (const secret of fresh.secretValues) {
        if (secret) ctx.secrets.add(secret);
      }
      ctx.materials.set(actorId, fresh);
      return true;
    } catch (err) {
      ctx.warn(`Re-authentication for actor "${actorId}" failed: ${safeMessage(ctx, err)}`);
      return false;
    } finally {
      ctx.refreshInFlight.delete(actorId);
    }
  })();
  ctx.refreshInFlight.set(actorId, task);
  return task;
}

/** Refreshes a credential that the provider said has expired (or is about to). */
async function ensureFreshMaterial(
  ctx: SuiteContext,
  actorId: string,
): Promise<ResolvedActorMaterial> {
  const current = ctx.materials.get(actorId) ?? EMPTY_MATERIAL;
  if (current.expiresAtMs !== undefined && current.issuedAtMs !== undefined) {
    const lifetime = current.expiresAtMs - current.issuedAtMs;
    const skew = Math.min(EXPIRY_SKEW_MS, Math.max(0, lifetime / 2));
    if (Date.now() >= current.expiresAtMs - skew) {
      await refreshActorMaterial(ctx, actorId);
      return ctx.materials.get(actorId) ?? current;
    }
  }
  return current;
}

function shouldReauthenticateOn401(
  ctx: SuiteContext,
  actorId: string,
  material: ResolvedActorMaterial,
): boolean {
  const actor = Object.hasOwn(ctx.policy.actors, actorId) ? ctx.policy.actors[actorId] : undefined;
  if (!actor || !isDynamicAuth(actor.auth) || actor.expectInvalidAuth) return false;
  if ((ctx.reauthOn401Count.get(actorId) ?? 0) >= MAX_REAUTH_ON_401_PER_ACTOR) return false;
  const latest = ctx.materials.get(actorId);
  if (latest && latest !== material) {
    return true; // another worker already refreshed; retry with the new credential
  }
  const issuedAt = material.issuedAtMs;
  return issuedAt === undefined || Date.now() - issuedAt >= ctx.reauthMinAgeMs;
}

async function runLifecycleStep(
  step: LifecycleStep,
  kind: 'setup' | 'teardown',
  ctx: SuiteContext,
  runtimeVars: Record<string, string>,
  extractVarNames: ReadonlySet<string>,
  sensitiveRuntimeVars: ReadonlySet<string>,
): Promise<void> {
  const { policy } = ctx;
  const label = kind === 'setup' ? 'Setup' : 'Teardown';
  const op = step.operationId ? ctx.openApiIndex?.byOperationId.get(step.operationId) : undefined;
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
  const query: Record<string, string> = {};
  for (const [qk, qv] of Object.entries(step.query ?? {})) {
    query[qk] = substituteRuntimeString(qv, runtimeVars, false);
  }
  const stepHeaders: Record<string, string> = {};
  for (const [hk, hv] of Object.entries(step.headers ?? {})) {
    stepHeaders[hk.toLowerCase()] = substituteRuntimeString(hv, runtimeVars, false);
  }
  const resolvedBody =
    step.body !== undefined ? substituteRuntimeBody(step.body, runtimeVars) : undefined;

  // A placeholder that should have been produced by an earlier setup step but was not (because
  // that step failed) must never be sent to the target as a literal "${VAR}".
  const unresolved = new Set<string>();
  collectPlaceholderNames([resolvedPath, query, stepHeaders, resolvedBody], unresolved);
  const missing = Array.from(unresolved).filter((name) => extractVarNames.has(name));
  if (missing.length > 0) {
    throw new ExecutionError(
      `${label} step "${step.id}" was not sent: setup variable(s) ${missing.join(', ')} were never extracted.`,
    );
  }

  // Same URL construction as test cases, including the OpenAPI server base path.
  const targetUrl = new URL(
    buildTargetUrl(policy.target.baseUrl, resolvedPath, query, ctx.openApiIndex?.serverBasePath),
  );
  const actorMat = await ensureFreshMaterial(ctx, step.actor);
  for (const [qk, qv] of Object.entries(actorMat.queryParams)) {
    targetUrl.searchParams.set(qk, qv);
  }

  const headers: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...actorMat.headers,
    ...stepHeaders,
  };

  let bodyStr: string | undefined;
  if (resolvedBody !== undefined && rawMethod !== 'GET' && rawMethod !== 'HEAD') {
    bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
    if (!('content-type' in headers)) {
      headers['content-type'] = 'application/json';
    }
  }

  await ctx.limiter.waitTurn();
  let res: RawHttpResponse;
  try {
    const pinned = await verifyTargetAddressPreConnect(
      targetUrl.toString(),
      policy.safety,
      policy.target.environment,
    );
    res = await dispatchPinnedHttpRequest({
      url: targetUrl,
      method: rawMethod,
      headers,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      timeoutMs: policy.safety.timeoutMs,
      maxResponseBytes: policy.safety.maxResponseBytes,
      pinnedAddress: pinned,
      tlsOptions: ctx.tlsOptions,
    });
  } catch (err) {
    throw new ExecutionError(
      `${label} step "${step.id}" (${rawMethod} ${targetUrl.pathname}) failed: ${safeMessage(ctx, err)}`,
    );
  }

  const okStatuses = step.expectedStatus ?? [200, 201, 202, 204];
  if (!okStatuses.includes(res.status)) {
    throw new ExecutionError(
      `${label} step "${step.id}" (${rawMethod} ${targetUrl.pathname}) returned HTTP ${String(res.status)}; expected [${okStatuses.join(', ')}].`,
    );
  }

  if (step.extract && Object.keys(step.extract).length > 0) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(res.bodyText);
    } catch {
      throw new ExecutionError(
        `${label} step "${step.id}" did not return valid JSON for extract variables${res.truncated ? ' (response was truncated at safety.maxResponseBytes)' : ''}.`,
      );
    }
    for (const [varName, jsonPath] of Object.entries(step.extract)) {
      const lookup = getJsonPathValues(parsedJson, jsonPath);
      const val = lookup.values[0];
      if (!lookup.found || val === undefined || val === null) {
        throw new ExecutionError(
          `${label} step "${step.id}" could not extract "${varName}" at "${jsonPath}".`,
        );
      }
      const text =
        typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean'
          ? String(val)
          : JSON.stringify(val);
      runtimeVars[varName] = text;
      if (text && (isSecretLikeName(varName) || sensitiveRuntimeVars.has(varName))) {
        ctx.secrets.add(text);
      }
    }
  }
}

function makeErrorResult(
  tc: ResolvedTestCase,
  failureType: FailureType,
  reason: string,
  latencyMs: number | null,
  extra: { initialStatus?: number | null; redirectChain?: RedirectHop[] } = {},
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
    initialStatus: extra.initialStatus ?? null,
    ...(extra.redirectChain && extra.redirectChain.length > 0
      ? { redirectChain: extra.redirectChain }
      : {}),
  };
}

function describeRedirectTarget(ctx: SuiteContext, nextUrl: URL): string {
  const display = `${nextUrl.pathname}${nextUrl.search ? '?[query omitted]' : ''}`;
  const clean = sanitizeText(maskKnownSecrets(display, secretList(ctx)));
  return clean.length > 200 ? `${clean.slice(0, 197)}...` : clean;
}

function looksLikeLoginPath(nextUrl: URL): boolean {
  return nextUrl.pathname
    .split('/')
    .filter(Boolean)
    .some((segment) => LOGIN_PATH_SEGMENT_REGEX.test(segment.replace(/\.[a-z0-9]+$/i, '')));
}

interface AttemptOutcome {
  result?: ExecutedTestResult;
  capture?: HttpResponseCapture;
  elapsedMs: number;
}

/** Sends one test case (plus any followed redirects). Latency covers network time only. */
async function attemptTestCase(
  tc: ResolvedTestCase,
  actorMaterial: ResolvedActorMaterial,
  ctx: SuiteContext,
): Promise<AttemptOutcome> {
  const { policy } = ctx;
  let elapsedMs = 0;
  let initialStatus: number | null = null;
  const redirectChain: RedirectHop[] = [];
  let redirectedToLogin = false;
  const errorOutcome = (failureType: FailureType, reason: string): AttemptOutcome => ({
    result: makeErrorResult(tc, failureType, reason, Math.round(elapsedMs), {
      initialStatus,
      redirectChain,
    }),
    elapsedMs,
  });

  let pinnedAddress: VerifiedTargetAddress | null;
  try {
    pinnedAddress = await verifyTargetAddressPreConnect(
      tc.fullUrl,
      policy.safety,
      policy.target.environment,
    );
  } catch (err) {
    return errorOutcome(
      'ERROR_SAFETY_BLOCKED',
      `Safety pre-connect check blocked request: ${(err as Error).message}`,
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

  let response: RawHttpResponse | null = null;
  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
    const dispatchStart = performance.now();
    try {
      response = await dispatchPinnedHttpRequest({
        url: currentUrl,
        method: currentMethod,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        timeoutMs: policy.safety.timeoutMs,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress,
        tlsOptions: ctx.tlsOptions,
      });
    } catch (err) {
      elapsedMs += performance.now() - dispatchStart;
      const isTimeout = err instanceof Error && err.name === 'TimeoutError';
      return errorOutcome(
        isTimeout ? 'ERROR_TIMEOUT' : 'ERROR_NETWORK',
        isTimeout
          ? `Request timed out after ${String(policy.safety.timeoutMs)}ms (safety.timeoutMs).`
          : safeMessage(ctx, err),
      );
    }
    elapsedMs += performance.now() - dispatchStart;
    if (hop === 0) {
      initialStatus = response.status;
    }

    const isRedirect = response.status >= 300 && response.status < 400;
    if (!isRedirect || policy.safety.followRedirects === 'never') {
      break;
    }
    // The redirect itself is the answer the policy expects (e.g. deny by 302): do not follow.
    if (tc.expectedStatus.includes(response.status)) {
      break;
    }

    const loc = response.location;
    if (!loc) break;

    let nextUrl: URL;
    try {
      nextUrl = new URL(loc, currentUrl);
    } catch {
      return errorOutcome('ERROR_REDIRECT_BLOCKED', 'Blocked malformed redirect location header.');
    }

    if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') {
      return errorOutcome(
        'ERROR_REDIRECT_BLOCKED',
        `Blocked redirect (HTTP ${String(response.status)}) to disallowed protocol "${nextUrl.protocol}".`,
      );
    }

    if (nextUrl.origin !== currentUrl.origin) {
      return errorOutcome(
        'ERROR_REDIRECT_BLOCKED',
        `Blocked cross-origin redirect (HTTP ${String(response.status)}) from "${currentUrl.origin}" to "${nextUrl.origin}".`,
      );
    }
    nextUrl.username = '';
    nextUrl.password = '';

    if (hop === MAX_REDIRECT_HOPS) {
      return errorOutcome(
        'ERROR_REDIRECT_BLOCKED',
        `Exceeded maximum safe redirect hops (${String(MAX_REDIRECT_HOPS)}).`,
      );
    }

    try {
      pinnedAddress = await verifyTargetAddressPreConnect(
        nextUrl.toString(),
        policy.safety,
        policy.target.environment,
      );
    } catch (err) {
      return errorOutcome(
        'ERROR_REDIRECT_BLOCKED',
        `Blocked redirect to unapproved/unsafe destination: ${(err as Error).message}`,
      );
    }

    redirectChain.push({
      status: response.status,
      location: describeRedirectTarget(ctx, nextUrl),
    });
    if (looksLikeLoginPath(nextUrl)) {
      redirectedToLogin = true;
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
    // Followed hops count against the configured request rate as well.
    await ctx.limiter.waitTurn();
  }

  if (!response) {
    return errorOutcome('ERROR_NETWORK', 'No HTTP response received.');
  }

  return {
    capture: {
      status: response.status,
      contentType: response.contentType,
      bodyText: response.bodyText,
      truncated: response.truncated,
      latencyMs: Math.round(elapsedMs),
      initialStatus: initialStatus ?? response.status,
      ...(redirectChain.length > 0 ? { redirectChain, redirectedToLogin } : {}),
    },
    elapsedMs,
  };
}

async function executeSingleTestCase(
  tc: ResolvedTestCase,
  ctx: SuiteContext,
): Promise<ExecutedTestResult> {
  let material = await ensureFreshMaterial(ctx, tc.actorId);
  // Queue time in the rate limiter is deliberately not part of the reported latency.
  await ctx.limiter.waitTurn();
  let outcome = await attemptTestCase(tc, material, ctx);
  let reauthenticated = false;

  if (
    outcome.capture &&
    (outcome.capture.initialStatus ?? outcome.capture.status) === 401 &&
    !tc.expectedStatus.includes(401) &&
    shouldReauthenticateOn401(ctx, tc.actorId, material)
  ) {
    let refreshed = ctx.materials.get(tc.actorId) !== material;
    if (!refreshed) {
      ctx.reauthOn401Count.set(tc.actorId, (ctx.reauthOn401Count.get(tc.actorId) ?? 0) + 1);
      refreshed = await refreshActorMaterial(ctx, tc.actorId);
    }
    if (refreshed) {
      material = ctx.materials.get(tc.actorId) ?? material;
      await ctx.limiter.waitTurn();
      outcome = await attemptTestCase(tc, material, ctx);
      reauthenticated = true;
    }
  }

  if (outcome.result) {
    return reauthenticated ? { ...outcome.result, reauthenticated: true } : outcome.result;
  }
  if (!outcome.capture) {
    return makeErrorResult(tc, 'ERROR_NETWORK', 'No HTTP response received.', null);
  }
  return evaluateResponseAssertions(
    tc,
    { ...outcome.capture, ...(reauthenticated ? { reauthenticated: true } : {}) },
    ctx.redact,
    secretList(ctx),
  );
}

export async function executeAuthorizationSuite(
  cases: ResolvedTestCase[],
  secretsMap: Map<string, ResolvedActorMaterial>,
  policy: AuthzPolicyDocument,
  options: ExecuteSuiteOptions = {},
): Promise<ExecutedTestResult[]> {
  const secrets = new Set<string>();
  for (const material of secretsMap.values()) {
    for (const secret of material.secretValues) {
      if (secret) secrets.add(secret);
    }
  }
  for (const secret of options.extraSecretValues ?? []) {
    if (secret) secrets.add(secret);
  }

  const ctx: SuiteContext = {
    policy,
    materials: secretsMap,
    limiter: new RateLimiter(policy.safety.rateLimitRps),
    redact: options.redact ?? true,
    tlsOptions: loadTlsRequestOptions(policy.safety.tls),
    env: options.env ?? process.env,
    secrets,
    warn: options.onWarning ?? (() => undefined),
    reauthMinAgeMs: options.reauthMinAgeMs ?? DEFAULT_REAUTH_MIN_AGE_MS,
    refreshInFlight: new Map<string, Promise<boolean>>(),
    reauthOn401Count: new Map<string, number>(),
    openApiIndex: options.openApiIndex,
  };

  const runtimeVars: Record<string, string> = {};
  const extractVarNames = new Set<string>();
  for (const step of policy.setup ?? []) {
    for (const name of Object.keys(step.extract ?? {})) extractVarNames.add(name);
  }
  const sensitiveRuntimeVars = collectNonPathRuntimeVarUsage(policy, cases);

  try {
    for (const step of policy.setup ?? []) {
      await runLifecycleStep(
        step,
        'setup',
        ctx,
        runtimeVars,
        extractVarNames,
        sensitiveRuntimeVars,
      );
    }

    const effectiveCases = cases.map((tc) => applyRuntimeVarsToCase(tc, runtimeVars));
    const results: ExecutedTestResult[] = new Array<ExecutedTestResult>(effectiveCases.length);
    let nextIdx = 0;

    const workerCount = Math.min(policy.safety.concurrency, Math.max(1, effectiveCases.length));

    async function worker(): Promise<void> {
      while (nextIdx < effectiveCases.length) {
        const current = nextIdx;
        nextIdx += 1;
        const tc = effectiveCases[current];
        if (!tc) continue;
        results[current] = await executeSingleTestCase(tc, ctx);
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
          ctx,
          runtimeVars,
          extractVarNames,
          sensitiveRuntimeVars,
        );
      } catch (err) {
        // Teardown never masks the primary result, but a failed cleanup must be visible.
        const detail = err instanceof AuthzError ? err.message : safeMessage(ctx, err);
        ctx.warn(
          `Teardown step "${step.id}" did not complete; test data may have been left behind. ${formatSafeErrorSummary(detail, ctx.redact, secretList(ctx))}`,
        );
      }
    }
  }
}
