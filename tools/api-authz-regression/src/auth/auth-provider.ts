import {
  collectEnvRefsFromString,
  requireEnvVarValue,
  resolveEnvPlaceholders,
  type EnvResolutionContext,
} from '../config/env-resolver.js';
import { CliUsageError, ExecutionError } from '../domain/errors.js';
import type { ActorDefinition, AuthzPolicyDocument, ResolvedTestCase } from '../domain/types.js';
import { getJsonPathValues } from '../runner/json-path.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type TlsRequestOptions,
} from '../runner/http-client.js';
import {
  formatSafeErrorSummary,
  looksLikeLiteralSecret,
  redactSensitiveText,
  SENSITIVE_HEADER_NAMES,
  shellQuote,
  shellQuoteTemplate,
} from '../security/redaction.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';

export interface ResolvedActorMaterial {
  headers: Record<string, string>;
  queryParams: Record<string, string>;
  secretValues: string[];
  /** When the credential was obtained (dynamic auth only). */
  issuedAtMs?: number;
  /** When the credential stops being valid, if the provider said so (OAuth2 expires_in). */
  expiresAtMs?: number;
}

export function isDynamicAuth(auth: ActorDefinition['auth']): boolean {
  return auth.type === 'oauth2ClientCredentials' || auth.type === 'login';
}

function resolveAnyPlaceholders(
  val: unknown,
  ctx: EnvResolutionContext,
  capturedSecrets: string[],
): unknown {
  if (typeof val === 'string') {
    const resolved = resolveEnvPlaceholders(val, ctx);
    if (val !== resolved && resolved.length > 0) {
      capturedSecrets.push(resolved);
    }
    return resolved;
  }
  if (Array.isArray(val)) {
    return val.map((item) => resolveAnyPlaceholders(item, ctx, capturedSecrets));
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = resolveAnyPlaceholders(v, ctx, capturedSecrets);
    }
    return out;
  }
  return val;
}

function collectEnvFromAny(val: unknown, out: Set<string>): void {
  if (typeof val === 'string') {
    collectEnvRefsFromString(val, out);
  } else if (Array.isArray(val)) {
    for (const item of val) collectEnvFromAny(item, out);
  } else if (val !== null && typeof val === 'object') {
    for (const v of Object.values(val)) collectEnvFromAny(v, out);
  }
}

export function collectDynamicAuthEnvVars(auth: ActorDefinition['auth'], out: Set<string>): void {
  if (auth.type === 'oauth2ClientCredentials') {
    out.add(auth.clientIdEnv);
    out.add(auth.clientSecretEnv);
    collectEnvRefsFromString(auth.tokenUrl, out);
  } else if (auth.type === 'login') {
    collectEnvRefsFromString(auth.url, out);
    for (const hVal of Object.values(auth.headers ?? {})) {
      collectEnvRefsFromString(hVal, out);
    }
    if (auth.body !== undefined) {
      collectEnvFromAny(auth.body, out);
    }
  }
}

function parseSetCookiePairs(
  setCookies: string[],
): Array<{ name: string; value: string; pair: string }> {
  const parsed: Array<{ name: string; value: string; pair: string }> = [];
  for (const header of setCookies) {
    const firstSegment = header.split(';')[0]?.trim();
    if (!firstSegment) continue;
    const eqIdx = firstSegment.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = firstSegment.slice(0, eqIdx).trim();
    const value = firstSegment.slice(eqIdx + 1).trim();
    if (name && value) {
      parsed.push({ name, value, pair: `${name}=${value}` });
    }
  }
  return parsed;
}

export function resolveAllActorSecrets(
  actors: Record<string, ActorDefinition>,
  env: Record<string, string | undefined> = process.env,
): Map<string, ResolvedActorMaterial> {
  const map = new Map<string, ResolvedActorMaterial>();

  for (const [actorId, actor] of Object.entries(actors)) {
    const headers: Record<string, string> = {};
    const queryParams: Record<string, string> = {};
    const secretValues: string[] = [];

    switch (actor.auth.type) {
      case 'none':
        break;
      case 'bearer': {
        const token = requireEnvVarValue(actor.auth.tokenEnv, env);
        headers['authorization'] = `Bearer ${token}`;
        secretValues.push(token);
        break;
      }
      case 'basic': {
        const user = requireEnvVarValue(actor.auth.usernameEnv, env);
        const pass = requireEnvVarValue(actor.auth.passwordEnv, env);
        const encoded = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
        headers['authorization'] = `Basic ${encoded}`;
        secretValues.push(pass, encoded);
        break;
      }
      case 'apiKey': {
        const keyVal = requireEnvVarValue(actor.auth.keyEnv, env);
        if (actor.auth.in === 'header') {
          headers[actor.auth.name.toLowerCase()] = keyVal;
        } else {
          queryParams[actor.auth.name] = keyVal;
        }
        secretValues.push(keyVal);
        break;
      }
      case 'customHeaders': {
        for (const [headerName, envVarName] of Object.entries(actor.auth.headersEnv)) {
          const val = requireEnvVarValue(envVarName, env);
          headers[headerName.toLowerCase()] = val;
          secretValues.push(val);
        }
        break;
      }
      case 'oauth2ClientCredentials':
      case 'login':
        throw new CliUsageError(
          `Actor "${actorId}" uses dynamic auth ("${actor.auth.type}"), which requires resolveAllActorAuthMaterial().`,
        );
    }

    map.set(actorId, { headers, queryParams, secretValues });
  }

  return map;
}

async function dispatchAuthRequest(
  label: string,
  request: Parameters<typeof dispatchPinnedHttpRequest>[0],
  secrets: string[],
): ReturnType<typeof dispatchPinnedHttpRequest> {
  try {
    return await dispatchPinnedHttpRequest(request);
  } catch (err) {
    throw new ExecutionError(
      `${label} could not be completed: ${formatSafeErrorSummary((err as Error).message, true, secrets)}.`,
    );
  }
}

/**
 * Obtains fresh credentials for one dynamic-auth actor (OAuth2 client_credentials or login).
 * Runtime failures (endpoint unreachable, non-2xx, unusable response) raise ExecutionError.
 */
export async function acquireDynamicActorMaterial(
  actorId: string,
  actor: ActorDefinition,
  policy: AuthzPolicyDocument,
  env: Record<string, string | undefined> = process.env,
  tlsOptions: TlsRequestOptions = loadTlsRequestOptions(policy.safety.tls),
): Promise<ResolvedActorMaterial> {
  const auth = actor.auth;
  const issuedAtMs = Date.now();

  if (auth.type === 'oauth2ClientCredentials') {
    assertUrlSafetyPreFlight(
      auth.tokenUrl,
      policy.safety,
      policy.target.environment,
      `actors.${actorId}.auth.tokenUrl`,
    );
    const clientId = requireEnvVarValue(auth.clientIdEnv, env);
    const clientSecret = requireEnvVarValue(auth.clientSecretEnv, env);
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret,
    });
    if (auth.scope) form.set('scope', auth.scope);
    if (auth.audience) form.set('audience', auth.audience);

    const urlObj = new URL(auth.tokenUrl);
    const label = `OAuth2 token request for actor "${actorId}"`;
    let pinned;
    try {
      pinned = await verifyTargetAddressPreConnect(
        urlObj.toString(),
        policy.safety,
        policy.target.environment,
      );
    } catch (err) {
      throw new ExecutionError(`${label} was blocked: ${(err as Error).message}`);
    }
    const res = await dispatchAuthRequest(
      label,
      {
        url: urlObj,
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: form.toString(),
        timeoutMs: policy.safety.timeoutMs,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress: pinned,
        tlsOptions,
      },
      [clientSecret],
    );
    if (res.status < 200 || res.status >= 300) {
      throw new ExecutionError(`${label} failed with HTTP ${String(res.status)}.`);
    }
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(res.bodyText);
    } catch {
      throw new ExecutionError(`OAuth2 token response for actor "${actorId}" was not valid JSON.`);
    }
    const tokenLookup = getJsonPathValues(parsedJson, 'access_token');
    const tokenVal = tokenLookup.values.find((v) => typeof v === 'string' && v.length > 0);
    if (typeof tokenVal !== 'string') {
      throw new ExecutionError(
        `OAuth2 token response for actor "${actorId}" omitted string "access_token".`,
      );
    }
    const expiresIn = getJsonPathValues(parsedJson, 'expires_in').values[0];
    const expiresInSec =
      typeof expiresIn === 'number'
        ? expiresIn
        : typeof expiresIn === 'string' && /^\d+(?:\.\d+)?$/.test(expiresIn)
          ? Number(expiresIn)
          : null;
    return {
      headers: { authorization: `Bearer ${tokenVal}` },
      queryParams: {},
      secretValues: [clientSecret, tokenVal],
      issuedAtMs,
      ...(expiresInSec !== null && expiresInSec > 0
        ? { expiresAtMs: issuedAtMs + expiresInSec * 1000 }
        : {}),
    };
  }

  if (auth.type !== 'login') {
    throw new CliUsageError(`Actor "${actorId}" does not use dynamic authentication.`);
  }

  const ctx: EnvResolutionContext = { env, missingVars: new Set<string>() };
  const capturedSecrets: string[] = [];
  const resolvedUrlStr = resolveEnvPlaceholders(auth.url, ctx).trim();
  const resolvedHeaders: Record<string, string> = { accept: 'application/json' };
  for (const [hk, hv] of Object.entries(auth.headers ?? {})) {
    const resVal = resolveEnvPlaceholders(hv, ctx);
    if (hv !== resVal && resVal.length > 0) capturedSecrets.push(resVal);
    resolvedHeaders[hk.toLowerCase()] = resVal;
  }
  const resolvedBody =
    auth.body !== undefined ? resolveAnyPlaceholders(auth.body, ctx, capturedSecrets) : undefined;
  if (ctx.missingVars.size > 0) {
    throw new CliUsageError(
      `Actor "${actorId}" login auth missing environment variable(s): ${Array.from(ctx.missingVars).sort().join(', ')}.`,
    );
  }

  assertUrlSafetyPreFlight(
    resolvedUrlStr,
    policy.safety,
    policy.target.environment,
    `actors.${actorId}.auth.url`,
  );
  const urlObj = new URL(resolvedUrlStr);
  const method = auth.method ?? 'POST';
  let bodyStr: string | undefined;
  if (resolvedBody !== undefined && method !== 'GET' && method !== 'HEAD') {
    bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
    if (!('content-type' in resolvedHeaders)) {
      resolvedHeaders['content-type'] = 'application/json';
    }
  }

  const label = `Login request for actor "${actorId}"`;
  let pinned;
  try {
    pinned = await verifyTargetAddressPreConnect(
      urlObj.toString(),
      policy.safety,
      policy.target.environment,
    );
  } catch (err) {
    throw new ExecutionError(`${label} was blocked: ${(err as Error).message}`);
  }
  const res = await dispatchAuthRequest(
    label,
    {
      url: urlObj,
      method,
      headers: resolvedHeaders,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      timeoutMs: policy.safety.timeoutMs,
      maxResponseBytes: policy.safety.maxResponseBytes,
      pinnedAddress: pinned,
      tlsOptions,
    },
    capturedSecrets,
  );

  if (res.status < 200 || res.status >= 300) {
    throw new ExecutionError(`${label} failed with HTTP ${String(res.status)}.`);
  }

  const outHeaders: Record<string, string> = {};
  if (auth.tokenJsonPath) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(res.bodyText);
    } catch {
      throw new ExecutionError(
        `Login response for actor "${actorId}" was not valid JSON for tokenJsonPath extraction.`,
      );
    }
    const lookup = getJsonPathValues(parsedJson, auth.tokenJsonPath);
    const extracted = lookup.values.find((v) => typeof v === 'string' && v.length > 0);
    if (typeof extracted !== 'string') {
      throw new ExecutionError(
        `Login response for actor "${actorId}" did not contain string token at "${auth.tokenJsonPath}".`,
      );
    }
    const targetHeader = (auth.headerName ?? 'authorization').toLowerCase();
    const prefix = auth.tokenPrefix !== undefined ? auth.tokenPrefix : 'Bearer ';
    outHeaders[targetHeader] = `${prefix}${extracted}`;
    capturedSecrets.push(extracted);
  }

  if (auth.captureCookies !== false && res.setCookies.length > 0) {
    const pairs = parseSetCookiePairs(res.setCookies);
    if (pairs.length > 0) {
      outHeaders['cookie'] = pairs.map((p) => p.pair).join('; ');
      for (const p of pairs) {
        capturedSecrets.push(p.value);
      }
    }
  }

  if (Object.keys(outHeaders).length === 0) {
    throw new ExecutionError(
      `Login auth for actor "${actorId}" extracted neither tokenJsonPath nor Set-Cookie headers.`,
    );
  }

  return {
    headers: outHeaders,
    queryParams: {},
    secretValues: capturedSecrets,
    issuedAtMs,
  };
}

export async function resolveAllActorAuthMaterial(
  actors: Record<string, ActorDefinition>,
  policy: AuthzPolicyDocument,
  env: Record<string, string | undefined> = process.env,
): Promise<Map<string, ResolvedActorMaterial>> {
  const staticActors: Record<string, ActorDefinition> = {};
  const dynamicEntries: Array<[string, ActorDefinition]> = [];

  for (const [actorId, actor] of Object.entries(actors)) {
    if (isDynamicAuth(actor.auth)) {
      dynamicEntries.push([actorId, actor]);
    } else {
      staticActors[actorId] = actor;
    }
  }

  const map = resolveAllActorSecrets(staticActors, env);
  if (dynamicEntries.length === 0) {
    return map;
  }

  const tlsOptions: TlsRequestOptions = loadTlsRequestOptions(policy.safety.tls);
  for (const [actorId, actor] of dynamicEntries) {
    map.set(actorId, await acquireDynamicActorMaterial(actorId, actor, policy, env, tlsOptions));
  }
  return map;
}

function containsPlaceholder(value: string): boolean {
  return /\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(value);
}

/**
 * Builds a copy-pasteable curl template. Credentials and every placeholder-backed
 * query/header/body value are rendered as ${VAR} expansions (never resolved values). Literal
 * text is POSIX single-quoted, so no value can break out of its argument or run a command.
 */
export function buildSafeReproductionHint(tc: ResolvedTestCase): string {
  const parts: string[] = ['curl', '-sS', '-i', '-X', tc.method];
  const extraQuery: string[] = [];
  switch (tc.authConfig.type) {
    case 'none':
      break;
    case 'bearer':
      parts.push('-H', shellQuoteTemplate(`Authorization: Bearer \${${tc.authConfig.tokenEnv}}`));
      break;
    case 'basic':
      parts.push(
        '-u',
        shellQuoteTemplate(`\${${tc.authConfig.usernameEnv}}:\${${tc.authConfig.passwordEnv}}`),
      );
      break;
    case 'apiKey':
      if (tc.authConfig.in === 'header') {
        parts.push('-H', shellQuoteTemplate(`${tc.authConfig.name}: \${${tc.authConfig.keyEnv}}`));
      } else {
        extraQuery.push(`${encodeURIComponent(tc.authConfig.name)}=\${${tc.authConfig.keyEnv}}`);
      }
      break;
    case 'customHeaders':
      for (const [headerName, envVarName] of Object.entries(tc.authConfig.headersEnv)) {
        parts.push('-H', shellQuoteTemplate(`${headerName}: \${${envVarName}}`));
      }
      break;
    case 'oauth2ClientCredentials':
      parts.push(
        '-H',
        shellQuoteTemplate(
          `Authorization: Bearer \${OAUTH2_TOKEN_${tc.actorId.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}}`,
        ),
      );
      break;
    case 'login':
      parts.push(
        '-H',
        shellQuote(`Authorization: [DYNAMIC_LOGIN_SESSION_${tc.actorId.toUpperCase()}]`),
      );
      break;
  }

  // Placeholder expansion is only honoured for text taken from the policy file (templates);
  // resolved values are always quoted as inert literals.
  const fromTemplateHeaders = tc.templateHeaders !== undefined;
  for (const [k, v] of Object.entries(tc.templateHeaders ?? tc.extraHeaders)) {
    const safeVal =
      SENSITIVE_HEADER_NAMES.has(k.toLowerCase()) || looksLikeLiteralSecret(v) ? '[REDACTED]' : v;
    const headerLine = `${k}: ${safeVal}`;
    parts.push('-H', fromTemplateHeaders ? shellQuoteTemplate(headerLine) : shellQuote(headerLine));
  }

  const fromTemplateBody = tc.templateBody !== undefined;
  const displayBody = fromTemplateBody ? tc.templateBody : tc.requestBody;
  if (displayBody !== undefined && tc.method !== 'GET' && tc.method !== 'HEAD') {
    const rawBody = redactSensitiveText(
      typeof displayBody === 'string' ? displayBody : JSON.stringify(displayBody),
    );
    parts.push('-d', fromTemplateBody ? shellQuoteTemplate(rawBody) : shellQuote(rawBody));
  }

  parts.push(shellQuoteTemplate(buildDisplayUrl(tc, extraQuery)));
  return parts.join(' ');
}

/**
 * The request URL for display: resolved path plus the *template* query, so environment values
 * substituted into query parameters are shown as ${VAR} instead of their value.
 */
export function buildDisplayUrl(tc: ResolvedTestCase, extraQuery: readonly string[] = []): string {
  let displayUrl: string;
  try {
    const parsed = new URL(tc.fullUrl);
    const fromTemplate = tc.templateQueryParams !== undefined;
    const pairs = Object.entries(tc.templateQueryParams ?? tc.queryParams)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(
        ([k, v]) =>
          `${encodeURIComponent(k)}=${fromTemplate && containsPlaceholder(v) ? v : encodeURIComponent(v)}`,
      );
    const query = [...pairs, ...extraQuery].join('&');
    displayUrl = `${parsed.origin}${parsed.pathname}${query ? `?${query}` : ''}`;
  } catch {
    displayUrl = tc.fullUrl;
  }
  return redactSensitiveText(displayUrl);
}
