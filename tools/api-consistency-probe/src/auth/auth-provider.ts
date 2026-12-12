import {
  collectEnvRefsFromString,
  requireEnvVarValue,
  resolveEnvPlaceholders,
  type EnvResolutionContext,
} from '../config/env-resolver.js';
import { CliUsageError } from '../domain/errors.js';
import type { AuthConfig, ConsistencyPolicyDocument } from '../domain/types.js';
import { extractJsonPathValues } from '../runner/assertions.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type TlsRequestOptions,
} from '../runner/http-client.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';

/**
 * Raised by refreshIfExpired when a token could not be renewed and the previous one has expired.
 * It is a run-time condition, not a usage error: callers record it against the affected
 * write/probe/cleanup so the run still produces a report.
 */
export class AuthRefreshError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthRefreshError';
  }
}

const OAUTH_MAX_REFRESH_LEEWAY_NS = 15_000_000_000n;
const OAUTH_REFRESH_RETRY_BACKOFF_NS = 1_000_000_000n;

/**
 * Refresh this long before expiry: 15 s for ordinary tokens, but never more than a fifth of the
 * token lifetime, so a 10 s token is renewed ~2 s early instead of on every single request.
 */
export function computeOAuthRefreshLeewayNs(lifetimeNs: bigint): bigint {
  const fifth = lifetimeNs / 5n;
  return fifth < OAUTH_MAX_REFRESH_LEEWAY_NS ? fifth : OAUTH_MAX_REFRESH_LEEWAY_NS;
}

export interface ResolvedAuthMaterial {
  headers: Record<string, string>;
  queryParams: Record<string, string>;
  secretValues: string[];
  refreshIfExpired?: () => Promise<void>;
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

export function collectAuthEnvVars(authMap: Record<string, AuthConfig>): string[] {
  const vars = new Set<string>();
  for (const auth of Object.values(authMap)) {
    switch (auth.type) {
      case 'none':
        break;
      case 'bearer':
        vars.add(auth.tokenEnv);
        break;
      case 'basic':
        vars.add(auth.usernameEnv);
        vars.add(auth.passwordEnv);
        break;
      case 'apiKey':
        vars.add(auth.keyEnv);
        break;
      case 'customHeaders':
        for (const envName of Object.values(auth.headersEnv)) vars.add(envName);
        break;
      case 'oauth2ClientCredentials':
        vars.add(auth.clientIdEnv);
        vars.add(auth.clientSecretEnv);
        collectEnvRefsFromString(auth.tokenUrl, vars);
        break;
      case 'login':
        collectEnvRefsFromString(auth.url, vars);
        for (const v of Object.values(auth.headers ?? {})) collectEnvRefsFromString(v, vars);
        if (auth.body !== undefined) collectEnvFromAny(auth.body, vars);
        break;
    }
  }
  return Array.from(vars).sort();
}

function resolveAnyPlaceholders(
  val: unknown,
  ctx: EnvResolutionContext,
  secrets: string[],
): unknown {
  if (typeof val === 'string') {
    const resolved = resolveEnvPlaceholders(val, ctx);
    if (val !== resolved && resolved.length > 0) secrets.push(resolved);
    return resolved;
  }
  if (Array.isArray(val)) return val.map((item) => resolveAnyPlaceholders(item, ctx, secrets));
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = resolveAnyPlaceholders(v, ctx, secrets);
    }
    return out;
  }
  return val;
}

function parseSetCookiePairs(setCookies: string[]): Array<{ value: string; pair: string }> {
  const out: Array<{ value: string; pair: string }> = [];
  for (const h of setCookies) {
    const first = h.split(';')[0]?.trim();
    if (!first) continue;
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const val = first.slice(eq + 1).trim();
    if (val) out.push({ value: val, pair: `${first.slice(0, eq).trim()}=${val}` });
  }
  return out;
}

export async function resolveAllAuthMaterial(
  policy: ConsistencyPolicyDocument,
  env: Record<string, string | undefined> = process.env,
): Promise<Map<string, ResolvedAuthMaterial>> {
  const map = new Map<string, ResolvedAuthMaterial>();
  const tlsOptions: TlsRequestOptions = loadTlsRequestOptions(policy.safety.tls);

  for (const [authId, auth] of Object.entries(policy.auth)) {
    const headers: Record<string, string> = {};
    const queryParams: Record<string, string> = {};
    const secretValues: string[] = [];

    switch (auth.type) {
      case 'none':
        break;
      case 'bearer': {
        const token = requireEnvVarValue(auth.tokenEnv, env);
        headers['authorization'] = `Bearer ${token}`;
        secretValues.push(token);
        break;
      }
      case 'basic': {
        const user = requireEnvVarValue(auth.usernameEnv, env);
        const pass = requireEnvVarValue(auth.passwordEnv, env);
        const enc = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
        headers['authorization'] = `Basic ${enc}`;
        secretValues.push(pass, enc);
        break;
      }
      case 'apiKey': {
        const keyVal = requireEnvVarValue(auth.keyEnv, env);
        if (auth.in === 'header') {
          headers[auth.name.toLowerCase()] = keyVal;
        } else {
          queryParams[auth.name] = keyVal;
        }
        secretValues.push(keyVal);
        break;
      }
      case 'customHeaders': {
        for (const [headerName, envVarName] of Object.entries(auth.headersEnv)) {
          const val = requireEnvVarValue(envVarName, env);
          headers[headerName.toLowerCase()] = val;
          secretValues.push(val);
        }
        break;
      }
      case 'oauth2ClientCredentials': {
        assertUrlSafetyPreFlight(
          auth.tokenUrl,
          policy.safety,
          policy.target.environment,
          `auth.${authId}.tokenUrl`,
        );
        const clientId = requireEnvVarValue(auth.clientIdEnv, env);
        const clientSecret = requireEnvVarValue(auth.clientSecretEnv, env);
        secretValues.push(clientSecret);

        const fetchOAuthToken = async (): Promise<{
          token: string;
          expiresInSec: number | null;
        }> => {
          const form = new URLSearchParams({
            grant_type: 'client_credentials',
            client_id: clientId,
            client_secret: clientSecret,
          });
          if (auth.scope) form.set('scope', auth.scope);
          if (auth.audience) form.set('audience', auth.audience);

          const urlObj = new URL(auth.tokenUrl);
          const pinned = await verifyTargetAddressPreConnect(
            urlObj.toString(),
            policy.safety,
            policy.target.environment,
          );
          const res = await dispatchPinnedHttpRequest({
            url: urlObj,
            method: 'POST',
            headers: {
              accept: 'application/json',
              'content-type': 'application/x-www-form-urlencoded',
            },
            body: form.toString(),
            signal: AbortSignal.timeout(10000),
            maxResponseBytes: policy.safety.maxResponseBytes,
            pinnedAddress: pinned,
            tlsOptions,
          });
          if (res.status < 200 || res.status >= 300) {
            throw new CliUsageError(
              `OAuth2 token request for auth "${authId}" failed with HTTP ${String(res.status)}.`,
            );
          }
          let parsedJson: unknown;
          try {
            parsedJson = JSON.parse(res.bodyText);
          } catch {
            throw new CliUsageError(
              `OAuth2 token response for auth "${authId}" was not valid JSON.`,
            );
          }
          const tokLookup = extractJsonPathValues(parsedJson, 'access_token');
          const token = tokLookup.values.find((v) => typeof v === 'string' && v.length > 0);
          if (typeof token !== 'string') {
            throw new CliUsageError(
              `OAuth2 token response for auth "${authId}" did not contain string access_token.`,
            );
          }
          const expLookup = extractJsonPathValues(parsedJson, 'expires_in');
          const rawExp = expLookup.values[0];
          const expiresInSec =
            typeof rawExp === 'number' && Number.isFinite(rawExp) && rawExp > 0 ? rawExp : null;
          if (!secretValues.includes(token)) secretValues.push(token);
          return { token, expiresInSec };
        };

        const initial = await fetchOAuthToken();
        headers['authorization'] = `Bearer ${initial.token}`;

        const toLifetimeNs = (expiresInSec: number | null): bigint | null =>
          expiresInSec !== null ? BigInt(Math.round(expiresInSec * 1_000_000_000)) : null;

        let lifetimeNs = toLifetimeNs(initial.expiresInSec);
        let expiresAtNs: bigint | null =
          lifetimeNs !== null ? process.hrtime.bigint() + lifetimeNs : null;
        let nextRefreshAttemptNs = 0n;
        let inflightRefresh: Promise<void> | null = null;

        const refreshIfExpired = async (): Promise<void> => {
          if (expiresAtNs === null || lifetimeNs === null) return;
          const now = process.hrtime.bigint();
          if (now + computeOAuthRefreshLeewayNs(lifetimeNs) < expiresAtNs) return;
          // After a failed early refresh keep using the still-valid token and retry later.
          if (now < nextRefreshAttemptNs && now < expiresAtNs) return;
          if (!inflightRefresh) {
            inflightRefresh = fetchOAuthToken()
              .then((next) => {
                headers['authorization'] = `Bearer ${next.token}`;
                lifetimeNs = toLifetimeNs(next.expiresInSec);
                expiresAtNs = lifetimeNs !== null ? process.hrtime.bigint() + lifetimeNs : null;
              })
              .finally(() => {
                inflightRefresh = null;
              });
          }
          try {
            await inflightRefresh;
          } catch (err) {
            const after = process.hrtime.bigint();
            if (after < expiresAtNs) {
              nextRefreshAttemptNs = after + OAUTH_REFRESH_RETRY_BACKOFF_NS;
              return;
            }
            throw new AuthRefreshError(
              `OAuth2 token refresh for auth "${authId}" failed and the previous token has expired: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        };

        map.set(authId, { headers, queryParams, secretValues, refreshIfExpired });
        continue;
      }
      case 'login': {
        const ctx: EnvResolutionContext = {
          env,
          missingVars: new Set<string>(),
          resolvedValues: secretValues,
        };
        const urlStr = resolveEnvPlaceholders(auth.url, ctx).trim();
        const reqHeaders: Record<string, string> = { accept: 'application/json' };
        for (const [hk, hv] of Object.entries(auth.headers ?? {})) {
          reqHeaders[hk.toLowerCase()] = resolveEnvPlaceholders(hv, ctx);
        }
        const resolvedBody =
          auth.body !== undefined
            ? resolveAnyPlaceholders(auth.body, ctx, secretValues)
            : undefined;
        if (ctx.missingVars.size > 0) {
          throw new CliUsageError(
            `Login auth "${authId}" missing environment variable(s): ${Array.from(ctx.missingVars).sort().join(', ')}.`,
          );
        }

        assertUrlSafetyPreFlight(
          urlStr,
          policy.safety,
          policy.target.environment,
          `auth.${authId}.url`,
        );
        const urlObj = new URL(urlStr);
        const method = auth.method ?? 'POST';
        let bodyStr: string | undefined;
        if (resolvedBody !== undefined && method !== 'GET' && method !== 'HEAD') {
          bodyStr = typeof resolvedBody === 'string' ? resolvedBody : JSON.stringify(resolvedBody);
          if (!('content-type' in reqHeaders)) {
            reqHeaders['content-type'] = 'application/json';
          }
        }
        const pinned = await verifyTargetAddressPreConnect(
          urlObj.toString(),
          policy.safety,
          policy.target.environment,
        );
        const res = await dispatchPinnedHttpRequest({
          url: urlObj,
          method,
          headers: reqHeaders,
          ...(bodyStr !== undefined ? { body: bodyStr } : {}),
          signal: AbortSignal.timeout(10000),
          maxResponseBytes: policy.safety.maxResponseBytes,
          pinnedAddress: pinned,
          tlsOptions,
        });
        if (res.status < 200 || res.status >= 300) {
          throw new CliUsageError(
            `Login request for auth "${authId}" failed with HTTP ${String(res.status)}.`,
          );
        }
        if (auth.tokenJsonPath) {
          let parsedJson: unknown;
          try {
            parsedJson = JSON.parse(res.bodyText);
          } catch {
            throw new CliUsageError(`Login response for auth "${authId}" was not valid JSON.`);
          }
          const lookup = extractJsonPathValues(parsedJson, auth.tokenJsonPath);
          const extracted = lookup.values.find((v) => typeof v === 'string' && v.length > 0);
          if (typeof extracted !== 'string') {
            throw new CliUsageError(
              `Login response for auth "${authId}" lacked string token at "${auth.tokenJsonPath}".`,
            );
          }
          const targetHeader = (auth.headerName ?? 'authorization').toLowerCase();
          const prefix = auth.tokenPrefix !== undefined ? auth.tokenPrefix : 'Bearer ';
          headers[targetHeader] = `${prefix}${extracted}`;
          secretValues.push(extracted);
        }
        if (auth.captureCookies !== false && res.setCookies.length > 0) {
          const pairs = parseSetCookiePairs(res.setCookies);
          if (pairs.length > 0) {
            headers['cookie'] = pairs.map((p) => p.pair).join('; ');
            for (const p of pairs) secretValues.push(p.value);
          }
        }
        if (Object.keys(headers).length === 0) {
          throw new CliUsageError(
            `Login auth "${authId}" extracted neither tokenJsonPath nor Set-Cookie headers.`,
          );
        }
        break;
      }
    }

    map.set(authId, { headers, queryParams, secretValues });
  }

  return map;
}
