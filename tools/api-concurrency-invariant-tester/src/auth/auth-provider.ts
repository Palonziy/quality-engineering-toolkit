import {
  collectEnvRefsFromString,
  requireEnvVarValue,
  resolveEnvPlaceholders,
} from '../config/env-resolver.js';
import { EXIT_CODES } from '../cli/exit-codes.js';
import { RaceGuardError } from '../domain/errors.js';
import type { AuthConfig, RacePolicyDocument } from '../domain/types.js';
import type { RequestBudget } from '../scheduler/barrier.js';
import {
  dispatchPinnedHttpRequest,
  loadTlsRequestOptions,
  type LoadedTlsOptions,
} from '../scheduler/http1-client.js';
import { extractJsonPathValues } from '../verifier/assertions.js';

export interface ResolvedAuthMaterial {
  headers: Record<string, string>;
  queryParams: Record<string, string>;
  secretValues: string[];
  refreshIfExpired?: () => Promise<void>;
}

function collectEnvRefsRecursive(val: unknown, out: Set<string>): void {
  if (typeof val === 'string') {
    collectEnvRefsFromString(val, out);
  } else if (Array.isArray(val)) {
    for (const item of val) {
      collectEnvRefsRecursive(item, out);
    }
  } else if (val !== null && typeof val === 'object') {
    for (const v of Object.values(val as Record<string, unknown>)) {
      collectEnvRefsRecursive(v, out);
    }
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
        for (const envName of Object.values(auth.headersEnv)) {
          vars.add(envName);
        }
        break;
      case 'oauth2ClientCredentials':
        vars.add(auth.clientIdEnv);
        vars.add(auth.clientSecretEnv);
        break;
      case 'login':
        collectEnvRefsFromString(auth.url, vars);
        if (auth.headers) {
          collectEnvRefsRecursive(auth.headers, vars);
        }
        if (auth.body !== undefined) {
          collectEnvRefsRecursive(auth.body, vars);
        }
        break;
    }
  }
  return Array.from(vars);
}

function buildCookieHeaderFromSetCookies(setCookies: string[]): string | null {
  const pairs: string[] = [];
  for (const raw of setCookies) {
    const firstPart = raw.split(';')[0]?.trim();
    if (firstPart && firstPart.includes('=')) {
      pairs.push(firstPart);
    }
  }
  return pairs.length > 0 ? pairs.join('; ') : null;
}

async function resolveSingleAuth(
  name: string,
  auth: AuthConfig,
  policy: RacePolicyDocument,
  env: Record<string, string | undefined>,
  tlsOptions: LoadedTlsOptions,
  secretSink?: Set<string>,
  runtime: { budget?: RequestBudget; signal?: AbortSignal } = {},
): Promise<ResolvedAuthMaterial> {
  // Auth requests count against safety.maxTotalRequests and stop when the run is cancelled.
  const authDispatchExtras = {
    ...(runtime.budget ? { budget: runtime.budget } : {}),
    ...(runtime.signal ? { signal: runtime.signal } : {}),
  };
  const recordSecret = (val: string, list: string[]): void => {
    if (val.length > 0) {
      if (!list.includes(val)) {
        list.push(val);
      }
      secretSink?.add(val);
    }
  };

  switch (auth.type) {
    case 'none':
      return { headers: {}, queryParams: {}, secretValues: [] };

    case 'bearer': {
      const token = requireEnvVarValue(auth.tokenEnv, env);
      const secrets: string[] = [];
      recordSecret(token, secrets);
      return {
        headers: { Authorization: `Bearer ${token}` },
        queryParams: {},
        secretValues: secrets,
      };
    }

    case 'basic': {
      const user = requireEnvVarValue(auth.usernameEnv, env);
      const pass = requireEnvVarValue(auth.passwordEnv, env);
      const encoded = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
      const secrets: string[] = [];
      recordSecret(pass, secrets);
      recordSecret(encoded, secrets);
      return {
        headers: { Authorization: `Basic ${encoded}` },
        queryParams: {},
        secretValues: secrets,
      };
    }

    case 'apiKey': {
      const key = requireEnvVarValue(auth.keyEnv, env);
      const secrets: string[] = [];
      recordSecret(key, secrets);
      if (auth.in === 'header') {
        return {
          headers: { [auth.name]: key },
          queryParams: {},
          secretValues: secrets,
        };
      }
      return {
        headers: {},
        queryParams: { [auth.name]: key },
        secretValues: secrets,
      };
    }

    case 'customHeaders': {
      const headers: Record<string, string> = {};
      const secrets: string[] = [];
      for (const [headerName, envVarName] of Object.entries(auth.headersEnv)) {
        const val = requireEnvVarValue(envVarName, env);
        headers[headerName] = val;
        recordSecret(val, secrets);
      }
      return { headers, queryParams: {}, secretValues: secrets };
    }

    case 'oauth2ClientCredentials': {
      const clientId = requireEnvVarValue(auth.clientIdEnv, env);
      const clientSecret = requireEnvVarValue(auth.clientSecretEnv, env);

      let expiresAtMs = 0;
      let inFlightRefresh: Promise<void> | null = null;
      const material: ResolvedAuthMaterial = {
        headers: {},
        queryParams: {},
        secretValues: [],
      };
      recordSecret(clientSecret, material.secretValues);

      const fetchToken = async (): Promise<void> => {
        const form = new URLSearchParams();
        form.set('grant_type', 'client_credentials');
        form.set('client_id', clientId);
        form.set('client_secret', clientSecret);
        if (auth.scope) {
          form.set('scope', auth.scope);
        }
        if (auth.audience) {
          form.set('audience', auth.audience);
        }

        runtime.budget?.consume(1);
        const res = await dispatchPinnedHttpRequest({
          ...authDispatchExtras,
          safetyLabel: `auth.${name}.tokenUrl`,
          url: auth.tokenUrl,
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: form.toString(),
          timeoutMs: 10000,
          safety: policy.safety,
          environment: policy.target.environment,
          tlsOptions,
        });

        if (res.status === null || res.status < 200 || res.status >= 300 || !res.hasValidJson) {
          throw new RaceGuardError(
            `OAuth2 token request for auth "${name}" failed with status ${String(res.status ?? 'network_error')}`,
            EXIT_CODES.INPUT_ERROR,
          );
        }

        const json = res.parsedJson as Record<string, unknown>;
        const accessToken = json['access_token'];
        if (typeof accessToken !== 'string' || accessToken.length === 0) {
          throw new RaceGuardError(
            `OAuth2 token response for auth "${name}" did not contain access_token`,
            EXIT_CODES.INPUT_ERROR,
          );
        }

        const expiresInSec =
          typeof json['expires_in'] === 'number' && Number.isFinite(json['expires_in'])
            ? json['expires_in']
            : 300;
        expiresAtMs = Date.now() + Math.max(5, expiresInSec - 15) * 1000;
        material.headers['Authorization'] = `Bearer ${accessToken}`;
        recordSecret(accessToken, material.secretValues);
      };

      await fetchToken();
      material.refreshIfExpired = async (): Promise<void> => {
        if (Date.now() < expiresAtMs) {
          return;
        }
        if (!inFlightRefresh) {
          inFlightRefresh = fetchToken().finally(() => {
            inFlightRefresh = null;
          });
        }
        await inFlightRefresh;
      };
      return material;
    }

    case 'login': {
      const missingVars = new Set<string>();
      const secretValues: string[] = [];
      const resolvedEnvValues: string[] = [];
      const envCtx = { env, missingVars, resolvedValues: resolvedEnvValues };

      const resolvedUrl = resolveEnvPlaceholders(auth.url, envCtx);
      const resolvedHeaders: Record<string, string> = {};
      if (auth.headers) {
        for (const [k, v] of Object.entries(auth.headers)) {
          resolvedHeaders[k] = resolveEnvPlaceholders(v, envCtx);
        }
      }

      let serializedBody: string | undefined;
      if (auth.body !== undefined) {
        if (typeof auth.body === 'string') {
          serializedBody = resolveEnvPlaceholders(auth.body, envCtx);
        } else {
          const resolveRecursive = (val: unknown): unknown => {
            if (typeof val === 'string') {
              return resolveEnvPlaceholders(val, envCtx);
            }
            if (Array.isArray(val)) {
              return val.map(resolveRecursive);
            }
            if (val !== null && typeof val === 'object') {
              const out: Record<string, unknown> = {};
              for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
                out[k] = resolveRecursive(v);
              }
              return out;
            }
            return val;
          };
          serializedBody = JSON.stringify(resolveRecursive(auth.body));
          if (!resolvedHeaders['Content-Type'] && !resolvedHeaders['content-type']) {
            resolvedHeaders['Content-Type'] = 'application/json';
          }
        }
      }

      for (const s of resolvedEnvValues) {
        recordSecret(s, secretValues);
      }

      if (missingVars.size > 0) {
        throw new RaceGuardError(
          `Auth "${name}" login step references missing env var(s): ${Array.from(missingVars).join(', ')}`,
          EXIT_CODES.INPUT_ERROR,
        );
      }

      runtime.budget?.consume(1);
      const res = await dispatchPinnedHttpRequest({
        ...authDispatchExtras,
        safetyLabel: `auth.${name}.url`,
        url: resolvedUrl,
        method: auth.method ?? 'POST',
        headers: resolvedHeaders,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
        timeoutMs: 10000,
        safety: policy.safety,
        environment: policy.target.environment,
        tlsOptions,
      });

      if (res.status === null || res.status < 200 || res.status >= 300) {
        throw new RaceGuardError(
          `Login auth "${name}" failed with status ${String(res.status ?? 'network_error')}`,
          EXIT_CODES.INPUT_ERROR,
        );
      }

      const headers: Record<string, string> = {};
      if (auth.tokenJsonPath) {
        if (!res.hasValidJson) {
          throw new RaceGuardError(
            `Login auth "${name}" expected JSON response to extract token "${auth.tokenJsonPath}"`,
            EXIT_CODES.INPUT_ERROR,
          );
        }
        const extracted = extractJsonPathValues(res.parsedJson, auth.tokenJsonPath);
        const tokenVal = extracted.values[0];
        if (!extracted.found || (typeof tokenVal !== 'string' && typeof tokenVal !== 'number')) {
          throw new RaceGuardError(
            `Login auth "${name}" failed to extract token at "${auth.tokenJsonPath}"`,
            EXIT_CODES.INPUT_ERROR,
          );
        }
        const tokenStr = String(tokenVal);
        const headerName = auth.headerName ?? 'Authorization';
        const prefix = auth.tokenPrefix ?? 'Bearer ';
        headers[headerName] = `${prefix}${tokenStr}`;
        recordSecret(tokenStr, secretValues);
      }

      if (auth.captureCookies) {
        const cookieHeader = buildCookieHeaderFromSetCookies(res.setCookies);
        if (cookieHeader) {
          headers['Cookie'] = cookieHeader;
          recordSecret(cookieHeader, secretValues);
        }
      }

      return { headers, queryParams: {}, secretValues };
    }
  }
}

export async function resolveAllAuthMaterial(
  policy: RacePolicyDocument,
  env: Record<string, string | undefined> = process.env,
  options: {
    policyBaseDir?: string;
    secretSink?: Set<string>;
    budget?: RequestBudget;
    signal?: AbortSignal;
  } = {},
): Promise<Map<string, ResolvedAuthMaterial>> {
  const result = new Map<string, ResolvedAuthMaterial>();
  const tlsOptions = loadTlsRequestOptions(
    policy.safety.tls,
    options.policyBaseDir ?? process.cwd(),
  );
  for (const [name, auth] of Object.entries(policy.auth)) {
    const resolved = await resolveSingleAuth(
      name,
      auth,
      policy,
      env,
      tlsOptions,
      options.secretSink,
      {
        ...(options.budget ? { budget: options.budget } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
      },
    );
    result.set(name, resolved);
  }
  return result;
}
