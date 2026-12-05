import { EXIT_CODES } from '../cli/exit-codes.js';
import { resolveEnvPlaceholders, requireEnvVarValue } from '../config/env-resolver.js';
import { RaceGuardError } from '../domain/errors.js';
import type { AuthConfig, RacePolicyDocument } from '../domain/types.js';
import { dispatchPinnedHttpRequest, loadTlsRequestOptions } from '../scheduler/http1-client.js';
import { extractJsonPathValues } from '../verifier/assertions.js';

export interface ResolvedAuthMaterial {
  headers: Record<string, string>;
  queryParams: Record<string, string>;
  secretValues: string[];
  refreshIfExpired?: () => Promise<void>;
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
): Promise<ResolvedAuthMaterial> {
  switch (auth.type) {
    case 'none':
      return { headers: {}, queryParams: {}, secretValues: [] };

    case 'bearer': {
      const token = requireEnvVarValue(auth.tokenEnv, env);
      return {
        headers: { Authorization: `Bearer ${token}` },
        queryParams: {},
        secretValues: [token],
      };
    }

    case 'basic': {
      const user = requireEnvVarValue(auth.usernameEnv, env);
      const pass = requireEnvVarValue(auth.passwordEnv, env);
      const encoded = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
      return {
        headers: { Authorization: `Basic ${encoded}` },
        queryParams: {},
        secretValues: [pass, encoded],
      };
    }

    case 'apiKey': {
      const key = requireEnvVarValue(auth.keyEnv, env);
      if (auth.in === 'header') {
        return {
          headers: { [auth.name]: key },
          queryParams: {},
          secretValues: [key],
        };
      }
      return {
        headers: {},
        queryParams: { [auth.name]: key },
        secretValues: [key],
      };
    }

    case 'customHeaders': {
      const headers: Record<string, string> = {};
      const secretValues: string[] = [];
      for (const [headerName, envVarName] of Object.entries(auth.headersEnv)) {
        const val = requireEnvVarValue(envVarName, env);
        headers[headerName] = val;
        secretValues.push(val);
      }
      return { headers, queryParams: {}, secretValues };
    }

    case 'oauth2ClientCredentials': {
      const clientId = requireEnvVarValue(auth.clientIdEnv, env);
      const clientSecret = requireEnvVarValue(auth.clientSecretEnv, env);
      const tlsOptions = loadTlsRequestOptions(policy.safety.tls);

      let expiresAtMs = 0;
      const material: ResolvedAuthMaterial = {
        headers: {},
        queryParams: {},
        secretValues: [clientSecret],
      };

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

        const res = await dispatchPinnedHttpRequest({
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
        if (!material.secretValues.includes(accessToken)) {
          material.secretValues.push(accessToken);
        }
      };

      await fetchToken();
      material.refreshIfExpired = async (): Promise<void> => {
        if (Date.now() >= expiresAtMs) {
          await fetchToken();
        }
      };
      return material;
    }

    case 'login': {
      const tlsOptions = loadTlsRequestOptions(policy.safety.tls);
      const missingVars = new Set<string>();
      const secretValues: string[] = [];
      const envCtx = { env, missingVars, resolvedValues: secretValues };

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

      if (missingVars.size > 0) {
        throw new RaceGuardError(
          `Auth "${name}" login step references missing env var(s): ${Array.from(missingVars).join(', ')}`,
          EXIT_CODES.INPUT_ERROR,
        );
      }

      const res = await dispatchPinnedHttpRequest({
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
        secretValues.push(tokenStr);
      }

      if (auth.captureCookies) {
        const cookieHeader = buildCookieHeaderFromSetCookies(res.setCookies);
        if (cookieHeader) {
          headers['Cookie'] = cookieHeader;
          secretValues.push(cookieHeader);
        }
      }

      return { headers, queryParams: {}, secretValues };
    }
  }
}

export async function resolveAllAuthMaterial(
  policy: RacePolicyDocument,
  env: Record<string, string | undefined> = process.env,
): Promise<Map<string, ResolvedAuthMaterial>> {
  const result = new Map<string, ResolvedAuthMaterial>();
  for (const [name, auth] of Object.entries(policy.auth)) {
    const resolved = await resolveSingleAuth(name, auth, policy, env);
    result.set(name, resolved);
  }
  return result;
}
