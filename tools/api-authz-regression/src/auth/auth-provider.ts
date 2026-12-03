import { requireEnvVarValue } from '../config/env-resolver.js';
import type { ActorDefinition, ResolvedTestCase } from '../domain/types.js';
import {
  looksLikeLiteralSecret,
  redactSensitiveText,
  SENSITIVE_HEADER_NAMES,
} from '../security/redaction.js';

export interface ResolvedActorMaterial {
  headers: Record<string, string>;
  queryParams: Record<string, string>;
  secretValues: string[];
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
    }

    map.set(actorId, { headers, queryParams, secretValues });
  }

  return map;
}

export function buildSafeReproductionHint(tc: ResolvedTestCase): string {
  const parts: string[] = ['curl', '-sS', '-i', '-X', tc.method];
  let displayUrl = tc.fullUrl;
  switch (tc.authConfig.type) {
    case 'none':
      break;
    case 'bearer':
      parts.push('-H', `'Authorization: Bearer \${${tc.authConfig.tokenEnv}}'`);
      break;
    case 'basic':
      parts.push('-u', `"\${${tc.authConfig.usernameEnv}}:\${${tc.authConfig.passwordEnv}}"`);
      break;
    case 'apiKey':
      if (tc.authConfig.in === 'header') {
        parts.push('-H', `'${tc.authConfig.name}: \${${tc.authConfig.keyEnv}}'`);
      } else {
        const sep = displayUrl.includes('?') ? '&' : '?';
        displayUrl = `${displayUrl}${sep}${encodeURIComponent(tc.authConfig.name)}=\${${tc.authConfig.keyEnv}}`;
      }
      break;
    case 'customHeaders':
      for (const [headerName, envVarName] of Object.entries(tc.authConfig.headersEnv)) {
        parts.push('-H', `'${headerName}: \${${envVarName}}'`);
      }
      break;
  }
  for (const [k, v] of Object.entries(tc.extraHeaders)) {
    const safeVal =
      SENSITIVE_HEADER_NAMES.has(k.toLowerCase()) || looksLikeLiteralSecret(v) ? '[REDACTED]' : v;
    parts.push('-H', `'${k}: ${safeVal}'`);
  }
  if (tc.requestBody !== undefined && tc.method !== 'GET' && tc.method !== 'HEAD') {
    const rawBody =
      typeof tc.requestBody === 'string' ? tc.requestBody : JSON.stringify(tc.requestBody);
    const safeBody = redactSensitiveText(rawBody).replace(/'/g, "'\\''");
    parts.push('-d', `'${safeBody}'`);
  }
  parts.push(`'${redactSensitiveText(displayUrl)}'`);
  return parts.join(' ');
}
