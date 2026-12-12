import { CliUsageError } from '../domain/errors.js';

const ENV_PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** Own-property lookup: names such as "constructor" or "__proto__" never resolve. */
export function readOwnEnv(
  env: Record<string, string | undefined>,
  name: string,
): string | undefined {
  if (!Object.hasOwn(env, name)) {
    return undefined;
  }
  const value = env[name];
  return typeof value === 'string' ? value : undefined;
}

export interface EnvResolutionContext {
  env: Record<string, string | undefined>;
  missingVars: Set<string>;
  resolvedValues?: string[];
}

export function resolveEnvPlaceholders(
  rawValue: string,
  ctx: EnvResolutionContext,
  deferredVars?: ReadonlySet<string>,
): string {
  return rawValue.replace(ENV_PLACEHOLDER_REGEX, (full, varName: string) => {
    // Variables the policy declares itself (built-ins, variables.*, extract keys) always win
    // over the process environment: an ambient env var such as USER or PATH must never be
    // able to replace a per-trial value.
    if (deferredVars?.has(varName)) {
      return full;
    }
    const val = readOwnEnv(ctx.env, varName);
    if (val === undefined || val.trim() === '') {
      ctx.missingVars.add(varName);
      return '';
    }
    if (ctx.resolvedValues && val.trim().length > 0) {
      ctx.resolvedValues.push(val);
    }
    return val;
  });
}

export function requireEnvVarValue(
  envVarName: string,
  env: Record<string, string | undefined>,
): string {
  const trimmed = envVarName.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) {
    throw new CliUsageError(
      `Invalid environment variable identifier "${envVarName}". Provide an env var name (e.g., API_TOKEN), not a literal token.`,
    );
  }
  const value = readOwnEnv(env, trimmed);
  if (value === undefined || value.trim().length === 0) {
    throw new CliUsageError(`Required environment variable "${trimmed}" is missing or empty.`);
  }
  return value;
}

export function collectEnvRefsFromString(raw: string, out: Set<string>): void {
  const re = new RegExp(ENV_PLACEHOLDER_REGEX.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    if (m[1]) out.add(m[1]);
  }
}
