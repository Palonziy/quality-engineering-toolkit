import { CliUsageError } from '../domain/errors.js';

const ENV_PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

export interface EnvResolutionContext {
  env: Record<string, string | undefined>;
  missingVars: Set<string>;
  resolvedValues?: string[];
}

/** Own-property lookup so names like "constructor" never resolve through a prototype chain. */
export function readEnvVar(
  env: Record<string, string | undefined>,
  varName: string,
): string | undefined {
  if (!Object.hasOwn(env, varName)) return undefined;
  const val = env[varName];
  return typeof val === 'string' ? val : undefined;
}

/**
 * Resolves `${VAR}` placeholders from the environment at load time.
 *
 * Names in `deferredVars` (built-in sample variables and variables a setup/write/probe "extract"
 * will produce at run time) are left untouched and ALWAYS win over the process environment: an
 * unrelated ambient variable such as USERNAME or OS must never replace an extracted value.
 */
export function resolveEnvPlaceholders(
  rawValue: string,
  ctx: EnvResolutionContext,
  deferredVars?: ReadonlySet<string>,
): string {
  return rawValue.replace(ENV_PLACEHOLDER_REGEX, (full, varName: string) => {
    if (deferredVars?.has(varName)) {
      return full;
    }
    const val = readEnvVar(ctx.env, varName);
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
  const value = readEnvVar(env, trimmed);
  if (value === undefined || value.trim().length === 0) {
    throw new CliUsageError(`Required environment variable "${trimmed}" is missing or empty.`);
  }
  return value;
}

export function collectEnvRefsFromString(raw: string, out: Set<string>): void {
  const matcher = new RegExp(ENV_PLACEHOLDER_REGEX.source, 'g');
  let match: RegExpExecArray | null;
  while ((match = matcher.exec(raw)) !== null) {
    if (match[1]) {
      out.add(match[1]);
    }
  }
}
