import { CliUsageError } from '../domain/errors.js';

const ENV_PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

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
    const val = ctx.env[varName];
    if (val === undefined || val.trim() === '') {
      if (deferredVars?.has(varName)) {
        return full;
      }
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
  const value = env[trimmed];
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
