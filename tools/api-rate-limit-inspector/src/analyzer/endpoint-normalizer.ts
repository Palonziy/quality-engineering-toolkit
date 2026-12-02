import { CliUsageError } from '../domain/errors.js';
import type { NormalizedExecution, RateLimitScopeRule } from '../domain/types.js';

const MAX_SCOPE_PATTERN_LENGTH = 256;
// Detects nested quantifiers such as (a+)+, (a*)+, (a|aa)+ that can cause ReDoS.
const NESTED_QUANTIFIER_REGEX = /\([^)]*[+*][^)]*\)[+*{]/;

export function compileSafeScopeRegex(pattern: string, fieldName: string): RegExp {
  if (pattern.length > MAX_SCOPE_PATTERN_LENGTH) {
    throw new CliUsageError(
      `Invalid scope rule ${fieldName}: pattern exceeds ${String(MAX_SCOPE_PATTERN_LENGTH)} characters.`,
    );
  }
  if (NESTED_QUANTIFIER_REGEX.test(pattern)) {
    throw new CliUsageError(
      `Unsafe scope rule ${fieldName} "${pattern}": nested quantifiers are disallowed to prevent ReDoS.`,
    );
  }
  try {
    return new RegExp(pattern, 'i');
  } catch (err) {
    throw new CliUsageError(
      `Invalid scope rule ${fieldName} regex "${pattern}": ${(err as Error).message}`,
    );
  }
}

function safeRegexMatch(pattern: string | undefined, value: string, fieldName: string): boolean {
  if (!pattern) {
    return true;
  }
  return compileSafeScopeRegex(pattern, fieldName).test(value);
}

export function resolveRateLimitBucket(
  exec: NormalizedExecution,
  scopeRules: RateLimitScopeRule[] = [],
): string {
  for (const rule of scopeRules) {
    if (rule.method && rule.method.trim().toUpperCase() !== exec.method) {
      continue;
    }
    if (!safeRegexMatch(rule.hostPattern, exec.host, 'hostPattern')) {
      continue;
    }
    if (!safeRegexMatch(rule.pathPattern, exec.normalizedPath, 'pathPattern')) {
      continue;
    }
    return rule.identityLabel
      ? `bucket:${rule.bucketName} (${rule.identityLabel})`
      : `bucket:${rule.bucketName}`;
  }
  return exec.endpointKey;
}
