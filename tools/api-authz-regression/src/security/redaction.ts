export const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'cookie',
  'set-cookie',
  'x-amz-security-token',
]);

const URL_USERINFO_REGEX = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^@/\s]+@/;
const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|refresh_token|id_token|api_key|apikey|token|secret|password|passwd|auth|key|signature|sig|x-amz-signature|x-amz-security-token)=)[^&\s#]*/gi;
const BEARER_OR_BASIC_REGEX = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*/gi;
const QUOTED_SECRET_KEY_PREFIX =
  '(?:["\'])?(?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)(?:["\'])?\\s*[:=]\\s*';
const DOUBLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})"(?:[^"\\\\]|\\\\[\\s\\S])+"`,
  'gi',
);
const SINGLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})'(?:[^'\\\\]|\\\\[\\s\\S])+'`,
  'gi',
);
const UNQUOTED_SECRET_REGEX =
  /\b((?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)\s*[:=]\s*)([^\s,;}"']+)/gi;
const RAW_JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
const KNOWN_TOKEN_PREFIX_REGEX =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})\b/g;

function consumeEscapedStringTerminator(input: string, start: number): number {
  let i = start;
  while (i < input.length) {
    const c = input.charCodeAt(i);
    if (c === 0x07 || c === 0x9c) {
      return i + 1;
    }
    if (c === 0x1b && input[i + 1] === '\\') {
      return i + 2;
    }
    i += 1;
  }
  return i;
}

export function sanitizeText(input: string): string {
  let result = '';
  let i = 0;

  while (i < input.length) {
    const code = input.charCodeAt(i);

    if (code === 0x1b) {
      const next = input[i + 1];
      if (next === '[') {
        i += 2;
        while (i < input.length) {
          const c = input.charCodeAt(i);
          i += 1;
          if (c >= 0x40 && c <= 0x7e) break;
        }
        continue;
      }
      if (next === ']' || next === 'P' || next === 'X' || next === '^' || next === '_') {
        i = consumeEscapedStringTerminator(input, i + 2);
        continue;
      }
      i += 2;
      continue;
    }

    if (code === 0x9b) {
      i += 1;
      while (i < input.length) {
        const c = input.charCodeAt(i);
        i += 1;
        if (c >= 0x40 && c <= 0x7e) break;
      }
      continue;
    }

    if (code === 0x90 || code === 0x98 || code === 0x9d || code === 0x9e || code === 0x9f) {
      i = consumeEscapedStringTerminator(input, i + 1);
      continue;
    }

    if (
      (code < 0x20 && code !== 0x0a && code !== 0x09) ||
      code === 0x7f ||
      (code >= 0x80 && code <= 0x9f)
    ) {
      i += 1;
      continue;
    }

    result += input[i] ?? '';
    i += 1;
  }

  return result;
}

export function sanitizeDisplayText(input: string): string {
  return sanitizeText(input).replace(/\s+/g, ' ').trim();
}

export function redactSensitiveText(input: string): string {
  return input
    .replace(URL_USERINFO_REGEX, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(BEARER_OR_BASIC_REGEX, '$1 [REDACTED]')
    .replace(DOUBLE_QUOTED_SECRET_REGEX, '$1"[REDACTED]"')
    .replace(SINGLE_QUOTED_SECRET_REGEX, "$1'[REDACTED]'")
    .replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]')
    .replace(RAW_JWT_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
}

const LITERAL_JWT_CHECK = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/;
const LITERAL_TOKEN_PREFIX_CHECK =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})\b/;
const LITERAL_AUTH_SCHEME_CHECK = /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*/i;

export function looksLikeLiteralSecret(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(trimmed)) {
    return false;
  }
  return (
    LITERAL_JWT_CHECK.test(trimmed) ||
    LITERAL_TOKEN_PREFIX_CHECK.test(trimmed) ||
    LITERAL_AUTH_SCHEME_CHECK.test(trimmed)
  );
}

export function maskSecretValues(text: string, secretValues: string[]): string {
  let out = text;
  for (const secret of secretValues) {
    if (secret && secret.length >= 4) {
      out = out.split(secret).join('[REDACTED_SECRET]');
    }
  }
  return redactSensitiveText(sanitizeDisplayText(out));
}

export function formatSafeErrorSummary(
  rawMessage: string,
  redact: boolean,
  secretValues: string[] = [],
  maxLength = 300,
): string {
  const clean = sanitizeDisplayText(rawMessage);
  const masked = redact ? maskSecretValues(clean, secretValues) : clean;
  if (masked.length <= maxLength) {
    return masked;
  }
  return `${masked.slice(0, maxLength - 3)}...`;
}
