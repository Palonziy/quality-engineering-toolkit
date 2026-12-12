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

const URL_USERINFO_REGEX = /([a-zA-Z][a-zA-Z0-9+.-]{0,20}:\/\/)[^@/\s?#]+@/g;
const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|refresh_token|id_token|api_key|apikey|token|secret|password|passwd|pwd|auth|key|signature|sig|session|sessionid|session_id|sid|x-amz-signature|x-amz-security-token)=)[^&\s#]*/gi;
/**
 * "Bearer <credential>": the credential must look like one (>= 8 chars containing a digit or
 * symbol, or >= 20 chars), so ordinary prose such as "Bearer token missing", "Basic auth
 * required" or "token expired" is left readable.
 */
const AUTH_SCHEME_CREDENTIAL_REGEX =
  /\b(Bearer|Basic|Token)\s+(?:(?=[A-Za-z0-9\-._~+/]*[0-9._~+/-])[A-Za-z0-9\-._~+/]{8,}|[A-Za-z0-9\-._~+/]{20,})=*/gi;
const STRONG_SECRET_KEYS =
  '(?:api[-_]?key|secret|password|passwd|passphrase|pwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|id[-_]?token|session[-_]?token|private[-_]?key|auth[-_]?token)';
const QUOTED_SECRET_KEY_PREFIX = `(?:["'])?${STRONG_SECRET_KEYS}(?:["'])?\\s*[:=]\\s*`;
const DOUBLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})"[^"\\\\]*(?:\\\\[\\s\\S][^"\\\\]*)*"`,
  'gi',
);
const SINGLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})'[^'\\\\]*(?:\\\\[\\s\\S][^'\\\\]*)*'`,
  'gi',
);
const UNQUOTED_SECRET_REGEX = new RegExp(
  `\\b(${STRONG_SECRET_KEYS}\\s*[:=]\\s*)([^\\s,;}"']+)`,
  'gi',
);
/** JSON object members whose key names a credential: "token", "accessToken", "sessionId", ... */
const JSON_SECRET_MEMBER_REGEX =
  /("(?:[A-Za-z0-9_.-]{0,40}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|private[-_]?key|credential|jwt|signature)[A-Za-z0-9_.-]{0,20}|authorization|auth|session(?:[-_]?id)?|sid|cookie)"\s*:\s*)"[^"\\]*(?:\\[\s\S][^"\\]*)*"/gi;
/** Weak key names are only redacted when the value itself looks like a credential. */
const WEAK_KEY_CREDENTIAL_REGEX =
  /\b((?:token|session[-_]?id|sid|jwt|authorization)\s*[:=]\s*)(?=[^\s,;}"']*\d)[^\s,;}"']{8,}/gi;
const COOKIE_HEADER_REGEX = /\b((?:set-)?cookie\s*[:=]\s*)([^\r\n]{1,8192})/gi;
const COOKIE_ATTRIBUTE_NAMES = new Set(['path', 'domain', 'expires', 'max-age', 'samesite']);
const RAW_JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
const KNOWN_TOKEN_PREFIX_REGEX =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})\b/g;
const SECRET_LIKE_NAME_REGEX =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|PWD|APIKEY|API_KEY|PRIVATE_KEY|CREDENTIAL|SESSION|COOKIE|AUTH|JWT|SIGNATURE)/i;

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

function redactCookiePairs(rest: string): string {
  let out = '';
  let remaining = rest;
  for (;;) {
    const pair = /^(\s*)([^=;\s,]+)=([^;\s]*)(;?)/.exec(remaining);
    if (!pair) break;
    const [full, lead = '', name = '', value = '', sep = ''] = pair;
    const keep = COOKIE_ATTRIBUTE_NAMES.has(name.toLowerCase()) || value === '';
    out += `${lead}${name}=${keep ? value : '[REDACTED]'}${sep}`;
    remaining = remaining.slice(full.length);
    if (!sep) break;
  }
  return out + remaining;
}

export function redactSensitiveText(input: string): string {
  return input
    .replace(URL_USERINFO_REGEX, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(
      COOKIE_HEADER_REGEX,
      (_m, prefix: string, rest: string) => prefix + redactCookiePairs(rest),
    )
    .replace(AUTH_SCHEME_CREDENTIAL_REGEX, '$1 [REDACTED]')
    .replace(JSON_SECRET_MEMBER_REGEX, '$1"[REDACTED]"')
    .replace(DOUBLE_QUOTED_SECRET_REGEX, '$1"[REDACTED]"')
    .replace(SINGLE_QUOTED_SECRET_REGEX, "$1'[REDACTED]'")
    .replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]')
    .replace(WEAK_KEY_CREDENTIAL_REGEX, '$1[REDACTED]')
    .replace(RAW_JWT_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
}

const LITERAL_JWT_CHECK = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/;
const LITERAL_TOKEN_PREFIX_CHECK =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})\b/;
const LITERAL_AUTH_SCHEME_CHECK = /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*/i;

/**
 * Pattern-based detection of well-known credential shapes (JWTs, vendor-prefixed tokens,
 * "Bearer x"). It cannot recognise arbitrary opaque secrets; see README "Secret handling".
 */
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

/** True when an environment-variable / extract-variable name suggests it carries a credential. */
export function isSecretLikeName(name: string): boolean {
  return SECRET_LIKE_NAME_REGEX.test(name);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function htmlEscape(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Every textual form in which a secret is likely to be echoed back by a server. */
function secretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  let encoded = secret;
  try {
    encoded = encodeURIComponent(secret);
  } catch {
    // lone surrogates cannot be percent-encoded; the raw form is still masked
  }
  variants.add(encoded);
  variants.add(encoded.replace(/%20/g, '+'));
  variants.add(encoded.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  variants.add(encoded.replace(/%20/g, '+').replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  variants.add(JSON.stringify(secret).slice(1, -1));
  variants.add(htmlEscape(secret));
  return Array.from(variants).filter((v) => v.length > 0);
}

/**
 * Replaces every known secret value (raw, URL-encoded, form-encoded, JSON-escaped and
 * HTML-escaped forms) with [REDACTED_SECRET]. Secrets shorter than 4 characters are only
 * replaced when they are not embedded in a longer alphanumeric run, to keep output readable.
 * This masking is unconditional: it is not affected by --no-redact.
 */
export function maskKnownSecrets(text: string, secretValues: readonly string[]): string {
  if (!text || secretValues.length === 0) return text;
  const long = new Set<string>();
  const short = new Set<string>();
  for (const secret of secretValues) {
    if (!secret) continue;
    for (const variant of secretVariants(secret)) {
      (variant.length >= 4 ? long : short).add(variant);
    }
  }
  let out = text;
  for (const variant of Array.from(long).sort((a, b) => b.length - a.length)) {
    if (out.includes(variant)) {
      out = out.split(variant).join('[REDACTED_SECRET]');
    }
  }
  for (const variant of Array.from(short).sort((a, b) => b.length - a.length)) {
    if (out.includes(variant)) {
      out = out.replace(
        new RegExp(`(?<![A-Za-z0-9])${escapeRegExp(variant)}(?![A-Za-z0-9])`, 'g'),
        '[REDACTED_SECRET]',
      );
    }
  }
  return out;
}

export function maskSecretValues(text: string, secretValues: readonly string[]): string {
  return redactSensitiveText(sanitizeDisplayText(maskKnownSecrets(text, secretValues)));
}

const SUMMARY_WINDOW_CHARS = 64 * 1024;

/**
 * Builds a short, single-line, display-safe summary of untrusted text (response bodies, error
 * messages). Known secret values are always masked; `redact` only controls the additional
 * pattern-based redaction of things that merely look like credentials.
 */
export function formatSafeErrorSummary(
  rawMessage: string,
  redact: boolean,
  secretValues: readonly string[] = [],
  maxLength = 300,
): string {
  const summarize = (source: string): string => {
    const clean = sanitizeDisplayText(maskKnownSecrets(source, secretValues));
    return redact ? redactSensitiveText(clean) : clean;
  };
  let masked = summarize(
    rawMessage.length > SUMMARY_WINDOW_CHARS
      ? rawMessage.slice(0, SUMMARY_WINDOW_CHARS)
      : rawMessage,
  );
  if (masked.length < maxLength && rawMessage.length > SUMMARY_WINDOW_CHARS) {
    masked = summarize(rawMessage);
  }
  if (masked.length <= maxLength) {
    return masked;
  }
  return `${masked.slice(0, maxLength - 3)}...`;
}

/** Removes userinfo (user:password@) from a URL string for display. */
export function stripUrlCredentials(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
      const out = parsed.toString();
      return rawUrl.endsWith('/') || parsed.pathname !== '/' || parsed.search || parsed.hash
        ? out
        : out.replace(/\/$/, '');
    }
    return rawUrl;
  } catch {
    return rawUrl.replace(URL_USERINFO_REGEX, '$1');
  }
}

/** POSIX single-quote escaping; control characters are stripped first. */
export function shellQuote(value: string): string {
  return `'${sanitizeText(value).replace(/\r?\n/g, ' ').replace(/'/g, "'\\''")}'`;
}

const PLACEHOLDER_SPLIT_REGEX = /(\$\{[A-Za-z_][A-Za-z0-9_]*\})/;
const PLACEHOLDER_ONLY_REGEX = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;

/**
 * Quotes a template for a POSIX shell: literal text is single-quoted (inert), and each `${VAR}`
 * placeholder is emitted as a separately double-quoted expansion, e.g.
 * `'Authorization: Bearer '"${TOKEN}"`. Only use this for text that comes from the policy file.
 */
export function shellQuoteTemplate(value: string): string {
  const pieces = value.split(PLACEHOLDER_SPLIT_REGEX).filter((piece) => piece !== '');
  if (pieces.length === 0) return "''";
  return pieces
    .map((piece) => (PLACEHOLDER_ONLY_REGEX.test(piece) ? `"${piece}"` : shellQuote(piece)))
    .join('');
}
