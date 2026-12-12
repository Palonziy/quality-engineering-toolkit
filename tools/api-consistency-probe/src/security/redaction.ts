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

const SECRET_KEY_ALTERNATION =
  'api[-_]?key|subscription[-_]?key|secret|password|passwd|passphrase|client[-_]?secret|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?id|session[-_]?token|private[-_]?key|authorization|credentials?|token';
const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|refresh_token|id_token|api_key|apikey|x-api-key|x-auth-token|client_secret|auth_token|session_id|sessionid|subscription-key|token|secret|password|passwd|auth|key|signature|sig|x-amz-signature|x-amz-security-token)=)[^&\s#"']*/gi;
const AUTH_SCHEME_REGEX = /\b(Bearer|Basic)(\s+)([A-Za-z0-9\-._~+/]+=*)/gi;
const QUOTED_SECRET_KEY_PREFIX = `(?:["'])?(?:${SECRET_KEY_ALTERNATION})(?:["'])?\\s*[:=]\\s*`;
const DOUBLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})"(?:[^"\\\\]|\\\\[\\s\\S])+"`,
  'gi',
);
const SINGLE_QUOTED_SECRET_REGEX = new RegExp(
  `(${QUOTED_SECRET_KEY_PREFIX})'(?:[^'\\\\]|\\\\[\\s\\S])+'`,
  'gi',
);
const UNQUOTED_SECRET_REGEX = new RegExp(
  `\\b((?:${SECRET_KEY_ALTERNATION})\\s*[:=]\\s*)([^\\s,;}"'&]+)`,
  'gi',
);
const RAW_JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
const KNOWN_TOKEN_PREFIX_REGEX =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})\b/g;

/** Longest userinfo component inspected after "://"; keeps the scan linear in the input size. */
const USERINFO_MAX_SCAN = 512;
/** Minimum number of raw characters formatSafeSummary inspects, whatever the body size. */
const SAFE_SUMMARY_MIN_WINDOW = 1024;
const SAFE_SUMMARY_BOUNDARY_LOOKBACK = 256;

function isSchemeChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2b ||
    code === 0x2d ||
    code === 0x2e
  );
}

function isUserinfoTerminator(code: number): boolean {
  return (
    code <= 0x20 ||
    code === 0x2f ||
    code === 0x22 ||
    code === 0x27 ||
    code === 0xa0 ||
    code === 0x7f
  );
}

/**
 * Replaces the userinfo part of "scheme://user:pass@host" with a marker. Implemented as a single
 * forward scan (no backtracking), so adversarial response bodies cannot make it super-linear.
 */
function redactUrlUserinfo(input: string): string {
  let out = '';
  let cursor = 0;
  let searchFrom = 0;
  for (;;) {
    const idx = input.indexOf('://', searchFrom);
    if (idx < 0) break;
    const authorityStart = idx + 3;
    const limit = Math.min(input.length, authorityStart + USERINFO_MAX_SCAN);
    let pos = authorityStart;
    let atPos = -1;
    while (pos < limit) {
      const code = input.charCodeAt(pos);
      if (code === 0x40) {
        atPos = pos;
        break;
      }
      if (isUserinfoTerminator(code)) break;
      pos += 1;
    }
    if (atPos > authorityStart && idx > 0 && isSchemeChar(input.charCodeAt(idx - 1))) {
      out += `${input.slice(cursor, authorityStart)}[REDACTED]`;
      cursor = atPos;
      searchFrom = atPos + 1;
    } else {
      searchFrom = authorityStart;
    }
  }
  return cursor === 0 ? input : out + input.slice(cursor);
}

/** A credential-looking token: long enough and not a plain dictionary word. */
function looksLikeCredentialToken(token: string): boolean {
  if (token.length < 8) return false;
  return (
    /\d/.test(token) || /[._~+/=-]/.test(token) || (/[A-Z]/.test(token) && /[a-z]/.test(token))
  );
}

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
  return sanitizeText(input)
    .replace(/\r?\n/g, ' ')
    .replace(/\t/g, ' ')
    .replace(/ {2,}/g, ' ')
    .trim();
}

export function redactSensitiveText(input: string): string {
  let out = redactUrlUserinfo(input);
  out = out.replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]');
  out = out.replace(
    AUTH_SCHEME_REGEX,
    (full: string, scheme: string, gap: string, token: string) =>
      looksLikeCredentialToken(token) ? `${scheme}${gap}[REDACTED]` : full,
  );
  out = out.replace(DOUBLE_QUOTED_SECRET_REGEX, '$1"[REDACTED]"');
  out = out.replace(SINGLE_QUOTED_SECRET_REGEX, "$1'[REDACTED]'");
  out = out.replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]');
  out = out.replace(RAW_JWT_REGEX, '[REDACTED_JWT]');
  out = out.replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
  return out;
}

export function maskSecretValues(input: string, secrets: ReadonlyArray<string>): string {
  let out = input;
  const uniqueNonEmpty = Array.from(new Set(secrets.filter((s) => s.trim().length >= 4))).sort(
    (a, b) => b.length - a.length,
  );
  for (const secret of uniqueNonEmpty) {
    out = out.split(secret).join('[REDACTED]');
  }
  return out;
}

/**
 * Cuts `rawText` down to a bounded window before any sanitising or redaction runs, so the cost of
 * building a summary depends on `maxLength`, never on the size of a response body. When the cut
 * lands inside a word, the partial word is dropped: a secret split by the cut could otherwise
 * escape the pattern-based redaction and surface once earlier matches shrink the text.
 */
function boundSummaryWindow(
  rawText: string,
  maxLength: number,
  secretValues: ReadonlyArray<string>,
): string {
  const windowSize = Math.max(SAFE_SUMMARY_MIN_WINDOW, maxLength * 4);
  if (rawText.length <= windowSize) return rawText;

  let cut = windowSize;
  const lowest = Math.max(maxLength, windowSize - SAFE_SUMMARY_BOUNDARY_LOOKBACK);
  for (let i = windowSize - 1; i >= lowest; i -= 1) {
    const code = rawText.charCodeAt(i);
    // whitespace " & ' , ; { }
    if (
      code <= 0x20 ||
      code === 0x22 ||
      code === 0x26 ||
      code === 0x27 ||
      code === 0x2c ||
      code === 0x3b ||
      code === 0x7b ||
      code === 0x7d
    ) {
      cut = i;
      break;
    }
  }
  let bounded = rawText.slice(0, cut);

  // A configured secret may contain delimiters; drop any proper prefix of one left at the cut.
  for (const secret of secretValues) {
    if (secret.trim().length < 4) continue;
    const maxPrefix = Math.min(secret.length - 1, bounded.length);
    for (let len = maxPrefix; len >= 4; len -= 1) {
      if (
        bounded.endsWith(secret.slice(0, len)) &&
        rawText.startsWith(secret, bounded.length - len)
      ) {
        bounded = bounded.slice(0, bounded.length - len);
        break;
      }
    }
  }
  return bounded;
}

export function formatSafeSummary(
  rawText: string,
  redact: boolean,
  secretValues: ReadonlyArray<string> = [],
  maxLength = 220,
): string {
  const bounded = boundSummaryWindow(rawText, maxLength, secretValues);
  let out = sanitizeDisplayText(bounded);
  if (redact) {
    out = maskSecretValues(redactSensitiveText(out), secretValues);
  }
  if (out.length > maxLength || bounded.length < rawText.length) {
    return `${out.slice(0, maxLength)}...`;
  }
  return out;
}

export function looksLikeLiteralSecret(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(trimmed)) {
    return false;
  }
  return (
    /^(?:Bearer|Basic)\s+\S{8,}/i.test(trimmed) ||
    new RegExp(RAW_JWT_REGEX.source).test(trimmed) ||
    new RegExp(KNOWN_TOKEN_PREFIX_REGEX.source).test(trimmed)
  );
}
