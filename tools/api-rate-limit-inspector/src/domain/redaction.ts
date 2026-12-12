const MAX_TEXT_SUMMARY_LENGTH = 300;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-secret-key',
  'x-amz-security-token',
  'x-csrf-token',
]);

/**
 * Upper bound on the amount of untrusted text handed to the redaction regexes. Everything past
 * the bound is dropped (never emitted unredacted) and replaced by a truncation marker, so the
 * cost of redaction is bounded per value regardless of the input.
 */
export const MAX_REDACTION_INPUT_LENGTH = 8192;
export const MAX_HEADER_VALUE_LENGTH = 4096;
export const MAX_LABEL_LENGTH = 512;
const TRUNCATION_MARKER = '…[truncated]';

const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|id_token|refresh_token|auth_token|api_key|apikey|token|secret|password|passwd|auth|signature|sig|x-amz-signature|x-amz-security-token|sas|code|key)=)([^&#\s"')\]>]+)/gi;

// Anchored on the literal "://" (not on a scheme scan) so that long alphanumeric runs cannot
// trigger a rescan from every word boundary. The userinfo part is length-bounded.
const URL_USERINFO_REGEX = /(:\/\/)[^@/\s"'?#]{1,512}@/g;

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
  /\b((?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)\s*[:=]\s*)(?!\[REDACTED(?:_[A-Z]+)?\])([^\s"',;)&\]}]+)/gi;

// The look-behind covers every character of the token alphabet, so a candidate can only start
// at the beginning of a run: one linear attempt per run instead of one per word boundary.
const RAW_JWT_REGEX =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;

const KNOWN_TOKEN_PREFIX_REGEX =
  /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|PMAK-[A-Za-z0-9-]{20,})/g;

// Telegram-style bot tokens: <numeric bot id>:<35+ char secret>, commonly embedded in URL paths.
const BOT_TOKEN_REGEX = /(?<!\d)\d{6,12}:[A-Za-z0-9_-]{30,}/g;

function consumeEscapedStringTerminator(input: string, startIndex: number): number {
  let i = startIndex;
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

/**
 * Unicode bidirectional controls, zero-width characters and other invisible format characters
 * that can visually reorder or hide text in terminals, Markdown and HTML.
 */
function isInvisibleFormattingChar(code: number): boolean {
  return (
    code === 0x00ad ||
    code === 0x061c ||
    code === 0x180e ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x2028 && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x2069) ||
    code === 0xfeff
  );
}

/** Truncates over-long untrusted text; the dropped tail is replaced by a visible marker. */
export function boundText(input: string, maxLength: number): string {
  if (input.length <= maxLength) {
    return input;
  }
  return `${input.slice(0, maxLength)}${TRUNCATION_MARKER}`;
}

/**
 * Strips ANSI CSI, OSC, DCS, APC, SOS, PM escape sequences, C0/C1 control characters
 * (preserving standard newline and tab) and invisible Unicode format characters (bidi
 * overrides/isolates, zero-width characters, BOM) to protect terminal and Markdown rendering.
 */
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
          if (c >= 0x40 && c <= 0x7e) {
            break;
          }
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
        if (c >= 0x40 && c <= 0x7e) {
          break;
        }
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
      (code >= 0x80 && code <= 0x9f) ||
      isInvisibleFormattingChar(code)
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

/**
 * Conservative best-effort redaction of common credential patterns in untrusted report text.
 * Automated redaction is not guaranteed to capture every secret format.
 */
export function redactSensitiveText(rawInput: string): string {
  const input = boundText(rawInput, MAX_REDACTION_INPUT_LENGTH);
  return input
    .replace(URL_USERINFO_REGEX, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(BEARER_OR_BASIC_REGEX, '$1 [REDACTED]')
    .replace(DOUBLE_QUOTED_SECRET_REGEX, '$1"[REDACTED]"')
    .replace(SINGLE_QUOTED_SECRET_REGEX, "$1'[REDACTED]'")
    .replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]')
    .replace(RAW_JWT_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]')
    .replace(BOT_TOKEN_REGEX, '[REDACTED_TOKEN]');
}

/**
 * Sanitizes a short untrusted label (request, folder, collection, environment or file name) for
 * display: bounded length, control/escape/invisible characters removed, whitespace collapsed
 * and, when redaction is enabled, credential patterns masked.
 */
export function sanitizeLabel(rawInput: string, redact = true): string {
  const clean = sanitizeDisplayText(boundText(rawInput, MAX_LABEL_LENGTH * 4));
  const bounded = boundText(clean, MAX_LABEL_LENGTH);
  return redact ? redactSensitiveText(bounded) : bounded;
}

export function isSensitiveHeaderName(lowerHeaderName: string): boolean {
  return SENSITIVE_HEADER_NAMES.has(lowerHeaderName.trim().toLowerCase());
}

export function sanitizeHeaderValue(
  lowerHeaderName: string,
  rawValue: string,
  redact: boolean,
): string {
  if (redact && isSensitiveHeaderName(lowerHeaderName)) {
    return '[REDACTED]';
  }
  const clean = boundText(
    sanitizeDisplayText(boundText(rawValue, MAX_HEADER_VALUE_LENGTH * 4)),
    MAX_HEADER_VALUE_LENGTH,
  );
  if (!redact) {
    return clean;
  }
  return redactSensitiveText(clean);
}

export function formatSafeErrorSummary(rawMessage: string, redact: boolean): string {
  const sanitized = sanitizeText(boundText(rawMessage, MAX_REDACTION_INPUT_LENGTH));
  const redacted = redact ? redactSensitiveText(sanitized) : sanitized;
  const singleLine = redacted.replace(/\s+/g, ' ').trim();
  if (singleLine.length <= MAX_TEXT_SUMMARY_LENGTH) {
    return singleLine;
  }
  return `${singleLine.slice(0, MAX_TEXT_SUMMARY_LENGTH - 3)}...`;
}
