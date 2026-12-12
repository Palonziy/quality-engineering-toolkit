const MAX_ERROR_SUMMARY_LENGTH = 300;

/**
 * Hard cap (UTF-16 code units) applied to raw untrusted text before any sanitising or
 * pattern matching. Summaries keep 300 characters, so nothing beyond this is ever displayed.
 */
export const MAX_RAW_TEXT_LENGTH = 16_384;

/** Size of the already-sanitised window that redaction patterns are applied to. */
const REDACTION_WINDOW_LENGTH = 2_048;

// Every pattern below is written to run in linear time:
//  - no alternation whose branches can match the same text (no nested ambiguity),
//  - every start anchor is either a literal or a bounded quantifier,
//  - value quantifiers are bounded so a failing match costs a constant amount of work.

const URL_USERINFO_REGEX =
  /\b([a-z][a-z0-9+.-]{0,31}:\/\/)([^:@/\s"']{1,256}(?::[^@/\s"']{0,256})?)@/gi;

const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|id_token|refresh_token|auth_token|private_token|api_key|apikey|access_key|client_secret|token|secret|password|passwd|pwd|auth|signature|sig|x-amz-signature|x-amz-security-token|x-amz-credential|sas|code|session|sessionid|jwt)=)([^&#\s"')\]>]{1,4096})/gi;

const SENSITIVE_HEADER_REGEX =
  /\b((?:proxy-)?authorization|(?:set-)?cookie|x-auth-token|x-csrf-token)(["']?\s{0,4}[:=]\s{0,4}["']?)((?:(?:Bearer|Basic|Token|Digest|Negotiate)\s{1,4})?[^\s"',;]{1,4096}(?:;\s?[^\s"',;]{1,4096}){0,64})/gi;

const AUTH_SCHEME_REGEX = /\b(Bearer|Basic|Token)(\s{1,8})([A-Za-z0-9_\-.~+/]{1,4096}={0,8})/gi;

// A key is any identifier containing a sensitive word, e.g. DB_PASSWORD, AWS_SECRET_ACCESS_KEY,
// MY_API_KEY, GITHUB_TOKEN, x-api-key, client_secret, "token". A suffix is only accepted after a
// separator so plain words such as "tokens" or "secretary" are not treated as keys.
const SECRET_KEY_PATTERN =
  '(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?)(?:[-_][A-Za-z0-9_-]{0,40})?';

const QUOTED_SECRET_REGEX = new RegExp(
  `(${SECRET_KEY_PATTERN}["']?\\s{0,8}[:=]\\s{0,8})(?:"(?:[^"\\\\]|\\\\.){1,2048}"|'(?:[^'\\\\]|\\\\.){1,2048}')`,
  'gi',
);

const UNQUOTED_SECRET_REGEX = new RegExp(
  `(${SECRET_KEY_PATTERN}["']?\\s{0,8}[:=]\\s{0,8})(?!\\[REDACTED)([^\\s"',;)&\\]}]{1,4096})`,
  'gi',
);

const PRIVATE_KEY_BLOCK_REGEX =
  /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[^-]{0,8192}(?:-----END [A-Z ]{0,40}PRIVATE KEY-----)?/g;

// The lookbehind makes a token start only at the beginning of a run of token characters, so a
// long run is scanned once instead of once per embedded prefix.
const RAW_JWT_REGEX =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g;

const KNOWN_TOKEN_PREFIX_REGEX =
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|AIza[A-Za-z0-9_-]{35,}|(?:AKIA|ASIA)[0-9A-Z]{16})/g;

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
 * Removes ANSI/CSI/OSC/DCS/APC escape sequences and C0/C1 control characters
 * (preserving standard tabs and newlines) so untrusted strings cannot inject
 * terminal escape codes.
 */
export function sanitizeText(input: string): string {
  const parts: string[] = [];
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
      // OSC (]), DCS (P), SOS (X), PM (^), APC (_)
      if (next === ']' || next === 'P' || next === 'X' || next === '^' || next === '_') {
        i = consumeEscapedStringTerminator(input, i + 2);
        continue;
      }
      i += 2;
      continue;
    }

    // 8-bit C1 CSI (0x9b)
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

    // 8-bit C1 DCS/OSC/PM/APC/SOS
    if (code === 0x90 || code === 0x98 || code === 0x9d || code === 0x9e || code === 0x9f) {
      i = consumeEscapedStringTerminator(input, i + 1);
      continue;
    }

    // Strip C0 control chars (except \n=10, \t=9), DEL (127), and remaining C1 controls (0x80..0x9f)
    if (
      (code < 0x20 && code !== 0x0a && code !== 0x09) ||
      code === 0x7f ||
      (code >= 0x80 && code <= 0x9f)
    ) {
      i += 1;
      continue;
    }

    parts.push(input[i] ?? '');
    i += 1;
  }

  return parts.join('');
}

/**
 * Strips control sequences and collapses text to a safe single line for display identifiers
 * (titles, file paths, project names, tags, and warning messages).
 */
export function sanitizeDisplayText(input: string): string {
  return sanitizeText(input).replace(/\s+/g, ' ').trim();
}

/**
 * Cuts a string to at most `maxLength` UTF-16 code units without leaving half of a
 * surrogate pair at the end.
 */
export function truncateCodeUnits(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  let end = Math.max(0, maxLength);
  const lastUnit = value.charCodeAt(end - 1);
  if (end > 0 && lastUnit >= 0xd800 && lastUnit <= 0xdbff) {
    end -= 1;
  }
  return value.slice(0, end);
}

function looksLikeCredential(token: string): boolean {
  if (token.length >= 16) {
    return true;
  }
  if (token.length < 8) {
    return false;
  }
  if (/\d/.test(token)) {
    return true;
  }
  return /[a-z]/.test(token) && /[A-Z]/.test(token.slice(1));
}

/**
 * Applies conservative, best-effort redaction of common credential patterns
 * (Authorization/Cookie headers, sensitive URL query params, embedded URL credentials
 * across protocols, JSON/quoted/unquoted key-value secrets, private key blocks, JWTs, and
 * common token prefixes).
 *
 * All patterns run in linear time. This does not guarantee detection of every secret format.
 */
export function redactSensitiveText(input: string): string {
  return input
    .replace(PRIVATE_KEY_BLOCK_REGEX, '[REDACTED_PRIVATE_KEY]')
    .replace(URL_USERINFO_REGEX, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(SENSITIVE_HEADER_REGEX, '$1$2[REDACTED]')
    .replace(AUTH_SCHEME_REGEX, (match: string, scheme: string, _gap: string, token: string) =>
      looksLikeCredential(token) ? `${scheme} [REDACTED]` : match,
    )
    .replace(QUOTED_SECRET_REGEX, (match: string, prefix: string) => {
      const quote = match.charAt(prefix.length);
      return `${prefix}${quote}[REDACTED]${quote}`;
    })
    .replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]')
    .replace(RAW_JWT_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
}

/**
 * Sanitises and collapses untrusted text to one bounded line, then optionally redacts it.
 * Input length is capped before any pattern matching, and a window cut in the middle of a
 * token drops that token so a partially matched secret cannot survive.
 */
function sanitizeBoundedLine(rawText: string, redact: boolean): string {
  const bounded = truncateCodeUnits(rawText, MAX_RAW_TEXT_LENGTH);
  const singleLine = sanitizeText(bounded).replace(/\s+/g, ' ').trim();
  if (!redact) {
    return singleLine;
  }
  if (singleLine.length <= REDACTION_WINDOW_LENGTH) {
    return redactSensitiveText(singleLine);
  }
  const window = truncateCodeUnits(singleLine, REDACTION_WINDOW_LENGTH);
  const redacted = redactSensitiveText(window);
  const lastSpace = redacted.lastIndexOf(' ');
  return lastSpace > 0 ? redacted.slice(0, lastSpace) : redacted;
}

/**
 * Sanitizes, optionally redacts, collapses whitespace, and truncates an error message
 * for safe, concise reporting.
 */
export function formatErrorSummary(rawMessage: string, redact: boolean): string {
  const line = sanitizeBoundedLine(rawMessage, redact);
  if (line.length <= MAX_ERROR_SUMMARY_LENGTH) {
    return line;
  }
  return `${truncateCodeUnits(line, MAX_ERROR_SUMMARY_LENGTH - 3)}...`;
}

/**
 * Sanitizes free-form descriptive text (for example annotation descriptions) to a single
 * bounded line and optionally redacts credentials. Unlike error summaries it is not shortened
 * to 300 characters.
 */
export function formatDescriptiveText(rawText: string, redact: boolean): string {
  return sanitizeBoundedLine(rawText, redact);
}
