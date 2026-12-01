const MAX_ERROR_SUMMARY_LENGTH = 300;

const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|id_token|refresh_token|auth_token|api_key|apikey|token|secret|password|passwd|auth|signature|sig|x-amz-signature|x-amz-security-token|sas|code)=)([^&#\s"')\]>]+)/gi;

const URL_USERINFO_REGEX = /\b([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^:@/\s"']+(?::[^@/\s"']*)?)@/gi;

const BEARER_OR_BASIC_REGEX = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*/gi;

const QUOTED_SECRET_REGEX =
  /((?:["'])?(?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)(?:["'])?\s*[:=]\s*)(["'])(?:\\.|(?!\2).)+\2/gi;

const UNQUOTED_SECRET_REGEX =
  /\b((?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)\s*[:=]\s*)(?!\[REDACTED(?:_[A-Z]+)?\])([^\s"',;)&\]}]+)/gi;

const RAW_JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const KNOWN_TOKEN_PREFIX_REGEX =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b/g;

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

    result += input[i] ?? '';
    i += 1;
  }

  return result;
}

/**
 * Strips control sequences and collapses text to a safe single line for display identifiers
 * (titles, file paths, project names, tags, and warning messages).
 */
export function sanitizeDisplayText(input: string): string {
  return sanitizeText(input).replace(/\s+/g, ' ').trim();
}

/**
 * Applies conservative, best-effort redaction of common credential patterns
 * (Authorization headers, sensitive URL query params, embedded URL credentials
 * across protocols, JSON/quoted/unquoted key-value secrets, JWTs, and common token prefixes).
 *
 * This does not guarantee detection of every secret format.
 */
export function redactSensitiveText(input: string): string {
  return input
    .replace(URL_USERINFO_REGEX, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(BEARER_OR_BASIC_REGEX, '$1 [REDACTED]')
    .replace(QUOTED_SECRET_REGEX, '$1$2[REDACTED]$2')
    .replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]')
    .replace(RAW_JWT_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
}

/**
 * Sanitizes, optionally redacts, collapses whitespace, and truncates an error message
 * for safe, concise reporting.
 */
export function formatErrorSummary(rawMessage: string, redact: boolean): string {
  const sanitized = sanitizeText(rawMessage);
  const redacted = redact ? redactSensitiveText(sanitized) : sanitized;
  const singleLine = redacted.replace(/\s+/g, ' ').trim();
  if (singleLine.length <= MAX_ERROR_SUMMARY_LENGTH) {
    return singleLine;
  }
  return `${singleLine.slice(0, MAX_ERROR_SUMMARY_LENGTH - 3)}...`;
}
