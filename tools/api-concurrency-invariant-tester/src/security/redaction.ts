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

// Anchored on the literal "://" so a long run of scheme-like characters cannot trigger
// quadratic backtracking (the previous pattern rescanned the run from every start offset).
const URL_USERINFO_REGEX = /(:\/\/)[^@/\s"']{1,512}@/g;

/** Upper bound of text handed to the pattern-based redactor. */
export const MAX_REDACTION_INPUT_CHARS = 16384;
const MIN_MASKABLE_SECRET_LENGTH = 4;
const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:access_token|refresh_token|id_token|api_key|apikey|x-api-key|x-auth-token|client_secret|auth_token|session_id|token|secret|password|passwd|auth|key|signature|sig|x-amz-signature|x-amz-security-token)=)[^&\s#"']*/gi;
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
  /\b((?:api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token)\s*[:=]\s*)([^\s,;}"'&]+)/gi;
const RAW_JWT_REGEX =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g;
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
  return sanitizeText(input)
    .replace(/\r?\n/g, ' ')
    .replace(/\t/g, ' ')
    .replace(/ {2,}/g, ' ')
    .trim();
}

export function redactSensitiveText(rawInput: string): string {
  let out =
    rawInput.length > MAX_REDACTION_INPUT_CHARS
      ? rawInput.slice(0, MAX_REDACTION_INPUT_CHARS)
      : rawInput;
  out = out.replace(URL_USERINFO_REGEX, '$1[REDACTED]@');
  out = out.replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]');
  out = out.replace(BEARER_OR_BASIC_REGEX, '$1 [REDACTED]');
  out = out.replace(DOUBLE_QUOTED_SECRET_REGEX, '$1"[REDACTED]"');
  out = out.replace(SINGLE_QUOTED_SECRET_REGEX, "$1'[REDACTED]'");
  out = out.replace(UNQUOTED_SECRET_REGEX, '$1[REDACTED]');
  out = out.replace(RAW_JWT_REGEX, '[REDACTED_JWT]');
  out = out.replace(KNOWN_TOKEN_PREFIX_REGEX, '[REDACTED_TOKEN]');
  return out;
}

function secretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  const jsonEscaped = JSON.stringify(secret).slice(1, -1);
  variants.add(jsonEscaped);
  try {
    const uri = encodeURIComponent(secret);
    variants.add(uri);
    variants.add(uri.replace(/%20/g, '+'));
  } catch {
    // Lone surrogates cannot be URI-encoded; the raw form is still masked.
  }
  const b64 = Buffer.from(secret, 'utf8').toString('base64');
  variants.add(b64);
  variants.add(b64.replace(/=+$/, ''));
  variants.add(b64.replace(/=+$/, '').replaceAll('+', '-').replaceAll('/', '_'));
  return Array.from(variants).filter((v) => v.trim().length >= MIN_MASKABLE_SECRET_LENGTH);
}

/**
 * Replaces every occurrence of the given secret values, including their JSON-escaped,
 * URL-encoded, form-encoded and base64 forms. Values shorter than 4 characters are not
 * masked because they would match unrelated text.
 */
export function maskSecretValues(input: string, secrets: ReadonlyArray<string>): string {
  let out = input;
  const all = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.trim().length < MIN_MASKABLE_SECRET_LENGTH) {
      continue;
    }
    for (const variant of secretVariants(secret)) {
      all.add(variant);
    }
  }
  const ordered = Array.from(all).sort((a, b) => b.length - a.length);
  for (const secret of ordered) {
    if (out.includes(secret)) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
}

function boundRedactionInput(text: string): string {
  if (text.length <= MAX_REDACTION_INPUT_CHARS) {
    return text;
  }
  // Drop the trailing partial token so a credential cut in half by the bound can never
  // survive pattern redaction.
  let cut = MAX_REDACTION_INPUT_CHARS;
  const floor = Math.max(0, cut - 1024);
  while (cut > floor && !/\s/.test(text[cut - 1] ?? ' ')) {
    cut -= 1;
  }
  return text.slice(0, cut);
}

export function formatSafeSummary(
  rawText: string,
  redact: boolean,
  secretValues: ReadonlyArray<string> = [],
  maxLength = 220,
): string {
  // Known secret values are masked on the full text (linear), then the text is bounded
  // before any regular expression runs, so response-controlled input cannot stall the CLI.
  const masked = redact ? maskSecretValues(rawText, secretValues) : rawText;
  let out = sanitizeDisplayText(boundRedactionInput(masked));
  if (redact) {
    out = maskSecretValues(redactSensitiveText(out), secretValues);
  }
  if (out.length > maxLength) {
    return `${out.slice(0, maxLength)}...`;
  }
  return out;
}

const MAX_REDACTED_STRING_CHARS = 2048;

/**
 * Deep-copies a value extracted from a response for inclusion in a report: every string is
 * masked for known secrets (and their encoded forms) and recognisable credential patterns.
 * Types and structure are preserved.
 */
export function redactStructuredValue(
  value: unknown,
  secretValues: ReadonlyArray<string>,
  depth = 0,
): unknown {
  if (typeof value === 'string') {
    const masked = maskSecretValues(value, secretValues);
    const bounded =
      masked.length > MAX_REDACTED_STRING_CHARS
        ? `${masked.slice(0, MAX_REDACTED_STRING_CHARS)}...`
        : masked;
    return maskSecretValues(redactSensitiveText(bounded), secretValues);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (depth >= 12) {
    return '[TRUNCATED]';
  }
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => redactStructuredValue(item, secretValues, depth + 1));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[maskSecretValues(k, secretValues)] = SENSITIVE_KEY_NAME.test(k)
      ? '[REDACTED]'
      : redactStructuredValue(v, secretValues, depth + 1);
  }
  return out;
}

const SENSITIVE_KEY_NAME =
  /(?:pass(?:word|wd)?|secret|token|api[-_]?key|authorization|credential|cookie|session[-_]?id|private[-_]?key|signature)/i;

/**
 * Prepares `extract`-ed values for a report. A value stored under a credential-like name
 * (token, secret, password, ...) is replaced entirely: an opaque token cannot be recognised
 * by its shape. Everything else is masked for known secrets and credential patterns.
 */
export function redactExtractedValues(
  extracted: Record<string, unknown>,
  secretValues: ReadonlyArray<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(extracted)) {
    out[key] = SENSITIVE_KEY_NAME.test(key)
      ? '[REDACTED]'
      : redactStructuredValue(value, secretValues);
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
