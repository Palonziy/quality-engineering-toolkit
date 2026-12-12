import { getHeaderValues, hasHeader } from '../domain/header-map.js';
import type {
  CustomHeaderRule,
  ParsedRateLimitMetadata,
  ParsedRetryAfter,
  ProviderProfileId,
} from '../domain/types.js';

const MAX_REASONABLE_RETRY_AFTER_SEC = 86_400; // 24 hours
/** Waits beyond one year are not a usable back-off: such values are reported as invalid. */
export const MAX_VALID_RETRY_AFTER_SEC = 366 * 86_400;
const EPOCH_SECONDS_MIN = 1_000_000_000; // ~2001-09-09
const EPOCH_MS_MIN = 1_000_000_000_000; // ~2001-09-09 in ms
const MAX_RAW_DISPLAY_LENGTH = 96;
const MAX_FIELD_LENGTH = 2048;
const MAX_LIST_MEMBERS = 16;
const MAX_POLICY_NAME_LENGTH = 64;
const CONFLICT_TOLERANCE_SEC = 30;

function firstHeader(headers: Record<string, string[]>, key: string): string | undefined {
  const vals = getHeaderValues(headers, key);
  return vals && vals.length > 0 ? vals[0] : undefined;
}

function describeRaw(raw: string): string {
  return raw.length > MAX_RAW_DISPLAY_LENGTH ? `${raw.slice(0, MAX_RAW_DISPLAY_LENGTH)}…` : raw;
}

function parseFiniteNumber(raw: string | undefined, allowNegative = false): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 32 || !/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return undefined;
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num)) {
    return undefined;
  }
  if (!allowNegative && num < 0) {
    return undefined;
  }
  return num;
}

/**
 * Parses Go/OpenAI-style relative durations like "120ms", "1s", "6m0s", "1h2m3s".
 */
export function parseDurationStringToSeconds(raw: string): number | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 64) {
    return null;
  }
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const val = Number(trimmed);
    return Number.isFinite(val) ? val : null;
  }
  const tokenRegex = /(\d+(?:\.\d+)?)(ms|s|m|h|d)/g;
  let totalSec = 0;
  let matchedLen = 0;
  let match: RegExpExecArray | null;
  while ((match = tokenRegex.exec(trimmed)) !== null) {
    const num = Number(match[1]);
    const unit = match[2];
    if (!Number.isFinite(num)) {
      return null;
    }
    matchedLen += match[0].length;
    switch (unit) {
      case 'ms':
        totalSec += num / 1000;
        break;
      case 's':
        totalSec += num;
        break;
      case 'm':
        totalSec += num * 60;
        break;
      case 'h':
        totalSec += num * 3600;
        break;
      case 'd':
        totalSec += num * 86400;
        break;
    }
  }
  if (matchedLen !== trimmed.length || matchedLen === 0) {
    return null;
  }
  return Math.round(totalSec * 1000) / 1000;
}

const MONTH_NAMES = [
  'jan',
  'feb',
  'mar',
  'apr',
  'may',
  'jun',
  'jul',
  'aug',
  'sep',
  'oct',
  'nov',
  'dec',
];
// RFC 9110 section 5.6.7: IMF-fixdate, obsolete RFC 850 format and ANSI C asctime() format.
const IMF_FIXDATE_REGEX =
  /^(?:mon|tue|wed|thu|fri|sat|sun), (\d{2}) ([a-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) gmt$/;
const RFC850_DATE_REGEX =
  /^(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday), (\d{2})-([a-z]{3})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) gmt$/;
const ASCTIME_DATE_REGEX =
  /^(?:mon|tue|wed|thu|fri|sat|sun) ([a-z]{3}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/;

function buildUtcTimestamp(
  year: number,
  monthName: string,
  day: number,
  hour: number,
  minute: number,
  second: number,
): number | null {
  const monthIdx = MONTH_NAMES.indexOf(monthName);
  if (
    monthIdx < 0 ||
    year < 1970 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 60 // leap second
  ) {
    return null;
  }
  const ms = Date.UTC(year, monthIdx, day, hour, minute, Math.min(second, 59));
  if (!Number.isFinite(ms) || new Date(ms).getUTCDate() !== day) {
    return null; // e.g. "30 Feb"
  }
  return ms;
}

/**
 * Strict RFC 9110 HTTP-date parser. Accepts exactly the three HTTP-date forms and always
 * interprets them as UTC (the asctime form carries no zone and is UTC by definition), so the
 * result never depends on the machine time zone and free text is never mistaken for a date.
 * Returns epoch milliseconds, or null when the value is not an HTTP-date.
 */
export function parseHttpDate(raw: string): number | null {
  const text = raw.trim().toLowerCase();
  if (text.length < 20 || text.length > 40) {
    return null;
  }
  const imf = IMF_FIXDATE_REGEX.exec(text);
  if (imf) {
    return buildUtcTimestamp(
      Number(imf[3]),
      imf[2] ?? '',
      Number(imf[1]),
      Number(imf[4]),
      Number(imf[5]),
      Number(imf[6]),
    );
  }
  const rfc850 = RFC850_DATE_REGEX.exec(text);
  if (rfc850) {
    const twoDigitYear = Number(rfc850[3]);
    return buildUtcTimestamp(
      twoDigitYear >= 70 ? 1900 + twoDigitYear : 2000 + twoDigitYear,
      rfc850[2] ?? '',
      Number(rfc850[1]),
      Number(rfc850[4]),
      Number(rfc850[5]),
      Number(rfc850[6]),
    );
  }
  const asctime = ASCTIME_DATE_REGEX.exec(text);
  if (asctime) {
    return buildUtcTimestamp(
      Number(asctime[6]),
      asctime[1] ?? '',
      Number(asctime[2]),
      Number(asctime[3]),
      Number(asctime[4]),
      Number(asctime[5]),
    );
  }
  return null;
}

interface RetryAfterResult {
  retryAfter: ParsedRetryAfter;
  duplicateConflict: boolean;
  conflictDetail?: string;
}

/**
 * Flattens repeated Retry-After header lines and comma-joined duplicates ("120, 120") into
 * individual values. HTTP-dates legitimately contain a comma and are never split.
 */
function expandRetryAfterValues(rawValues: string[]): string[] {
  const expanded: string[] = [];
  for (const value of rawValues.slice(0, MAX_LIST_MEMBERS)) {
    const trimmed = value.trim().slice(0, 256);
    if (!trimmed) {
      continue;
    }
    if (trimmed.includes(',') && parseHttpDate(trimmed) === null) {
      const members = trimmed
        .split(',')
        .map((m) => m.trim())
        .filter((m) => m.length > 0);
      if (members.length > 0 && members.every((m) => /^\d+(?:\.\d+)?$/.test(m))) {
        expanded.push(...members.slice(0, MAX_LIST_MEMBERS));
        continue;
      }
    }
    expanded.push(trimmed);
  }
  return expanded;
}

export function parseRetryAfterHeader(
  rawValues: string[] | undefined,
  referenceEpochMs: number | null,
  serverDateEpochMs: number | null = null,
): RetryAfterResult {
  if (!rawValues || rawValues.length === 0) {
    return {
      retryAfter: { present: false, valid: false, waitSeconds: null },
      duplicateConflict: false,
    };
  }

  const values = expandRetryAfterValues(rawValues);
  if (values.length === 0) {
    return {
      retryAfter: {
        present: true,
        valid: false,
        raw: '',
        waitSeconds: null,
        warning: 'Empty Retry-After header',
      },
      duplicateConflict: false,
    };
  }

  const rawFull = values[0] ?? '';
  const raw = describeRaw(rawFull);
  const distinct = Array.from(new Set(values));
  const duplicateConflict = distinct.length > 1;
  const conflictDetail = duplicateConflict
    ? `Multiple conflicting Retry-After values observed: ${distinct
        .slice(0, 5)
        .map((v) => describeRaw(v))
        .join(' | ')}`
    : undefined;
  const wrap = (retryAfter: ParsedRetryAfter): RetryAfterResult => ({
    retryAfter,
    duplicateConflict,
    ...(conflictDetail !== undefined ? { conflictDetail } : {}),
  });

  const isInteger = /^\d+$/.test(rawFull);
  if (isInteger || /^\d+\.\d+$/.test(rawFull)) {
    const kind = isInteger ? 'delta_seconds' : 'delta_seconds_float';
    const waitSeconds = rawFull.length <= 32 ? Number(rawFull) : Number.POSITIVE_INFINITY;
    if (!Number.isFinite(waitSeconds) || waitSeconds > MAX_VALID_RETRY_AFTER_SEC) {
      return wrap({
        present: true,
        valid: false,
        raw,
        kind,
        waitSeconds: null,
        unreasonableWait: true,
        warning: `Retry-After value "${raw}" exceeds one year and was ignored as implausible.`,
      });
    }
    const unreasonableWait = waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC;
    const warning = unreasonableWait
      ? `Retry-After (${String(waitSeconds)}s) exceeds 24 hours.`
      : isInteger
        ? undefined
        : 'Non-integer Retry-After value (provider variation outside strict RFC 9110 integer).';
    return wrap({
      present: true,
      valid: true,
      raw,
      kind,
      waitSeconds,
      unreasonableWait,
      ...(warning !== undefined ? { warning } : {}),
    });
  }

  // HTTP-date (e.g. "Wed, 02 Dec 2026 12:05:00 GMT"), always evaluated in UTC.
  const parsedDateMs = parseHttpDate(rawFull);
  if (parsedDateMs !== null) {
    // Prefer response Date header (same server clock as Retry-After) over client runner timestamps.
    const effectiveRefMs = serverDateEpochMs ?? referenceEpochMs;
    const usingServerDate = serverDateEpochMs !== null;

    if (effectiveRefMs === null) {
      return wrap({
        present: true,
        valid: true,
        raw,
        kind: 'http_date',
        waitSeconds: null,
        targetEpochMs: parsedDateMs,
        warning:
          'HTTP-date Retry-After found, but execution lacks a Date header or reference timestamp to derive exact wait seconds reliably.',
      });
    }

    const diffSec = Math.ceil((parsedDateMs - effectiveRefMs) / 1000);
    const pastHttpDate = diffSec <= 0;
    const waitSeconds = pastHttpDate ? 0 : diffSec;
    if (waitSeconds > MAX_VALID_RETRY_AFTER_SEC) {
      return wrap({
        present: true,
        valid: false,
        raw,
        kind: 'http_date',
        waitSeconds: null,
        targetEpochMs: parsedDateMs,
        unreasonableWait: true,
        warning: `HTTP-date Retry-After "${raw}" is more than one year after the reference time and was ignored as implausible.`,
      });
    }
    const unreasonableWait = waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC;
    const clockDriftSec =
      usingServerDate && referenceEpochMs !== null
        ? Math.round(Math.abs(serverDateEpochMs - referenceEpochMs) / 1000)
        : 0;
    let warning: string | undefined;
    let note: string | undefined;
    if (pastHttpDate) {
      warning =
        'HTTP-date Retry-After is earlier than or equal to the reference timestamp (possible clock skew or run-boundary timestamp approximation).';
    } else if (unreasonableWait) {
      warning = `HTTP-date Retry-After implies ${String(waitSeconds)}s delay (> 24 hours).`;
    } else if (usingServerDate) {
      if (clockDriftSec > CONFLICT_TOLERANCE_SEC) {
        warning = `Derived HTTP-date delta from response Date header (noted ~${String(clockDriftSec)}s offset vs runner clock).`;
      } else {
        note = 'Derived HTTP-date delta directly from response Date header.';
      }
    } else {
      warning =
        'Computed HTTP-date delta uses available run/request timestamp; verify against target host clock skew.';
    }

    return wrap({
      present: true,
      valid: true,
      raw,
      kind: 'http_date',
      waitSeconds,
      targetEpochMs: parsedDateMs,
      pastHttpDate,
      unreasonableWait,
      ...(warning !== undefined ? { warning } : {}),
      ...(note !== undefined ? { note } : {}),
    });
  }

  return wrap({
    present: true,
    valid: false,
    raw,
    waitSeconds: null,
    warning: `Invalid Retry-After header value "${raw}" (expected delta-seconds or an RFC 9110 HTTP-date).`,
  });
}

/** Response "Date" header as epoch ms (strict HTTP-date, UTC), or null. */
export function parseServerDateHeaderMs(headers: Record<string, string[]>): number | null {
  const rawDate = firstHeader(headers, 'date');
  if (!rawDate) {
    return null;
  }
  return parseHttpDate(rawDate);
}

export function resolveRetryAfter(
  headers: Record<string, string[]>,
  referenceEpochMs: number | null,
  customHeaderRules?: CustomHeaderRule[],
): RetryAfterResult {
  const serverDateEpochMs = parseServerDateHeaderMs(headers);
  const standard = parseRetryAfterHeader(
    getHeaderValues(headers, 'retry-after'),
    referenceEpochMs,
    serverDateEpochMs,
  );
  if (standard.retryAfter.present || !customHeaderRules) {
    return standard;
  }

  for (const rule of customHeaderRules) {
    if (rule.role !== 'retry_after') {
      continue;
    }
    const lower = rule.header.trim().toLowerCase();
    const rawValues = getHeaderValues(headers, lower);
    const trimmedValues = rawValues?.map((v) => v.trim()).filter((v) => v.length > 0) ?? [];
    if (trimmedValues.length === 0) {
      continue;
    }
    const rawFull = trimmedValues[0] ?? '';
    const raw = describeRaw(rawFull);
    if (rule.resetUnit === 'ms') {
      const ms = parseFiniteNumber(rawFull);
      if (ms !== undefined && ms / 1000 <= MAX_VALID_RETRY_AFTER_SEC) {
        const waitSeconds = Math.round((ms / 1000) * 1000) / 1000;
        return {
          retryAfter: {
            present: true,
            valid: true,
            raw,
            kind: Number.isInteger(waitSeconds) ? 'delta_seconds' : 'delta_seconds_float',
            waitSeconds,
            unreasonableWait: waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC,
          },
          duplicateConflict: false,
        };
      }
    } else if (rule.resetUnit === 'duration_string') {
      const parsedSeconds = parseDurationStringToSeconds(rawFull);
      const waitSeconds =
        parsedSeconds !== null && parsedSeconds <= MAX_VALID_RETRY_AFTER_SEC ? parsedSeconds : null;
      return {
        retryAfter: {
          present: true,
          valid: waitSeconds !== null,
          raw,
          ...(waitSeconds !== null
            ? {
                kind: Number.isInteger(waitSeconds) ? 'delta_seconds' : 'delta_seconds_float',
                unreasonableWait: waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC,
              }
            : { warning: `Invalid duration value "${raw}" for ${rule.header}.` }),
          waitSeconds,
        },
        duplicateConflict: false,
      };
    }

    return parseRetryAfterHeader(trimmedValues, referenceEpochMs, serverDateEpochMs);
  }

  return standard;
}

// ---------------------------------------------------------------------------------------------
// Structured field values (RFC 9651 subset): lists/dictionaries of items with parameters.
// ---------------------------------------------------------------------------------------------

interface StructuredMember {
  /** Bare item text (unquoted string, token or number); the value for dictionary members. */
  item: string;
  itemQuoted: boolean;
  /** Lower-cased dictionary key for "key=value" members, otherwise null. */
  dictKey: string | null;
  params: Map<string, string>;
}

/** Splits on a separator while leaving double-quoted strings (with backslash escapes) intact. */
function splitOutsideQuotes(input: string, separator: string, maxParts: number): string[] {
  const parts: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] ?? '';
    if (inQuotes) {
      current += ch;
      if (ch === '\\' && i + 1 < input.length) {
        current += input[i + 1] ?? '';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      current += ch;
      continue;
    }
    if (ch === separator) {
      parts.push(current);
      current = '';
      if (parts.length >= maxParts) {
        return parts;
      }
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

function indexOutsideQuotes(input: string, target: string): number {
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === target) {
      return i;
    }
  }
  return -1;
}

function unquoteItem(raw: string): { text: string; quoted: boolean } {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return { text: trimmed.slice(1, -1).replace(/\\(["\\])/g, '$1'), quoted: true };
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return { text: trimmed.slice(1, -1), quoted: true };
  }
  return { text: trimmed, quoted: false };
}

/**
 * Parses every list member of every header line: quoted names may contain "," and ";",
 * members may be dictionary entries ("limit=100") and each member may carry parameters.
 */
function parseStructuredMembers(rawValues: string[]): StructuredMember[] {
  const members: StructuredMember[] = [];
  for (const rawValue of rawValues.slice(0, MAX_LIST_MEMBERS)) {
    const bounded = rawValue.slice(0, MAX_FIELD_LENGTH);
    for (const rawMember of splitOutsideQuotes(bounded, ',', MAX_LIST_MEMBERS)) {
      if (members.length >= MAX_LIST_MEMBERS) {
        return members;
      }
      const segments = splitOutsideQuotes(rawMember, ';', MAX_LIST_MEMBERS);
      const head = (segments[0] ?? '').trim();
      if (!head) {
        continue;
      }
      let dictKey: string | null = null;
      let itemText = head;
      const eqIdx = head.startsWith('"') ? -1 : indexOutsideQuotes(head, '=');
      if (eqIdx > 0) {
        dictKey = head.slice(0, eqIdx).trim().toLowerCase();
        itemText = head.slice(eqIdx + 1);
      }
      const item = unquoteItem(itemText);
      const params = new Map<string, string>();
      for (const segment of segments.slice(1)) {
        const param = segment.trim();
        if (!param) {
          continue;
        }
        const paramEq = indexOutsideQuotes(param, '=');
        if (paramEq <= 0) {
          params.set(param.toLowerCase(), '1');
        } else {
          params.set(
            param.slice(0, paramEq).trim().toLowerCase(),
            unquoteItem(param.slice(paramEq + 1)).text,
          );
        }
      }
      members.push({ item: item.text, itemQuoted: item.quoted, dictKey, params });
    }
  }
  return members;
}

function numericParam(member: StructuredMember | undefined, ...keys: string[]): number | undefined {
  if (!member) {
    return undefined;
  }
  for (const key of keys) {
    const value = parseFiniteNumber(member.params.get(key));
    if (value !== undefined) {
      return value;
    }
  }
  return undefined;
}

function boundPolicyName(name: string): string {
  return name.length > MAX_POLICY_NAME_LENGTH ? `${name.slice(0, MAX_POLICY_NAME_LENGTH)}…` : name;
}

interface IetfQuota {
  policyName?: string;
  limit?: number;
  remaining?: number;
  resetSeconds?: number;
  windowSeconds?: number;
}

interface IetfPolicy {
  name?: string;
  limit?: number;
  windowSeconds?: number;
}

/**
 * Interprets the IETF "RateLimit" / "RateLimit-Policy" pair in both published shapes:
 *  - draft-08 and later: `RateLimit: "name";r=0;t=30`, `RateLimit-Policy: "name";q=100;w=60`
 *  - draft-07: `RateLimit: limit=100, remaining=0, reset=30`, `RateLimit-Policy: 100;w=60`
 * One quota is produced per policy across all list members and header lines.
 */
function interpretIetfQuotas(rateLimitValues: string[], policyValues: string[]): IetfQuota[] {
  const rateLimitMembers = parseStructuredMembers(rateLimitValues);
  const policies: IetfPolicy[] = [];
  for (const member of parseStructuredMembers(policyValues)) {
    if (member.dictKey !== null || !member.item) {
      continue;
    }
    const bareLimit = member.itemQuoted ? undefined : parseFiniteNumber(member.item);
    const windowSeconds = numericParam(member, 'w');
    if (bareLimit !== undefined) {
      policies.push({
        limit: bareLimit,
        ...(windowSeconds !== undefined ? { windowSeconds } : {}),
      });
    } else {
      const limit = numericParam(member, 'q');
      policies.push({
        name: boundPolicyName(member.item),
        ...(limit !== undefined ? { limit } : {}),
        ...(windowSeconds !== undefined ? { windowSeconds } : {}),
      });
    }
  }

  const quotas: IetfQuota[] = [];
  const usedPolicies = new Set<number>();
  const pushQuota = (quota: IetfQuota, policyIdx: number): void => {
    const policy = policyIdx >= 0 ? policies[policyIdx] : undefined;
    if (policy) {
      usedPolicies.add(policyIdx);
      if (quota.limit === undefined && policy.limit !== undefined) {
        quota.limit = policy.limit;
      }
      if (quota.windowSeconds === undefined && policy.windowSeconds !== undefined) {
        quota.windowSeconds = policy.windowSeconds;
      }
    }
    quotas.push(quota);
  };

  // draft-07 dictionary members: limit=…, remaining=…, reset=…
  const dictionary = new Map<string, StructuredMember>();
  for (const member of rateLimitMembers) {
    if (member.dictKey !== null && !dictionary.has(member.dictKey)) {
      dictionary.set(member.dictKey, member);
    }
  }
  if (dictionary.has('limit') || dictionary.has('remaining') || dictionary.has('reset')) {
    const quota: IetfQuota = {};
    const limit = parseFiniteNumber(dictionary.get('limit')?.item);
    const remaining = parseFiniteNumber(dictionary.get('remaining')?.item);
    const resetSeconds = parseFiniteNumber(dictionary.get('reset')?.item);
    const windowSeconds = numericParam(dictionary.get('limit'), 'w');
    if (limit !== undefined) quota.limit = limit;
    if (remaining !== undefined) quota.remaining = remaining;
    if (resetSeconds !== undefined) quota.resetSeconds = resetSeconds;
    if (windowSeconds !== undefined) quota.windowSeconds = windowSeconds;
    let policyIdx = policies.findIndex((p) => p.name === undefined && p.limit === limit);
    if (policyIdx < 0) {
      policyIdx = policies.findIndex((p) => p.name === undefined);
    }
    pushQuota(quota, policyIdx);
  }

  // draft-08+ named items: "name";r=…;t=…
  const namedMembers = rateLimitMembers.filter((m) => m.dictKey === null && m.item.length > 0);
  for (const member of namedMembers) {
    const policyName = boundPolicyName(member.item);
    const quota: IetfQuota = { policyName };
    const remaining = numericParam(member, 'r', 'a');
    const resetSeconds = numericParam(member, 't');
    const windowSeconds = numericParam(member, 'w');
    if (remaining !== undefined) quota.remaining = remaining;
    if (resetSeconds !== undefined) quota.resetSeconds = resetSeconds;
    if (windowSeconds !== undefined) quota.windowSeconds = windowSeconds;
    let policyIdx = policies.findIndex((p) => p.name === policyName);
    if (policyIdx < 0 && namedMembers.length === 1 && policies.length === 1) {
      policyIdx = 0; // single quota + single policy: unambiguous even when names differ
    }
    pushQuota(quota, policyIdx);
  }

  // Policies advertised without a matching RateLimit member still describe a quota.
  policies.forEach((policy, idx) => {
    if (usedPolicies.has(idx)) {
      return;
    }
    quotas.push({
      ...(policy.name !== undefined ? { policyName: policy.name } : {}),
      ...(policy.limit !== undefined ? { limit: policy.limit } : {}),
      ...(policy.windowSeconds !== undefined ? { windowSeconds: policy.windowSeconds } : {}),
    });
  });

  return quotas.slice(0, MAX_LIST_MEMBERS);
}

/**
 * Numeric tokens of a plain numeric header across repeated lines and comma-joined duplicates,
 * ignoring item parameters ("100, 100;w=60" -> [100, 100]).
 */
function numericTokens(values: string[] | undefined): number[] {
  const tokens: number[] = [];
  for (const value of (values ?? []).slice(0, MAX_LIST_MEMBERS)) {
    for (const member of value.slice(0, MAX_FIELD_LENGTH).split(',').slice(0, MAX_LIST_MEMBERS)) {
      const num = parseFiniteNumber((member.split(';')[0] ?? '').trim());
      if (num !== undefined) {
        tokens.push(num);
      }
    }
  }
  return tokens;
}

function pickNumber(
  values: string[] | undefined,
  mode: 'first' | 'min' | 'max',
): number | undefined {
  const tokens = numericTokens(values);
  if (tokens.length === 0) {
    return undefined;
  }
  if (mode === 'min') {
    return Math.min(...tokens);
  }
  if (mode === 'max') {
    return Math.max(...tokens);
  }
  return tokens[0];
}

/** First list member of the first non-empty header line (reset values are never merged). */
function firstListToken(values: string[] | undefined): string | undefined {
  for (const value of values ?? []) {
    const token = (value.slice(0, MAX_FIELD_LENGTH).split(',')[0] ?? '').trim();
    if (token) {
      return token;
    }
  }
  return undefined;
}

function joinForDisplay(values: string[] | undefined): string | undefined {
  if (!values || values.length === 0) {
    return undefined;
  }
  return describeRaw(values.slice(0, MAX_LIST_MEMBERS).join(', '));
}

type ResetReference = NonNullable<ParsedRateLimitMetadata['resetReference']>;

interface EpochReference {
  ms: number | null;
  kind: ResetReference;
}

function disambiguateResetValue(
  rawReset: string,
  epochReference: EpochReference,
  forcedUnit?: CustomHeaderRule['resetUnit'],
): {
  resetKind: ParsedRateLimitMetadata['resetKind'];
  resetSecondsEstimate: number | null;
  resetReference?: ResetReference;
} {
  if (forcedUnit === 'duration_string') {
    return {
      resetKind: 'duration_string',
      resetSecondsEstimate: parseDurationStringToSeconds(rawReset),
    };
  }

  const num = parseFiniteNumber(rawReset);
  if (num === undefined) {
    const durSec = parseDurationStringToSeconds(rawReset);
    if (durSec !== null) {
      return { resetKind: 'duration_string', resetSecondsEstimate: durSec };
    }
    return { resetKind: 'delta_seconds', resetSecondsEstimate: null };
  }

  if (forcedUnit === 'ms') {
    return { resetKind: 'delta_seconds', resetSecondsEstimate: num / 1000 };
  }
  if (forcedUnit === 'seconds') {
    return { resetKind: 'delta_seconds', resetSecondsEstimate: num };
  }

  // Epoch timestamps are only convertible to a wait when the time of this very response is
  // known (its Date header or a per-request timestamp). A run-boundary timestamp can be off by
  // the whole run duration, so no estimate is produced from it.
  const preciseRefMs =
    epochReference.kind === 'response_date' || epochReference.kind === 'request_timestamp'
      ? epochReference.ms
      : null;
  if (
    forcedUnit === 'epoch_seconds' ||
    (forcedUnit === undefined && num >= EPOCH_SECONDS_MIN && num < EPOCH_MS_MIN)
  ) {
    return {
      resetKind: 'epoch_seconds',
      resetSecondsEstimate:
        preciseRefMs !== null ? Math.max(0, Math.ceil(num - preciseRefMs / 1000)) : null,
      resetReference: epochReference.kind,
    };
  }
  if (forcedUnit === 'epoch_ms' || num >= EPOCH_MS_MIN) {
    return {
      resetKind: 'epoch_ms',
      resetSecondsEstimate:
        preciseRefMs !== null ? Math.max(0, Math.ceil((num - preciseRefMs) / 1000)) : null,
      resetReference: epochReference.kind,
    };
  }

  return { resetKind: 'delta_seconds', resetSecondsEstimate: num };
}

function applyReset(
  entry: ParsedRateLimitMetadata,
  rawReset: string,
  epochReference: EpochReference,
  forcedUnit?: CustomHeaderRule['resetUnit'],
): void {
  const parsed = disambiguateResetValue(rawReset, epochReference, forcedUnit);
  entry.resetRaw = describeRaw(rawReset);
  if (parsed.resetKind !== undefined) {
    entry.resetKind = parsed.resetKind;
  }
  entry.resetSecondsEstimate = parsed.resetSecondsEstimate;
  if (parsed.resetReference !== undefined) {
    entry.resetReference = parsed.resetReference;
  }
}

export function extractRateLimitMetadata(
  headers: Record<string, string[]>,
  options: {
    referenceEpochMs: number | null;
    /**
     * Whether referenceEpochMs is the time of this request ("request", default) or only a
     * run-level boundary such as the run start ("run_boundary").
     */
    referencePrecision?: 'request' | 'run_boundary';
    provider?: ProviderProfileId;
    customHeaderRules?: CustomHeaderRule[];
    retryAfter: ParsedRetryAfter;
  },
): {
  metadata: ParsedRateLimitMetadata[];
  hasConflict: boolean;
  conflictDetail?: string;
} {
  const metadata: ParsedRateLimitMetadata[] = [];
  const providerOpt = options.provider ?? 'auto';

  // Reference for epoch-based reset headers: the response Date header (same clock as the
  // header that carries the epoch), then the request timestamp, then the run boundary.
  const serverDateMs = parseServerDateHeaderMs(headers);
  const epochReference: EpochReference =
    serverDateMs !== null
      ? { ms: serverDateMs, kind: 'response_date' }
      : options.referenceEpochMs !== null
        ? {
            ms: options.referenceEpochMs,
            kind:
              options.referencePrecision === 'run_boundary' ? 'run_boundary' : 'request_timestamp',
          }
        : { ms: null, kind: 'none' };

  // 1. IETF Structured Fields: RateLimit / RateLimit-Policy
  const rateLimitValues = getHeaderValues(headers, 'ratelimit') ?? [];
  const policyValues = getHeaderValues(headers, 'ratelimit-policy') ?? [];
  if (rateLimitValues.length > 0 || policyValues.length > 0) {
    const sourceHeaders: Record<string, string> = {};
    const rlDisplay = joinForDisplay(rateLimitValues);
    const policyDisplay = joinForDisplay(policyValues);
    if (rlDisplay !== undefined) sourceHeaders['ratelimit'] = rlDisplay;
    if (policyDisplay !== undefined) sourceHeaders['ratelimit-policy'] = policyDisplay;
    const isCloudflare =
      providerOpt === 'cloudflare' || (providerOpt === 'auto' && hasHeader(headers, 'cf-ray'));

    const quotas = interpretIetfQuotas(rateLimitValues, policyValues);
    const emptyQuota: IetfQuota = {};
    for (const quota of quotas.length > 0 ? quotas : [emptyQuota]) {
      const entry: ParsedRateLimitMetadata = {
        family: 'ietf_structured',
        sourceHeaders,
      };
      if (isCloudflare) entry.providerHint = 'cloudflare';
      if (quota.policyName) entry.policyName = quota.policyName;
      if (quota.remaining !== undefined) entry.remaining = quota.remaining;
      if (quota.limit !== undefined) entry.limit = quota.limit;
      if (quota.windowSeconds !== undefined) entry.windowSeconds = quota.windowSeconds;
      if (quota.resetSeconds !== undefined) {
        entry.resetRaw = String(quota.resetSeconds);
        entry.resetKind = 'delta_seconds';
        entry.resetSecondsEstimate = quota.resetSeconds;
      }
      metadata.push(entry);
    }
  }

  function buildOpenAiResourceEntry(
    resource: 'requests' | 'tokens',
  ): ParsedRateLimitMetadata | null {
    const limitKey = `x-ratelimit-limit-${resource}`;
    const remKey = `x-ratelimit-remaining-${resource}`;
    const resetKey = `x-ratelimit-reset-${resource}`;
    const src: Record<string, string> = {};

    for (const k of [limitKey, remKey, resetKey]) {
      const v = joinForDisplay(getHeaderValues(headers, k));
      if (v !== undefined) src[k] = v;
    }
    if (Object.keys(src).length === 0) {
      return null;
    }

    const entry: ParsedRateLimitMetadata = {
      family: 'provider_specific',
      providerHint: 'openai',
      resource,
      sourceHeaders: src,
    };
    const lim = pickNumber(getHeaderValues(headers, limitKey), 'first');
    const rem = pickNumber(getHeaderValues(headers, remKey), 'min');
    if (lim !== undefined) entry.limit = lim;
    if (rem !== undefined) entry.remaining = rem;
    const resetToken = firstListToken(getHeaderValues(headers, resetKey));
    if (resetToken !== undefined) {
      applyReset(entry, resetToken, epochReference, 'duration_string');
    }
    return entry;
  }

  // 2. Provider-specific or standard X-RateLimit-* / RateLimit-* legacy headers
  const hasOpenAiHeaders = ['requests', 'tokens'].some((resource) =>
    ['limit', 'remaining', 'reset'].some((part) =>
      hasHeader(headers, `x-ratelimit-${part}-${resource}`),
    ),
  );
  const hasGithubHeaders =
    hasHeader(headers, 'x-ratelimit-resource') || hasHeader(headers, 'x-github-request-id');
  const hasShopifyHeaders = hasHeader(headers, 'x-shopify-shop-api-call-limit');

  if (providerOpt === 'openai' || (providerOpt === 'auto' && hasOpenAiHeaders)) {
    for (const resource of ['requests', 'tokens'] as const) {
      const entry = buildOpenAiResourceEntry(resource);
      if (entry) {
        metadata.push(entry);
      }
    }
  }

  if (providerOpt === 'shopify' || (providerOpt === 'auto' && hasShopifyHeaders)) {
    const rawBucket = firstHeader(headers, 'x-shopify-shop-api-call-limit');
    if (rawBucket !== undefined) {
      const match = /^(\d{1,9})\s{0,8}\/\s{0,8}(\d{1,9})$/.exec(rawBucket.trim().slice(0, 64));
      const entry: ParsedRateLimitMetadata = {
        family: 'provider_specific',
        providerHint: 'shopify',
        sourceHeaders: { 'x-shopify-shop-api-call-limit': describeRaw(rawBucket) },
      };
      if (match) {
        const used = Number(match[1]);
        const cap = Number(match[2]);
        if (Number.isFinite(used) && Number.isFinite(cap)) {
          entry.used = used;
          entry.limit = cap;
          entry.remaining = Math.max(0, cap - used);
        }
      }
      metadata.push(entry);
    }
  }

  // Standard X-RateLimit-*, its "X-Rate-Limit-*" spelling, and IETF legacy
  // RateLimit-Limit|Remaining|Reset (each family evaluated independently)
  const standardFamilySpecs = [
    { prefix: 'x-ratelimit-', baseFamily: 'x_ratelimit' as const, checkGithub: true },
    { prefix: 'x-rate-limit-', baseFamily: 'x_ratelimit' as const, checkGithub: false },
    { prefix: 'ratelimit-', baseFamily: 'ietf_legacy' as const, checkGithub: false },
  ];

  for (const spec of standardFamilySpecs) {
    const limitValues = getHeaderValues(headers, `${spec.prefix}limit`);
    const remainingValues = getHeaderValues(headers, `${spec.prefix}remaining`);
    const resetValues = getHeaderValues(headers, `${spec.prefix}reset`);
    const usedValues = getHeaderValues(headers, `${spec.prefix}used`);
    const hLimit = joinForDisplay(limitValues);
    const hRem = joinForDisplay(remainingValues);
    const hReset = joinForDisplay(resetValues);
    const hUsed = joinForDisplay(usedValues);
    const hResource = spec.checkGithub ? firstHeader(headers, `${spec.prefix}resource`) : undefined;

    if (hLimit === undefined && hRem === undefined && hReset === undefined && hUsed === undefined) {
      continue;
    }

    const src: Record<string, string> = {};
    if (hLimit !== undefined) src[`${spec.prefix}limit`] = hLimit;
    if (hRem !== undefined) src[`${spec.prefix}remaining`] = hRem;
    if (hReset !== undefined) src[`${spec.prefix}reset`] = hReset;
    if (hUsed !== undefined) src[`${spec.prefix}used`] = hUsed;
    if (hResource !== undefined) src[`${spec.prefix}resource`] = describeRaw(hResource);

    const isGithub =
      spec.checkGithub &&
      (providerOpt === 'github' || (providerOpt === 'auto' && hasGithubHeaders));
    const entry: ParsedRateLimitMetadata = {
      family: isGithub ? 'provider_specific' : spec.baseFamily,
      sourceHeaders: src,
    };
    if (isGithub) entry.providerHint = 'github';
    if (hResource !== undefined) entry.resource = boundPolicyName(hResource);
    const lim = pickNumber(limitValues, 'first');
    // Comma-joined duplicates: the most conservative reading wins.
    const rem = pickNumber(remainingValues, 'min');
    const used = pickNumber(usedValues, 'max');
    if (lim !== undefined) entry.limit = lim;
    if (rem !== undefined) entry.remaining = rem;
    if (used !== undefined) entry.used = used;
    // Legacy draft form "RateLimit-Limit: 100, 100;w=60": quota policy items carry the window.
    const windowSeconds = parseStructuredMembers(limitValues ?? [])
      .map((member) => numericParam(member, 'w'))
      .find((w) => w !== undefined);
    if (windowSeconds !== undefined) entry.windowSeconds = windowSeconds;
    const resetToken = firstListToken(resetValues);
    if (resetToken !== undefined) {
      applyReset(entry, resetToken, epochReference, isGithub ? 'epoch_seconds' : undefined);
    }
    metadata.push(entry);
  }

  // 3. User-configured custom header rules
  if (options.customHeaderRules && options.customHeaderRules.length > 0) {
    const customSrc = new Map<string, string>();
    const customEntry: ParsedRateLimitMetadata = {
      family: 'custom',
      providerHint: 'custom',
      sourceHeaders: {},
    };

    for (const rule of options.customHeaderRules) {
      if (rule.role === 'retry_after') {
        continue; // handled by resolveRetryAfter
      }
      const lower = rule.header.trim().toLowerCase();
      const values = getHeaderValues(headers, lower);
      const val = values && values.length > 0 ? values[0] : undefined;
      if (val === undefined) {
        continue;
      }
      customSrc.set(lower, describeRaw(val));
      if (rule.role === 'limit') {
        const n = pickNumber(values, 'first');
        if (n !== undefined) customEntry.limit = n;
      } else if (rule.role === 'remaining') {
        const n = pickNumber(values, 'min');
        if (n !== undefined) customEntry.remaining = n;
      } else if (rule.role === 'policy') {
        customEntry.policyName = boundPolicyName(val);
      } else {
        applyReset(customEntry, firstListToken(values) ?? val, epochReference, rule.resetUnit);
      }
    }

    if (customSrc.size > 0) {
      // Header names come from user configuration: Object.fromEntries defines own properties
      // (it never assigns through "__proto__").
      customEntry.sourceHeaders = Object.fromEntries(customSrc);
      metadata.push(customEntry);
    }
  }

  // A Retry-After that disagrees with a reset header is only a conflict when both describe the
  // same thing: the quota that is actually blocking. Quotas with remaining > 0 (e.g. the OpenAI
  // "requests" budget while "tokens" is exhausted) are not the cause of the throttle, and a
  // Retry-After that matches any candidate quota is consistent with the headers.
  let hasConflict = false;
  let conflictDetail: string | undefined;
  const retryWait = options.retryAfter.valid ? options.retryAfter.waitSeconds : null;
  if (retryWait !== null) {
    const withReset = metadata.filter(
      (m) => m.resetSecondsEstimate !== undefined && m.resetSecondsEstimate !== null,
    );
    const exhausted = withReset.filter((m) => m.remaining === 0);
    const candidates =
      exhausted.length > 0 ? exhausted : withReset.filter((m) => m.remaining === undefined);
    const disagreeing = candidates.filter(
      (m) => Math.abs((m.resetSecondsEstimate ?? 0) - retryWait) > CONFLICT_TOLERANCE_SEC,
    );
    const first = disagreeing[0];
    if (first && disagreeing.length === candidates.length) {
      hasConflict = true;
      conflictDetail = `Retry-After (${String(retryWait)}s) differs by >30s from header reset (${String(first.resetSecondsEstimate)}s).`;
    }
  }

  return {
    metadata,
    hasConflict,
    ...(conflictDetail !== undefined ? { conflictDetail } : {}),
  };
}
