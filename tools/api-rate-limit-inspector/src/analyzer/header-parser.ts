import type {
  CustomHeaderRule,
  ParsedRateLimitMetadata,
  ParsedRetryAfter,
  ProviderProfileId,
} from '../domain/types.js';

const MAX_REASONABLE_RETRY_AFTER_SEC = 86_400; // 24 hours
const EPOCH_SECONDS_MIN = 1_000_000_000; // ~2001-09-09
const EPOCH_MS_MIN = 1_000_000_000_000; // ~2001-09-09 in ms

function firstHeader(headers: Record<string, string[]>, key: string): string | undefined {
  const vals = headers[key];
  return vals && vals.length > 0 ? vals[0] : undefined;
}

function parseFiniteNumber(raw: string | undefined, allowNegative = false): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed || !/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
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
  if (!trimmed) {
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

export function parseRetryAfterHeader(
  rawValues: string[] | undefined,
  referenceEpochMs: number | null,
  serverDateEpochMs: number | null = null,
): { retryAfter: ParsedRetryAfter; duplicateConflict: boolean; conflictDetail?: string } {
  if (!rawValues || rawValues.length === 0) {
    return {
      retryAfter: { present: false, valid: false, waitSeconds: null },
      duplicateConflict: false,
    };
  }

  const trimmedValues = rawValues.map((v) => v.trim()).filter((v) => v.length > 0);
  if (trimmedValues.length === 0) {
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

  const raw = trimmedValues[0] ?? '';
  const distinct = Array.from(new Set(trimmedValues));
  const duplicateConflict = distinct.length > 1;
  const conflictDetail = duplicateConflict
    ? `Multiple conflicting Retry-After headers observed: ${distinct.join(', ')}`
    : undefined;

  if (/^\d+$/.test(raw)) {
    const waitSeconds = Number(raw);
    const unreasonableWait = waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC;
    const result: ParsedRetryAfter = {
      present: true,
      valid: Number.isFinite(waitSeconds) && waitSeconds >= 0,
      raw,
      kind: 'delta_seconds',
      waitSeconds: Number.isFinite(waitSeconds) ? waitSeconds : null,
      unreasonableWait,
      ...(unreasonableWait
        ? { warning: `Retry-After (${String(waitSeconds)}s) exceeds 24 hours.` }
        : {}),
    };
    return {
      retryAfter: result,
      duplicateConflict,
      ...(conflictDetail !== undefined ? { conflictDetail } : {}),
    };
  }

  if (/^\d+\.\d+$/.test(raw)) {
    const waitSeconds = Number(raw);
    const unreasonableWait = waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC;
    return {
      retryAfter: {
        present: true,
        valid: Number.isFinite(waitSeconds) && waitSeconds >= 0,
        raw,
        kind: 'delta_seconds_float',
        waitSeconds: Number.isFinite(waitSeconds) ? waitSeconds : null,
        unreasonableWait,
        warning:
          'Non-integer Retry-After value (provider variation outside strict RFC 9110 integer).',
      },
      duplicateConflict,
      ...(conflictDetail !== undefined ? { conflictDetail } : {}),
    };
  }

  // HTTP-date check (e.g. "Wed, 02 Dec 2026 12:05:00 GMT")
  const parsedDateMs = Date.parse(raw);
  if (Number.isFinite(parsedDateMs) && /[a-zA-Z]{3}/.test(raw)) {
    // Prefer response Date header (same server clock as Retry-After) over client runner timestamps.
    const effectiveRefMs = serverDateEpochMs ?? referenceEpochMs;
    const usingServerDate = serverDateEpochMs !== null;

    if (effectiveRefMs === null) {
      return {
        retryAfter: {
          present: true,
          valid: true,
          raw,
          kind: 'http_date',
          waitSeconds: null,
          targetEpochMs: parsedDateMs,
          warning:
            'HTTP-date Retry-After found, but execution lacks a Date header or reference timestamp to derive exact wait seconds reliably.',
        },
        duplicateConflict,
        ...(conflictDetail !== undefined ? { conflictDetail } : {}),
      };
    }

    const diffSec = Math.ceil((parsedDateMs - effectiveRefMs) / 1000);
    const pastHttpDate = diffSec <= 0;
    const waitSeconds = pastHttpDate ? 0 : diffSec;
    const unreasonableWait = waitSeconds > MAX_REASONABLE_RETRY_AFTER_SEC;
    const clockDriftSec =
      usingServerDate && referenceEpochMs !== null
        ? Math.round(Math.abs(serverDateEpochMs - referenceEpochMs) / 1000)
        : 0;
    const warning = pastHttpDate
      ? 'HTTP-date Retry-After is earlier than or equal to the reference timestamp (possible clock skew or run-boundary timestamp approximation).'
      : unreasonableWait
        ? `HTTP-date Retry-After implies ${String(waitSeconds)}s delay (> 24 hours).`
        : usingServerDate
          ? clockDriftSec > 30
            ? `Derived HTTP-date delta from response Date header (noted ~${String(clockDriftSec)}s offset vs runner clock).`
            : 'Derived HTTP-date delta directly from response Date header.'
          : 'Computed HTTP-date delta uses available run/request timestamp; verify against target host clock skew.';

    return {
      retryAfter: {
        present: true,
        valid: true,
        raw,
        kind: 'http_date',
        waitSeconds,
        targetEpochMs: parsedDateMs,
        pastHttpDate,
        unreasonableWait,
        warning,
      },
      duplicateConflict,
      ...(conflictDetail !== undefined ? { conflictDetail } : {}),
    };
  }

  return {
    retryAfter: {
      present: true,
      valid: false,
      raw,
      waitSeconds: null,
      warning: `Invalid Retry-After header value "${raw}".`,
    },
    duplicateConflict,
    ...(conflictDetail !== undefined ? { conflictDetail } : {}),
  };
}

function parseServerDateHeaderMs(headers: Record<string, string[]>): number | null {
  const rawDate = firstHeader(headers, 'date');
  if (!rawDate) {
    return null;
  }
  const parsed = Date.parse(rawDate.trim());
  return Number.isFinite(parsed) ? parsed : null;
}

export function resolveRetryAfter(
  headers: Record<string, string[]>,
  referenceEpochMs: number | null,
  customHeaderRules?: CustomHeaderRule[],
): { retryAfter: ParsedRetryAfter; duplicateConflict: boolean; conflictDetail?: string } {
  const serverDateEpochMs = parseServerDateHeaderMs(headers);
  const standard = parseRetryAfterHeader(
    headers['retry-after'],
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
    const rawValues = headers[lower];
    const trimmedValues = rawValues?.map((v) => v.trim()).filter((v) => v.length > 0) ?? [];
    if (trimmedValues.length === 0) {
      continue;
    }
    const raw = trimmedValues[0] ?? '';
    if (rule.resetUnit === 'ms') {
      const ms = parseFiniteNumber(raw);
      if (ms !== undefined) {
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
      const waitSeconds = parseDurationStringToSeconds(raw);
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

function parseIetfStructuredQuota(rawHeader: string): Array<{
  policyName: string;
  params: Record<string, number>;
}> {
  const results: Array<{ policyName: string; params: Record<string, number> }> = [];
  for (const item of rawHeader.split(',')) {
    const parts = item
      .split(';')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length === 0) {
      continue;
    }
    const rawName = (parts[0] ?? 'default').replace(/^["']|["']$/g, '');
    const params: Record<string, number> = {};
    for (const param of parts.slice(1)) {
      const eq = param.indexOf('=');
      if (eq <= 0) {
        continue;
      }
      const key = param.slice(0, eq).trim().toLowerCase();
      const val = parseFiniteNumber(param.slice(eq + 1));
      if (val !== undefined) {
        params[key] = val;
      }
    }
    results.push({ policyName: rawName, params });
  }
  return results;
}

function disambiguateResetValue(
  rawReset: string,
  referenceEpochMs: number | null,
  forcedUnit?: CustomHeaderRule['resetUnit'],
): {
  resetKind: ParsedRateLimitMetadata['resetKind'];
  resetSecondsEstimate: number | null;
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
  if (
    forcedUnit === 'epoch_seconds' ||
    (forcedUnit === undefined && num >= EPOCH_SECONDS_MIN && num < EPOCH_MS_MIN)
  ) {
    const waitSec =
      referenceEpochMs !== null ? Math.max(0, Math.ceil(num - referenceEpochMs / 1000)) : null;
    return { resetKind: 'epoch_seconds', resetSecondsEstimate: waitSec };
  }
  if (forcedUnit === 'epoch_ms' || num >= EPOCH_MS_MIN) {
    const waitSec =
      referenceEpochMs !== null ? Math.max(0, Math.ceil((num - referenceEpochMs) / 1000)) : null;
    return { resetKind: 'epoch_ms', resetSecondsEstimate: waitSec };
  }

  return { resetKind: 'delta_seconds', resetSecondsEstimate: num };
}

export function extractRateLimitMetadata(
  headers: Record<string, string[]>,
  options: {
    referenceEpochMs: number | null;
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
  const refMs = options.referenceEpochMs;

  // 1. IETF Structured Fields: RateLimit / RateLimit-Policy
  const rawRl = firstHeader(headers, 'ratelimit');
  const rawRlPolicy = firstHeader(headers, 'ratelimit-policy');
  if (rawRl !== undefined || rawRlPolicy !== undefined) {
    const sourceHeaders: Record<string, string> = {};
    if (rawRl !== undefined) sourceHeaders['ratelimit'] = rawRl;
    if (rawRlPolicy !== undefined) sourceHeaders['ratelimit-policy'] = rawRlPolicy;

    const rlEntries = rawRl ? parseIetfStructuredQuota(rawRl) : [];
    const policyEntries = rawRlPolicy ? parseIetfStructuredQuota(rawRlPolicy) : [];
    const primaryRl = rlEntries[0];
    const primaryPol =
      policyEntries.find((p) => p.policyName === primaryRl?.policyName) ?? policyEntries[0];

    const entry: ParsedRateLimitMetadata = {
      family: 'ietf_structured',
      sourceHeaders,
    };
    const isCloudflare =
      providerOpt === 'cloudflare' || (providerOpt === 'auto' && headers['cf-ray'] !== undefined);
    if (isCloudflare) {
      entry.providerHint = 'cloudflare';
    }
    const policyName = primaryRl?.policyName ?? primaryPol?.policyName;
    if (policyName) entry.policyName = policyName;

    const remaining = primaryRl?.params['r'] ?? primaryRl?.params['a'];
    if (remaining !== undefined) entry.remaining = remaining;

    const limit = primaryPol?.params['q'];
    if (limit !== undefined) entry.limit = limit;

    const windowSec = primaryPol?.params['w'] ?? primaryRl?.params['w'];
    if (windowSec !== undefined) entry.windowSeconds = windowSec;

    const resetSec = primaryRl?.params['t'];
    if (resetSec !== undefined) {
      entry.resetRaw = String(resetSec);
      entry.resetKind = 'delta_seconds';
      entry.resetSecondsEstimate = resetSec;
    }

    metadata.push(entry);
  }

  function buildOpenAiResourceEntry(
    headers: Record<string, string[]>,
    refMs: number | null,
    resource: 'requests' | 'tokens',
  ): ParsedRateLimitMetadata | null {
    const limitKey = `x-ratelimit-limit-${resource}`;
    const remKey = `x-ratelimit-remaining-${resource}`;
    const resetKey = `x-ratelimit-reset-${resource}`;
    const src: Record<string, string> = {};

    for (const k of [limitKey, remKey, resetKey]) {
      const v = firstHeader(headers, k);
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
    const lim = parseFiniteNumber(src[limitKey]);
    const rem = parseFiniteNumber(src[remKey]);
    if (lim !== undefined) entry.limit = lim;
    if (rem !== undefined) entry.remaining = rem;
    if (src[resetKey] !== undefined) {
      const parsed = disambiguateResetValue(src[resetKey], refMs, 'duration_string');
      entry.resetRaw = src[resetKey];
      if (parsed.resetKind !== undefined) entry.resetKind = parsed.resetKind;
      entry.resetSecondsEstimate = parsed.resetSecondsEstimate;
    }
    return entry;
  }

  // 2. Provider-specific or standard X-RateLimit-* / RateLimit-* legacy headers
  const hasOpenAiHeaders =
    headers['x-ratelimit-limit-requests'] !== undefined ||
    headers['x-ratelimit-remaining-requests'] !== undefined ||
    headers['x-ratelimit-reset-requests'] !== undefined ||
    headers['x-ratelimit-limit-tokens'] !== undefined ||
    headers['x-ratelimit-remaining-tokens'] !== undefined ||
    headers['x-ratelimit-reset-tokens'] !== undefined;
  const hasGithubHeaders =
    headers['x-ratelimit-resource'] !== undefined || headers['x-github-request-id'] !== undefined;
  const hasShopifyHeaders = headers['x-shopify-shop-api-call-limit'] !== undefined;

  if (providerOpt === 'openai' || (providerOpt === 'auto' && hasOpenAiHeaders)) {
    for (const resource of ['requests', 'tokens'] as const) {
      const entry = buildOpenAiResourceEntry(headers, refMs, resource);
      if (entry) {
        metadata.push(entry);
      }
    }
  }

  if (providerOpt === 'shopify' || (providerOpt === 'auto' && hasShopifyHeaders)) {
    const rawBucket = firstHeader(headers, 'x-shopify-shop-api-call-limit');
    if (rawBucket !== undefined) {
      const match = /^(\d+)\s*\/\s*(\d+)$/.exec(rawBucket.trim());
      const entry: ParsedRateLimitMetadata = {
        family: 'provider_specific',
        providerHint: 'shopify',
        sourceHeaders: { 'x-shopify-shop-api-call-limit': rawBucket },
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

  // Standard X-RateLimit-* and IETF legacy RateLimit-Limit|Remaining|Reset (evaluated independently)
  const standardFamilySpecs = [
    { prefix: 'x-ratelimit-', baseFamily: 'x_ratelimit' as const, checkGithub: true },
    { prefix: 'ratelimit-', baseFamily: 'ietf_legacy' as const, checkGithub: false },
  ];

  for (const spec of standardFamilySpecs) {
    const hLimit = firstHeader(headers, `${spec.prefix}limit`);
    const hRem = firstHeader(headers, `${spec.prefix}remaining`);
    const hReset = firstHeader(headers, `${spec.prefix}reset`);
    const hUsed = firstHeader(headers, `${spec.prefix}used`);
    const hResource = spec.checkGithub ? firstHeader(headers, `${spec.prefix}resource`) : undefined;

    if (hLimit === undefined && hRem === undefined && hReset === undefined && hUsed === undefined) {
      continue;
    }

    const src: Record<string, string> = {};
    if (hLimit !== undefined) src[`${spec.prefix}limit`] = hLimit;
    if (hRem !== undefined) src[`${spec.prefix}remaining`] = hRem;
    if (hReset !== undefined) src[`${spec.prefix}reset`] = hReset;
    if (hUsed !== undefined) src[`${spec.prefix}used`] = hUsed;
    if (hResource !== undefined) src[`${spec.prefix}resource`] = hResource;

    const isGithub =
      spec.checkGithub &&
      (providerOpt === 'github' || (providerOpt === 'auto' && hasGithubHeaders));
    const entry: ParsedRateLimitMetadata = {
      family: isGithub ? 'provider_specific' : spec.baseFamily,
      sourceHeaders: src,
    };
    if (isGithub) entry.providerHint = 'github';
    if (hResource !== undefined) entry.resource = hResource;
    const lim = parseFiniteNumber(hLimit);
    const rem = parseFiniteNumber(hRem);
    const used = parseFiniteNumber(hUsed);
    if (lim !== undefined) entry.limit = lim;
    if (rem !== undefined) entry.remaining = rem;
    if (used !== undefined) entry.used = used;
    if (hReset !== undefined) {
      const parsed = disambiguateResetValue(hReset, refMs, isGithub ? 'epoch_seconds' : undefined);
      entry.resetRaw = hReset;
      if (parsed.resetKind !== undefined) entry.resetKind = parsed.resetKind;
      entry.resetSecondsEstimate = parsed.resetSecondsEstimate;
    }
    metadata.push(entry);
  }

  // 3. User-configured custom header rules
  if (options.customHeaderRules && options.customHeaderRules.length > 0) {
    const customSrc: Record<string, string> = {};
    const customEntry: ParsedRateLimitMetadata = {
      family: 'custom',
      providerHint: 'custom',
      sourceHeaders: customSrc,
    };
    let customMatched = false;

    for (const rule of options.customHeaderRules) {
      const lower = rule.header.trim().toLowerCase();
      const val = firstHeader(headers, lower);
      if (val === undefined) {
        continue;
      }
      customMatched = true;
      customSrc[lower] = val;
      if (rule.role === 'limit') {
        const n = parseFiniteNumber(val);
        if (n !== undefined) customEntry.limit = n;
      } else if (rule.role === 'remaining') {
        const n = parseFiniteNumber(val);
        if (n !== undefined) customEntry.remaining = n;
      } else if (rule.role === 'policy') {
        customEntry.policyName = val;
      } else {
        const parsed = disambiguateResetValue(val, refMs, rule.resetUnit);
        customEntry.resetRaw = val;
        if (parsed.resetKind !== undefined) customEntry.resetKind = parsed.resetKind;
        customEntry.resetSecondsEstimate = parsed.resetSecondsEstimate;
      }
    }

    if (customMatched) {
      metadata.push(customEntry);
    }
  }

  // Detect notable conflict between Retry-After wait and reset estimate (e.g., >30s disagreement)
  let hasConflict = false;
  let conflictDetail: string | undefined;
  if (options.retryAfter.valid && options.retryAfter.waitSeconds !== null) {
    for (const m of metadata) {
      if (
        m.resetSecondsEstimate !== undefined &&
        m.resetSecondsEstimate !== null &&
        Math.abs(m.resetSecondsEstimate - options.retryAfter.waitSeconds) > 30
      ) {
        hasConflict = true;
        conflictDetail = `Retry-After (${String(options.retryAfter.waitSeconds)}s) differs by >30s from header reset (${String(m.resetSecondsEstimate)}s).`;
        break;
      }
    }
  }

  return {
    metadata,
    hasConflict,
    ...(conflictDetail !== undefined ? { conflictDetail } : {}),
  };
}
