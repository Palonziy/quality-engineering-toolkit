import { describe, expect, it } from 'vitest';
import {
  extractRateLimitMetadata,
  parseDurationStringToSeconds,
  parseRetryAfterHeader,
  resolveRetryAfter,
} from '../../src/analyzer/header-parser.js';

describe('header parser (RFC 9110, IETF RateLimit, provider headers)', () => {
  it('parses Retry-After seconds, float quirks, HTTP-dates, past dates, and invalid values', () => {
    const sec = parseRetryAfterHeader(['25'], null);
    expect(sec.retryAfter.valid).toBe(true);
    expect(sec.retryAfter.kind).toBe('delta_seconds');
    expect(sec.retryAfter.waitSeconds).toBe(25);

    const shopifyFloat = parseRetryAfterHeader(['2.0'], null);
    expect(shopifyFloat.retryAfter.valid).toBe(true);
    expect(shopifyFloat.retryAfter.kind).toBe('delta_seconds_float');
    expect(shopifyFloat.retryAfter.waitSeconds).toBe(2);

    const refMs = Date.parse('Wed, 02 Dec 2026 12:00:00 GMT');
    const httpDate = parseRetryAfterHeader(['Wed, 02 Dec 2026 12:00:45 GMT'], refMs);
    expect(httpDate.retryAfter.valid).toBe(true);
    expect(httpDate.retryAfter.kind).toBe('http_date');
    expect(httpDate.retryAfter.waitSeconds).toBe(45);
    expect(httpDate.retryAfter.pastHttpDate).toBe(false);

    const pastDate = parseRetryAfterHeader(['Wed, 02 Dec 2026 11:59:30 GMT'], refMs);
    expect(pastDate.retryAfter.pastHttpDate).toBe(true);
    expect(pastDate.retryAfter.waitSeconds).toBe(0);

    const noRefHttpDate = parseRetryAfterHeader(['Wed, 02 Dec 2026 12:00:45 GMT'], null);
    expect(noRefHttpDate.retryAfter.valid).toBe(true);
    expect(noRefHttpDate.retryAfter.waitSeconds).toBeNull();

    const invalid = parseRetryAfterHeader(['soon-ish'], null);
    expect(invalid.retryAfter.present).toBe(true);
    expect(invalid.retryAfter.valid).toBe(false);
    expect(invalid.retryAfter.waitSeconds).toBeNull();

    const duplicate = parseRetryAfterHeader(['10', '30'], null);
    expect(duplicate.duplicateConflict).toBe(true);
  });

  it('parses IETF structured headers, GitHub, OpenAI, Cloudflare, Shopify, and custom rules', () => {
    expect(parseDurationStringToSeconds('120ms')).toBe(0.12);
    expect(parseDurationStringToSeconds('6m30s')).toBe(390);
    expect(parseDurationStringToSeconds('bad')).toBeNull();

    const refMs = 1_700_000_000_000;
    const cf = extractRateLimitMetadata(
      {
        ratelimit: ['"default";r=0;t=30'],
        'ratelimit-policy': ['"default";q=1200;w=300'],
        'cf-ray': ['8abc-SJC'],
      },
      { referenceEpochMs: refMs, retryAfter: { present: false, valid: false, waitSeconds: null } },
    );
    expect(cf.metadata[0]?.family).toBe('ietf_structured');
    expect(cf.metadata[0]?.providerHint).toBe('cloudflare');
    expect(cf.metadata[0]?.remaining).toBe(0);
    expect(cf.metadata[0]?.limit).toBe(1200);
    expect(cf.metadata[0]?.windowSeconds).toBe(300);

    const gh = extractRateLimitMetadata(
      {
        'x-ratelimit-resource': ['core'],
        'x-ratelimit-limit': ['5000'],
        'x-ratelimit-remaining': ['0'],
        'x-ratelimit-reset': ['1700000120'],
      },
      { referenceEpochMs: refMs, retryAfter: { present: true, valid: true, waitSeconds: 15 } },
    );
    expect(gh.metadata[0]?.providerHint).toBe('github');
    expect(gh.metadata[0]?.resetKind).toBe('epoch_seconds');
    expect(gh.metadata[0]?.resetSecondsEstimate).toBe(120);
    expect(gh.hasConflict).toBe(true); // 120s reset vs 15s Retry-After (>30s delta)

    const oai = extractRateLimitMetadata(
      {
        'x-ratelimit-limit-requests': ['60'],
        'x-ratelimit-remaining-requests': ['0'],
        'x-ratelimit-reset-requests': ['1s'],
      },
      { referenceEpochMs: null, retryAfter: { present: false, valid: false, waitSeconds: null } },
    );
    expect(oai.metadata[0]?.providerHint).toBe('openai');
    expect(oai.metadata[0]?.resetSecondsEstimate).toBe(1);

    const shopify = extractRateLimitMetadata(
      { 'x-shopify-shop-api-call-limit': ['39/40'] },
      { referenceEpochMs: null, retryAfter: { present: false, valid: false, waitSeconds: null } },
    );
    expect(shopify.metadata[0]?.providerHint).toBe('shopify');
    expect(shopify.metadata[0]?.used).toBe(39);
    expect(shopify.metadata[0]?.remaining).toBe(1);

    const custom = extractRateLimitMetadata(
      { 'x-acme-quota-left': ['3'], 'x-acme-reset-ms': ['5000'] },
      {
        referenceEpochMs: null,
        retryAfter: { present: false, valid: false, waitSeconds: null },
        customHeaderRules: [
          { header: 'X-Acme-Quota-Left', role: 'remaining' },
          { header: 'X-Acme-Reset-Ms', role: 'reset', resetUnit: 'ms' },
        ],
      },
    );
    expect(custom.metadata[0]?.family).toBe('custom');
    expect(custom.metadata[0]?.remaining).toBe(3);
    expect(custom.metadata[0]?.resetSecondsEstimate).toBe(5);

    // Custom retry_after rule works when standard Retry-After is absent
    const customRetry = resolveRetryAfter({ 'x-retry-in-ms': ['2500'] }, null, [
      { header: 'X-Retry-In-Ms', role: 'retry_after', resetUnit: 'ms' },
    ]);
    expect(customRetry.retryAfter.present).toBe(true);
    expect(customRetry.retryAfter.valid).toBe(true);
    expect(customRetry.retryAfter.waitSeconds).toBe(2.5);

    // OpenAI *-requests and *-tokens headers both produce dedicated metadata entries
    const openaiDual = extractRateLimitMetadata(
      {
        'x-ratelimit-limit-requests': ['500'],
        'x-ratelimit-remaining-requests': ['499'],
        'x-ratelimit-reset-requests': ['120ms'],
        'x-ratelimit-limit-tokens': ['30000'],
        'x-ratelimit-remaining-tokens': ['0'],
        'x-ratelimit-reset-tokens': ['2s'],
      },
      { referenceEpochMs: null, retryAfter: { present: false, valid: false, waitSeconds: null } },
    );
    expect(openaiDual.metadata).toHaveLength(2);
    expect(openaiDual.metadata.find((m) => m.resource === 'tokens')?.remaining).toBe(0);
    expect(openaiDual.metadata.find((m) => m.resource === 'tokens')?.resetSecondsEstimate).toBe(2);

    // Simultaneous X-RateLimit-* and RateLimit-* headers are both parsed (not mutually exclusive)
    const dualFamilies = extractRateLimitMetadata(
      {
        'x-ratelimit-limit': ['100'],
        'x-ratelimit-remaining': ['0'],
        'ratelimit-limit': ['200'],
        'ratelimit-remaining': ['50'],
      },
      { referenceEpochMs: null, retryAfter: { present: false, valid: false, waitSeconds: null } },
    );
    expect(dualFamilies.metadata.some((m) => m.family === 'x_ratelimit')).toBe(true);
    expect(dualFamilies.metadata.some((m) => m.family === 'ietf_legacy')).toBe(true);
  });
});
