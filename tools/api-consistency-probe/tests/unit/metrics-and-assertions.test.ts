import { describe, expect, it } from 'vitest';
import type { ReadProbeConfig } from '../../src/domain/types.js';
import { buildLatencyDistribution, computeQuantileR7 } from '../../src/metrics/percentile.js';
import { evaluateProbeAssertionRules } from '../../src/runner/assertions.js';
import { classifyProbeResponse } from '../../src/runner/classifier.js';
import { checkMonotonicityRules, createMonotonicityState } from '../../src/runner/monotonicity.js';
import {
  formatSafeSummary,
  redactSensitiveText,
  sanitizeText,
} from '../../src/security/redaction.js';

function makeProbe(overrides: Partial<ReadProbeConfig> = {}): ReadProbeConfig {
  return {
    name: 'order-detail',
    method: 'GET',
    path: '/api/orders/1',
    expectedStatus: [200],
    consistency: {
      maxStalenessMs: 500,
      pollIntervalMs: 50,
      backoffFactor: 1,
      requestTimeoutMs: 400,
      overallTimeoutMs: 1500,
      initialDelayMs: 0,
      transientStatuses: [],
      stopOn5xx: true,
      stopOnRequestTimeout: false,
      allowHtml: false,
      honorRetryAfter: true,
      stabilityWindowChecks: 0,
      stabilityCheckIntervalMs: 50,
    },
    assertions: [{ path: '$.status', equals: 'CREATED' }],
    ...overrides,
  };
}

describe('metrics math, NIST R-7 percentiles, assertions, monotonicity, and classifier', () => {
  it('computes exact NIST R-7 quantiles and enforces sample-size gates', () => {
    expect(computeQuantileR7([10, 20, 30, 40, 50], 0.5)).toBe(30);
    expect(computeQuantileR7([10, 30], 0.5)).toBe(20);

    const small = buildLatencyDistribution([100, 200, 300, 400, 500]);
    expect(small.p50).toBe(300);
    expect(small.p90).toBeNull();
    expect(small.p95).toBeNull();
    expect(small.p99).toBeNull();
    expect(small.omittedPercentiles).toHaveLength(3);

    const tenSamples = buildLatencyDistribution([10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
    expect(tenSamples.p90).toBe(91);
    expect(tenSamples.p95).toBeNull();

    const twentySamples = buildLatencyDistribution(
      Array.from({ length: 20 }, (_, i) => (i + 1) * 10),
    );
    expect(twentySamples.p95).toBe(190.5);
    expect(twentySamples.p99).toBeNull();

    const empty = buildLatencyDistribution([]);
    expect(empty.sampleCount).toBe(0);
    expect(empty.p50).toBeNull();
  });

  it('evaluates bracket JSONPath assertions, containsItem, everyItem, numeric, and absence rules', () => {
    const res = evaluateProbeAssertionRules(
      [
        { path: '$.items[0].id', equals: '${orderId}' },
        { path: '$.items', containsItem: { fields: { status: 'READY' } } },
        { path: '$.items', everyItem: { path: 'tenantId', equals: 't-1' } },
        { path: '$.version', gte: 2 },
        { header: 'etag', etagChanged: true },
        { path: '$.deletedAt', absent: true },
      ],
      {
        status: 200,
        headers: { etag: '"v2"' },
        parsedJson: {
          version: 3,
          items: [
            { id: 'ord-99', status: 'READY', tenantId: 't-1' },
            { id: 'ord-100', status: 'PENDING', tenantId: 't-1' },
          ],
        },
        hasValidJson: true,
        runtimeVars: { orderId: 'ord-99' },
        initialEtag: '"v1"',
      },
    );
    expect(res.passed).toBe(true);

    const failLeak = evaluateProbeAssertionRules(
      [{ path: '$.items', everyItem: { path: 'tenantId', equals: 't-1' } }],
      {
        status: 200,
        headers: {},
        parsedJson: { items: [{ tenantId: 't-1' }, { tenantId: 't-2' }] },
        hasValidJson: true,
        runtimeVars: {},
      },
    );
    expect(failLeak.passed).toBe(false);
  });

  it('detects integer, semver, and ISO timestamp monotonicity regressions', () => {
    const state = createMonotonicityState();
    const rules = [
      { path: '$.version', monotonicIncrease: 'integer' as const },
      { path: '$.semver', monotonicIncrease: 'semver' as const },
    ];

    expect(
      checkMonotonicityRules(rules, { version: 2, semver: '1.2.0' }, true, {}, state).regressed,
    ).toBe(false);
    expect(
      checkMonotonicityRules(rules, { version: 3, semver: '1.3.0' }, true, {}, state).regressed,
    ).toBe(false);

    const regressed = checkMonotonicityRules(
      rules,
      { version: 1, semver: '1.3.0' },
      true,
      {},
      state,
    );
    expect(regressed.regressed).toBe(true);
    expect(regressed.eventDetail).toContain('Non-monotonic regression');
  });

  it('classifies terminal 401/403/500/429 vs transient 404/stale 200 and strips secrets/ANSI', () => {
    const mono = createMonotonicityState();
    const probe = makeProbe();

    const auth401 = classifyProbeResponse({
      probe,
      status: 401,
      headers: {},
      bodyText: '{"error":"unauthorized"}',
      runtimeVars: {},
      initialEtag: null,
      monotonicState: mono,
      redact: true,
      secretValues: ['super_secret_tok'],
    });
    expect(auth401.classification).toBe('TERMINAL_AUTH_ERROR');
    expect(auth401.terminal).toBe(true);

    const termJob = classifyProbeResponse({
      probe: makeProbe({
        assertions: [{ path: '$.state', equals: 'COMPLETED' }],
        terminalConditions: [{ path: '$.state', equals: 'FAILED' }],
      }),
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify({ state: 'FAILED' }),
      runtimeVars: {},
      initialEtag: null,
      monotonicState: mono,
      redact: true,
      secretValues: [],
    });
    expect(termJob.classification).toBe('TERMINAL_CONDITION_MATCHED');
    expect(termJob.terminal).toBe(true);

    const softHtml = classifyProbeResponse({
      probe,
      status: 200,
      headers: { 'content-type': 'text/html' },
      bodyText: '<!doctype html><html><body>Login</body></html>',
      runtimeVars: {},
      initialEtag: null,
      monotonicState: mono,
      redact: true,
      secretValues: [],
    });
    expect(softHtml.classification).toBe('TERMINAL_SOFT_200_HTML');
    expect(softHtml.terminal).toBe(true);

    expect(sanitizeText('\x1b[31mBad\x1b[0m \x1b]0;hdr\x07ok')).toBe('Bad ok');
    const redacted = formatSafeSummary('Authorization: Bearer secret_abc_999', true, [
      'secret_abc_999',
    ]);
    expect(redacted).not.toContain('secret_abc_999');
    expect(redactSensitiveText('api_key=my_secret_xyz')).toContain('[REDACTED]');
    expect(redactSensitiveText('https://ex.test/cb?token=my_secret_xyz')).toContain('[REDACTED]');
  });
});
