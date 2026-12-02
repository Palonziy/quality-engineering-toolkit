import { describe, expect, it } from 'vitest';
import { analyzeExecutionReport } from '../../src/analyzer/analyze.js';
import { classifyExecution, classifyStatusCode } from '../../src/analyzer/classifier.js';
import { buildIncidentClusters } from '../../src/analyzer/incidents.js';
import { evaluateQualityGate } from '../../src/analyzer/quality-gate.js';
import type { NormalizedExecution, ReliabilityMetrics } from '../../src/domain/types.js';
import { renderMarkdownReport } from '../../src/reporters/markdown-reporter.js';

function makeExec(overrides: Partial<NormalizedExecution>): NormalizedExecution {
  return {
    executionIndex: 0,
    iteration: 0,
    cursorPosition: 0,
    itemId: 'i1',
    reportedMissingItemId: false,
    requestName: 'Test Req',
    folderPath: ['API'],
    folderLabel: 'API',
    method: 'GET',
    host: 'api.test',
    unresolvedHostVariable: false,
    rawPathForAttribution: true,
    normalizedPath: '/v1/data',
    queryParamNames: [],
    endpointKey: 'GET::api.test::/v1/data',
    statusCode: 200,
    responseTimeMs: 25,
    timestampMs: null,
    headersPresent: true,
    normalizedHeaders: {},
    failedAssertionCount: 0,
    ...overrides,
  };
}

describe('classification, incident streaks, and quality gates', () => {
  it('separates plain 403/503 from throttle-annotated 403/503 and classifies transport failures', () => {
    expect(classifyStatusCode(429, false)).toBe('rate_limited_429');
    expect(classifyStatusCode(408, false)).toBe('request_timeout_408');
    expect(classifyStatusCode(null, true)).toBe('transport_error');
    expect(classifyStatusCode(null, false)).toBe('incomplete_record');

    const plain403 = classifyExecution(makeExec({ statusCode: 403 }), { referenceEpochMs: null });
    expect(plain403.outcomeClass).toBe('auth_or_forbidden_403');
    expect(plain403.suspectedThrottleNon429).toBe(false);

    const throttle403 = classifyExecution(
      makeExec({
        statusCode: 403,
        normalizedHeaders: { 'retry-after': ['60'], 'x-ratelimit-remaining': ['0'] },
      }),
      { referenceEpochMs: null },
    );
    expect(throttle403.outcomeClass).toBe('auth_or_forbidden_403');
    expect(throttle403.suspectedThrottleNon429).toBe(true);
    expect(throttle403.rateLimitEvidenceConfidence).toBe('strong_supporting_evidence');

    const throttle503 = classifyExecution(
      makeExec({ statusCode: 503, normalizedHeaders: { 'retry-after': ['5'] } }),
      { referenceEpochMs: null },
    );
    expect(throttle503.suspectedThrottleNon429).toBe(true);
  });

  it('clusters consecutive HTTP 429 streaks cleanly and evaluates quality gates', () => {
    const seq = [200, 429, 429, 429, 200, 429].map((code, idx) =>
      classifyExecution(makeExec({ executionIndex: idx, statusCode: code }), {
        referenceEpochMs: null,
      }),
    );
    const incidents = buildIncidentClusters(seq);
    expect(incidents).toHaveLength(2);
    expect(incidents[0]?.streakLength).toBe(3);
    expect(incidents[0]?.startIndex).toBe(1);
    expect(incidents[0]?.endIndex).toBe(3);
    expect(incidents[1]?.streakLength).toBe(1);

    const dummyMetrics: ReliabilityMetrics = {
      totalExecutions: 100,
      executionsWithResponse: 100,
      transportErrorCount: 0,
      incompleteRecordCount: 0,
      rateLimitedCount: 3,
      rateLimitedPercent: 3,
      suspectedThrottleCount: 1,
      forbidden403Count: 1,
      serviceUnavailable503Count: 0,
      timeout408Count: 0,
      other4xxCount: 0,
      other5xxCount: 0,
      successCount: 96,
      affectedEndpointCount: 1,
      affectedFolderCount: 1,
      affectedHostCount: 1,
      firstRateLimitIndex: 10,
      runDurationMs: 1000,
      timedExecutionCount: 100,
      timingCoveragePercent: 100,
      headerConflictCount: 0,
      retryAfterCoveragePercent: 100,
    };

    const passGate = evaluateQualityGate(dummyMetrics, { max429Count: 5, max429Rate: 5 });
    expect(passGate.passed).toBe(true);

    const failGate = evaluateQualityGate(dummyMetrics, {
      max429Count: 2,
      failOnSuspectedThrottle: true,
    });
    expect(failGate.passed).toBe(false);
    expect(failGate.checks.every((c) => !c.passed)).toBe(true);
  });

  it('preserves IPv6 hosts in endpoint breakdowns, exposes quotaTelemetry, uses startedAtMs boundary, and escapes table pipes', () => {
    const startMs = Date.parse('Wed, 02 Dec 2026 12:00:00 GMT');
    const retryHttpDate = 'Wed, 02 Dec 2026 12:00:45 GMT';
    const report = analyzeExecutionReport(
      {
        collection: { info: { name: 'IPv6|PipeCheck' }, item: [] },
        run: {
          timings: { started: startMs, completed: startMs + 300_000 },
          executions: [
            {
              cursor: { iteration: 0, position: 0 },
              item: { id: 'v6-1', name: 'Local v6' },
              request: { method: 'GET', url: 'http://[::1]:8080/v1/pipe|seg' },
              response: {
                code: 429,
                status: 'Too Many Requests',
                responseTime: 10,
                header: [
                  { key: 'Retry-After', value: retryHttpDate },
                  { key: 'X-RateLimit-Limit', value: '100' },
                  { key: 'X-RateLimit-Remaining', value: '0' },
                ],
              },
            },
          ],
        },
      },
      { inputFileName: 'v6|check.json' },
    );

    expect(report.affectedEndpoints[0]?.host).toBe('[::1]:8080');
    expect(report.affectedEndpoints[0]?.normalizedPath).toBe('/v1/pipe|seg');
    expect(report.retryAfterSummary.pastHttpDateCount).toBe(0);
    expect(report.retryAfterSummary.medianSeconds).toBe(45);
    expect(report.quotaTelemetry).toHaveLength(1);
    expect(report.quotaTelemetry[0]?.minLimit).toBe(100);
    expect(report.quotaTelemetry[0]?.exhaustedCount).toBe(1);

    const md = renderMarkdownReport(report);
    expect(md).toContain('## Quota & Header Telemetry');
    expect(md).toContain('## Incident Clusters');
    expect(md).toContain('\\|');
  });
});
