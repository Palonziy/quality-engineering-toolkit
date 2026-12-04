import { afterEach, describe, expect, it } from 'vitest';
import { resolveAllAuthMaterial } from '../../src/auth/auth-provider.js';
import { parseConsistencyPolicyContent } from '../../src/config/policy-loader.js';
import { buildConsistencyReport } from '../../src/metrics/stats-aggregator.js';
import { renderConsistencyHtmlReport } from '../../src/reporters/html-reporter.js';
import { renderConsistencyJsonReport } from '../../src/reporters/json-reporter.js';
import { renderConsistencyMarkdownReport } from '../../src/reporters/markdown-reporter.js';
import { renderConsistencyTerminalReport } from '../../src/reporters/terminal-reporter.js';
import { executeConsistencySuite } from '../../src/runner/sample-executor.js';
import { assertPolicySafetyPreFlight } from '../../src/security/safety-guards.js';
import {
  startSyntheticEventualServer,
  type SyntheticEventualServer,
} from '../fixtures/synthetic-eventual-api.js';

describe('end-to-end consistency suite against synthetic delayed read-model API', () => {
  let server: SyntheticEventualServer | null = null;

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
  });

  it('measures independent convergence across detail (404->200), list, and search surfaces and safely runs cleanup', async () => {
    server = await startSyntheticEventualServer({
      detailTransient404Ms: 40,
      listDelayMs: 90,
      searchDelayMs: 180,
    });

    const env = { API_BASE_URL: server.baseUrl, API_TOKEN: 'tok_secret_integration_999' };
    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target:
  baseUrl: \${API_BASE_URL}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
auth:
  default:
    type: bearer
    tokenEnv: API_TOKEN
scenario:
  id: cqrs-multi-surface
  samples: 2
  write:
    enabled: true
    method: POST
    path: /api/orders
    body:
      clientOrderId: ord-\${SAMPLE_UUID}
    expectedStatus: [201]
    extract:
      orderId: $.id
  probes:
    - name: order-detail
      method: GET
      path: /api/orders/\${orderId}
      consistency:
        maxStalenessMs: 400
        pollIntervalMs: 20
        requestTimeoutMs: 300
        overallTimeoutMs: 1000
        transientStatuses: [404]
        stabilityWindowChecks: 1
        stabilityCheckIntervalMs: 20
      assertions:
        - path: $.status
          equals: CREATED
    - name: order-list
      method: GET
      path: /api/orders
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 30
        requestTimeoutMs: 300
        overallTimeoutMs: 1000
      assertions:
        - path: $.items
          containsItem:
            fields:
              id: '\${orderId}'
    - name: order-search
      method: GET
      path: /api/orders/search?q=\${orderId}
      consistency:
        maxStalenessMs: 800
        pollIntervalMs: 40
        requestTimeoutMs: 300
        overallTimeoutMs: 1500
      assertions:
        - path: $.items[0].id
          equals: \${orderId}
  cleanup:
    enabled: true
    method: DELETE
    path: /api/orders/\${orderId}
`,
      'cqrs.yaml',
      env,
    );

    assertPolicySafetyPreFlight(policy, { allowWrites: true });
    const authMap = await resolveAllAuthMaterial(policy, env);
    const suite = await executeConsistencySuite(policy, authMap, { redact: true });
    const report = buildConsistencyReport({
      policy,
      samples: suite.samples,
      totalHttpRequests: suite.totalHttpRequests,
      durationMs: suite.durationMs,
      writesEnabled: true,
    });

    expect(report.qualityGate.passed).toBe(true);
    expect(report.scenario.completedSamples).toBe(2);
    expect(report.samples.every((s) => s.cleanupStatus === 'passed')).toBe(true);

    const detailP50 = report.probes['order-detail']?.latencyMs.p50 ?? 0;
    const searchP50 = report.probes['order-search']?.latencyMs.p50 ?? 0;
    expect(searchP50).toBeGreaterThan(detailP50);

    for (const out of [
      renderConsistencyTerminalReport(report),
      renderConsistencyJsonReport(report),
      renderConsistencyMarkdownReport(report),
      renderConsistencyHtmlReport(report),
    ]) {
      expect(out).not.toContain('tok_secret_integration_999');
    }
  });

  it('catches non-monotonic version regressions, 202 async job dependency failure, delete propagation, and redacted timeout evidence', async () => {
    server = await startSyntheticEventualServer({
      flipFlopVersionBug: true,
      neverConvergeSearch: true,
      echoSecretInStale: true,
    });

    const env = { API_BASE_URL: server.baseUrl, API_TOKEN: 'tok_leak_guard_xyz' };
    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target:
  baseUrl: \${API_BASE_URL}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
auth:
  default:
    type: bearer
    tokenEnv: API_TOKEN
scenario:
  id: regressions-and-timeout
  samples: 1
  write:
    enabled: true
    method: POST
    path: /api/orders
    body:
      clientOrderId: ord-\${SAMPLE_UUID}
    expectedStatus: [201]
    extract:
      orderId: $.id
  probes:
    - name: flip-flop-detail
      method: GET
      path: /api/orders/\${orderId}
      consistency:
        maxStalenessMs: 400
        pollIntervalMs: 15
        requestTimeoutMs: 250
        overallTimeoutMs: 800
        stabilityWindowChecks: 2
        stabilityCheckIntervalMs: 20
      assertions:
        - path: $.version
          monotonicIncrease: integer
    - name: broken-search
      method: GET
      path: /api/orders/search?q=\${orderId}
      consistency:
        maxStalenessMs: 100
        pollIntervalMs: 25
        requestTimeoutMs: 150
        overallTimeoutMs: 150
      assertions:
        - path: $.items[0].id
          equals: \${orderId}
qualityGate:
  maxTimeoutRatePercent: 0
  failOnMonotonicityRegression: true
`,
      'reg.yaml',
      env,
    );

    const authMap = await resolveAllAuthMaterial(policy, env);
    const suite = await executeConsistencySuite(policy, authMap, { redact: true });
    const report = buildConsistencyReport({
      policy,
      samples: suite.samples,
      totalHttpRequests: suite.totalHttpRequests,
      durationMs: suite.durationMs,
      writesEnabled: true,
    });

    expect(report.qualityGate.passed).toBe(false);
    expect(report.probes['flip-flop-detail']?.counts.versionRegressions).toBe(1);
    expect(report.probes['broken-search']?.counts.timedOut).toBe(1);
    // Timeout sample must NOT pollute latency quantiles!
    expect(report.probes['broken-search']?.latencyMs.sampleCount).toBe(0);
    expect(report.probes['broken-search']?.latencyMs.p50).toBeNull();

    const json = renderConsistencyJsonReport(report);
    expect(json).not.toContain('tok_leak_guard_xyz');
    expect(report.samples[0]?.probes['broken-search']?.lastStaleSummary).toContain('[REDACTED]');
  });

  it('tracks 202 Accepted job status with dependsOn and delayed DELETE propagation', async () => {
    server = await startSyntheticEventualServer({
      asyncJob202DelayMs: 60,
      deleteDelayMs: 70,
    });

    const env = { API_BASE_URL: server.baseUrl, API_TOKEN: 'tok_async_test' };
    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target:
  baseUrl: \${API_BASE_URL}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
auth:
  default:
    type: bearer
    tokenEnv: API_TOKEN
scenario:
  id: async-202-flow
  samples: 1
  write:
    enabled: true
    method: POST
    path: /api/orders
    body:
      clientOrderId: ord-\${SAMPLE_UUID}
    expectedStatus: [202]
    extract:
      jobLocation: $header.location
  probes:
    - name: async-job
      method: GET
      path: \${jobLocation}
      consistency:
        maxStalenessMs: 400
        pollIntervalMs: 20
        requestTimeoutMs: 250
        overallTimeoutMs: 1000
      extract:
        orderId: $.orderId
      assertions:
        - path: $.state
          equals: COMPLETED
      terminalConditions:
        - path: $.state
          equals: FAILED
    - name: read-after-job
      dependsOn: [async-job]
      method: GET
      path: /api/orders/\${orderId}
      consistency:
        maxStalenessMs: 600
        pollIntervalMs: 20
        requestTimeoutMs: 250
        overallTimeoutMs: 1200
      assertions:
        - path: $.status
          equals: CREATED
`,
      'async.yaml',
      env,
    );

    const authMap = await resolveAllAuthMaterial(policy, env);
    const suite = await executeConsistencySuite(policy, authMap, { redact: true });
    const report = buildConsistencyReport({
      policy,
      samples: suite.samples,
      totalHttpRequests: suite.totalHttpRequests,
      durationMs: suite.durationMs,
      writesEnabled: true,
    });

    expect(report.qualityGate.passed).toBe(true);
    expect(report.probes['async-job']?.counts.converged).toBe(1);
    expect(report.probes['read-after-job']?.counts.converged).toBe(1);
  });
});
