import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RequestBudget } from '../../src/scheduler/barrier.js';
import { dispatchPinnedHttpRequest } from '../../src/scheduler/http1-client.js';
import { parseRacePolicyContent } from '../../src/config/policy-loader.js';
import { executeRaceSuite } from '../../src/scheduler/trial-runner.js';
import {
  startSyntheticRaceServer,
  type SyntheticRaceServerHandle,
} from '../fixtures/synthetic-race-api.js';

describe('integration: synthetic race detection, protocols, auth, and lifecycle', () => {
  let server: SyntheticRaceServerHandle;

  beforeAll(async () => {
    server = await startSyntheticRaceServer();
  });

  afterAll(async () => {
    await server.close();
  });

  it('detects inventory oversell race when server is buggy and passes when atomic', async () => {
    const policyText = `
version: 1
target:
  baseUrl: ${server.http1BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
  maxWorkers: 10
  maxTotalRequests: 200
scenario:
  id: inventory-oversell
  concurrency:
    workers: 4
    iterationsPerWorker: 1
    releaseMode: barrier
    synchronizedStart: true
    trials: 2
  setup:
    - name: reset-state
      method: POST
      path: /api/reset
      expectedStatus: [200]
  initialState:
    request:
      method: GET
      path: /api/inventory/sku-1
    expectedStatus: [200]
    assertions:
      - path: $.available
        equals: 1
  operation:
    method: POST
    path: /api/orders
    body:
      productId: sku-1
      quantity: 1
    expectedSuccessStatuses: [201]
    expectedConflictStatuses: [409]
  finalState:
    request:
      method: GET
      path: /api/inventory/sku-1
    expectedStatus: [200]
    assertions: []
  invariants:
    - name: inventory-never-negative
      type: numeric-minimum
      source: finalState
      path: $.available
      minimum: 0
    - name: at-most-one-order
      type: max-successful-operations
      maximum: 1
`;
    const { policy } = parseRacePolicyContent(policyText, 'integration-test.yaml');

    server.setMode({ inventoryBuggy: true, deterministicRaceBarrierCount: 4 });
    const buggyReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(buggyReport.qualityGate.passed).toBe(false);
    expect(buggyReport.correctness.invariantViolations).toBeGreaterThan(0);

    server.setMode({ inventoryBuggy: false, deterministicRaceBarrierCount: 0 });
    const fixedReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(fixedReport.qualityGate.passed).toBe(true);
    expect(fixedReport.correctness.invariantViolations).toBe(0);
  });

  it('supports hostname-based DNS pinning (localhost) over HTTP/1.1 barrier and HTTP/2 single-packet', async () => {
    const h1Policy = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http1LocalhostUrl}
  environment: local
safety:
  allowedHosts: [localhost]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
scenario:
  id: localhost-dns-h1
  concurrency:
    workers: 3
    releaseMode: barrier
    trials: 1
  setup:
    - method: POST
      path: /api/reset
      expectedStatus: [200]
  operation:
    method: POST
    path: /api/coupon/redeem
    expectedSuccessStatuses: [200]
    expectedConflictStatuses: [409]
  invariants:
    - name: at-most-one
      type: max-successful-operations
      maximum: 1
`,
      'localhost-h1.yaml',
    ).policy;

    server.setMode({ couponBuggy: false, deterministicRaceBarrierCount: 0 });
    const h1Report = await executeRaceSuite(h1Policy, { allowWrites: true });
    expect(h1Report.qualityGate.passed).toBe(true);

    const h2Policy = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http2LocalhostUrl}
  environment: local
safety:
  allowedHosts: [localhost]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
scenario:
  id: localhost-dns-h2
  concurrency:
    workers: 3
    releaseMode: http2-single-packet
    trials: 1
  operation:
    method: POST
    path: /api/coupon/redeem
    expectedSuccessStatuses: [200]
    expectedConflictStatuses: [409]
  invariants:
    - name: at-most-one
      type: max-successful-operations
      maximum: 1
`,
      'localhost-h2.yaml',
    ).policy;

    server.resetState();
    const h2Report = await executeRaceSuite(h2Policy, { allowWrites: true });
    expect(h2Report.qualityGate.passed).toBe(true);
  });

  it('populates WORKER_INDEX, OP_ID, authPool, and workerData per worker', async () => {
    server.resetState();
    const policy = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http1BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
auth:
  userA:
    type: bearer
    tokenEnv: USER_A_TOKEN
  userB:
    type: bearer
    tokenEnv: USER_B_TOKEN
scenario:
  id: worker-vars-auth-pool
  concurrency:
    workers: 2
    releaseMode: barrier
    trials: 1
  operation:
    method: POST
    path: /api/orders
    authPool: [userA, userB]
    workerData:
      - skuName: item-alpha
      - skuName: item-beta
    body:
      productId: \${skuName}-\${OP_ID}-\${WORKER_INDEX}
      quantity: 1
    expectedSuccessStatuses: [201]
    expectedConflictStatuses: [409]
  invariants:
    - name: min-zero
      type: min-successful-operations
      minimum: 0
`,
      'auth-pool.yaml',
      {
        USER_A_TOKEN: 'secret-token-alpha',
        USER_B_TOKEN: 'secret-token-beta',
      },
    ).policy;

    const report = await executeRaceSuite(policy, {
      allowWrites: true,
      env: {
        USER_A_TOKEN: 'secret-token-alpha',
        USER_B_TOKEN: 'secret-token-beta',
      },
    });
    expect(report.qualityGate.passed).toBe(true);

    const orderRequests = server.recordedRequests.filter((r) => r.path === '/api/orders');
    expect(orderRequests.length).toBe(2);
    const bodies = orderRequests.map((r) => r.body).join('|');
    expect(bodies).toContain('item-alpha-w0-i0-0');
    expect(bodies).toContain('item-beta-w1-i0-1');
    const authHeaders = orderRequests.map((r) => r.headers['authorization']);
    expect(authHeaders).toContain('Bearer secret-token-alpha');
    expect(authHeaders).toContain('Bearer secret-token-beta');
  });

  it('detects wallet overdraw with balance-conservation across http1-last-byte', async () => {
    const { policy } = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http1BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
scenario:
  id: wallet-withdraw-last-byte
  concurrency:
    workers: 3
    iterationsPerWorker: 1
    releaseMode: http1-last-byte
    trials: 1
  setup:
    - method: POST
      path: /api/reset
      expectedStatus: [200]
  initialState:
    request:
      method: GET
      path: /api/wallet
    expectedStatus: [200]
    assertions:
      - path: $.balance
        equals: 100
  operation:
    method: POST
    path: /api/wallet/withdraw
    body:
      amount: 60
    expectedSuccessStatuses: [200]
    expectedConflictStatuses: [409]
  finalState:
    request:
      method: GET
      path: /api/wallet
    expectedStatus: [200]
    assertions: []
  invariants:
    - name: non-negative-wallet
      type: numeric-minimum
      source: finalState
      path: $.balance
      minimum: 0
    - name: balance-conserved
      type: balance-conservation
      path: $.balance
      deltaPerAcceptedOperation: -60
`,
      'integration-test.yaml',
    );

    server.setMode({ walletBuggy: true, deterministicRaceBarrierCount: 3 });
    const buggyReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(buggyReport.qualityGate.passed).toBe(false);

    server.setMode({ walletBuggy: false, deterministicRaceBarrierCount: 0 });
    const fixedReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(fixedReport.qualityGate.passed).toBe(true);
  });

  it('detects idempotency failure over http2-single-packet', async () => {
    const { policy } = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http2BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
scenario:
  id: idempotency-h2
  concurrency:
    workers: 3
    iterationsPerWorker: 1
    releaseMode: http2-single-packet
    trials: 1
  operation:
    method: POST
    path: /api/orders
    body:
      productId: sku-1
      quantity: 1
    expectedSuccessStatuses: [200, 201]
    expectedConflictStatuses: [409]
    idempotency:
      mode: same-key
      headerName: Idempotency-Key
    extract:
      resultId: $.orderId
  invariants:
    - name: consistent-order-id
      type: idempotency-consistency
      extractKey: resultId
`,
      'integration-test.yaml',
    );

    server.resetState();
    server.setMode({ idempotencyBuggy: true, deterministicRaceBarrierCount: 3 });
    const buggyReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(buggyReport.qualityGate.passed).toBe(false);

    server.resetState();
    server.setMode({ idempotencyBuggy: false, deterministicRaceBarrierCount: 0 });
    const fixedReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(fixedReport.qualityGate.passed).toBe(true);
  });

  it('reconciles timed-out requests that committed server-side as applied and runs cleanup even on timeout', async () => {
    const { policy } = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http1BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
scenario:
  id: timeout-reconcile
  concurrency:
    workers: 1
    iterationsPerWorker: 1
    releaseMode: barrier
    trials: 1
    requestTimeoutMs: 60
    trialTimeoutMs: 5000
  setup:
    - method: POST
      path: /api/reset
      expectedStatus: [200]
  operation:
    method: POST
    path: /api/slow-commit
    expectedSuccessStatuses: [201]
    expectedConflictStatuses: [409]
  reconcile:
    request:
      method: GET
      path: /api/slow-commit/status
    expectedStatus: [200]
    settleDelayMs: 120
    effectCountPath: $.appliedCount
    expectSingleEffect: true
  invariants:
    - name: at-most-one-commit
      type: max-successful-operations
      maximum: 1
  cleanup:
    enabled: true
    method: DELETE
    path: /api/cleanup
    expectedStatus: [204]
`,
      'reconcile-test.yaml',
    );
    server.setMode({ slowCommitDelayMs: 100 });
    const report = await executeRaceSuite(policy, { allowWrites: true });

    const ops = report.trials[0]?.operations ?? [];
    expect(ops[0]?.classification).toBe('TIMEOUT');
    expect(ops[0]?.reconciledOutcome).toBe('applied');
    expect(report.trials[0]?.reconciliationSummary?.resolvedCount).toBe(1);
    expect(report.trials[0]?.cleanupStatus).toBe('passed');
    expect(report.qualityGate.passed).toBe(true);
  });

  it('handles 303 redirect body stripping, gzip decompression, and oauth2/login auth profiles', async () => {
    const safety = {
      allowedHosts: ['127.0.0.1'],
      allowPrivateNetworkHosts: true,
      allowHttpInsecure: true,
      followRedirects: 'same-origin-allowlisted' as const,
      maxWorkers: 5,
      maxTotalRequests: 20,
      maxResponseBytes: 1024 * 1024,
    };
    const budget = new RequestBudget(10);
    const redirectRes = await dispatchPinnedHttpRequest({
      url: `${server.http1BaseUrl}/api/redirect-303`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"secret":"payload"}',
      timeoutMs: 2000,
      safety,
      environment: 'local',
      budget,
    });
    expect(redirectRes.status).toBe(200);
    expect(redirectRes.parsedJson).toEqual({
      method: 'GET',
      hadBody: false,
      hadContentType: false,
    });

    const gzipRes = await dispatchPinnedHttpRequest({
      url: `${server.http1BaseUrl}/api/gzip`,
      method: 'GET',
      timeoutMs: 2000,
      safety,
      environment: 'local',
    });
    expect(gzipRes.status).toBe(200);
    expect(gzipRes.parsedJson).toEqual({ compressed: true, count: 42 });

    const oauthPolicy = parseRacePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.http1BaseUrl}
  environment: local
safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
auth:
  oauth:
    type: oauth2ClientCredentials
    tokenUrl: ${server.http1BaseUrl}/api/oauth/token
    clientIdEnv: OAUTH_ID
    clientSecretEnv: OAUTH_SECRET
scenario:
  id: oauth-check
  concurrency:
    workers: 1
    trials: 1
  operation:
    method: GET
    path: /api/auth-echo
    readOnly: true
    auth: oauth
    expectedSuccessStatuses: [200]
  invariants:
    - name: ok
      type: exact-successful-operations
      expected: 1
`,
      'oauth.yaml',
      { OAUTH_ID: 'cid', OAUTH_SECRET: 'csec' },
    ).policy;

    const oauthReport = await executeRaceSuite(oauthPolicy, {
      env: { OAUTH_ID: 'cid', OAUTH_SECRET: 'csec' },
    });
    expect(oauthReport.qualityGate.passed).toBe(true);
    expect(oauthReport.target.writesEnabled).toBe(false);
  });
});
