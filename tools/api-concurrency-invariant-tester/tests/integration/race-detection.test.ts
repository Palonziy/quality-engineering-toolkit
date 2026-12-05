import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseRacePolicyContent } from '../../src/config/policy-loader.js';
import { executeRaceSuite } from '../../src/scheduler/trial-runner.js';
import {
  startSyntheticRaceServer,
  type SyntheticRaceServerHandle,
} from '../fixtures/synthetic-race-api.js';

describe('integration: synthetic race detection', () => {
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

  it('detects wallet overdraw with balance-conservation across http1-last-byte', async () => {
    const policyText = `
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
`;
    const { policy } = parseRacePolicyContent(policyText, 'integration-test.yaml');

    server.setMode({ walletBuggy: true, deterministicRaceBarrierCount: 3 });
    const buggyReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(buggyReport.qualityGate.passed).toBe(false);

    server.setMode({ walletBuggy: false, deterministicRaceBarrierCount: 0 });
    const fixedReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(fixedReport.qualityGate.passed).toBe(true);
  });

  it('detects idempotency failure over http2-single-packet', async () => {
    const policyText = `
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
`;
    const { policy } = parseRacePolicyContent(policyText, 'integration-test.yaml');

    server.resetState();
    server.setMode({ idempotencyBuggy: true, deterministicRaceBarrierCount: 3 });
    const buggyReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(buggyReport.qualityGate.passed).toBe(false);

    server.resetState();
    server.setMode({ idempotencyBuggy: false, deterministicRaceBarrierCount: 0 });
    const fixedReport = await executeRaceSuite(policy, { allowWrites: true });
    expect(fixedReport.qualityGate.passed).toBe(true);
  });

  it('reconciles timed-out requests that actually committed server-side', async () => {
    const policyText = `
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
  setup:
    - method: POST
      path: /api/reset
      expectedStatus: [200]
  operation:
    method: POST
    path: /api/slow-commit
    timeoutMs: 60
    expectedSuccessStatuses: [201]
    expectedConflictStatuses: [409]
  reconcile:
    request:
      method: GET
      path: /api/slow-commit/status
    expectedStatus: [200]
    effectCountPath: $.appliedCount
  invariants:
    - name: at-most-one-commit
      type: max-successful-operations
      maximum: 1
`;
    server.setMode({ slowCommitDelayMs: 140 });
    const { policy } = parseRacePolicyContent(policyText, 'integration-test.yaml');
    const report = await executeRaceSuite(policy, { allowWrites: true });

    // Wait briefly so slow handler finishes cleanly before server close
    await new Promise<void>((resolve) => setTimeout(resolve, 160));
    const ops = report.trials[0]?.operations ?? [];
    expect(ops[0]?.classification).toBe('TIMEOUT');
    expect(report.trials[0]?.reconciliationSummary?.unknownCount).toBe(1);
    expect(report.trials[0]?.reconciliationSummary?.resolvedCount).toBe(1);
    expect(report.qualityGate.passed).toBe(true);
  });
});
