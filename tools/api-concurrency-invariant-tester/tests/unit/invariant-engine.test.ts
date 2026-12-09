import { describe, expect, it } from 'vitest';
import type { OperationRecord } from '../../src/domain/types.js';
import { computeLatencyDistribution } from '../../src/metrics/percentile.js';
import { extractJsonPathValues } from '../../src/verifier/assertions.js';
import { evaluateInvariants } from '../../src/verifier/invariant-engine.js';

function makeOp(
  opId: string,
  classification: OperationRecord['classification'],
  extra: Partial<OperationRecord> = {},
): OperationRecord {
  return {
    opId,
    workerIndex: 0,
    iterationIndex: 0,
    invokedAtMs: 10,
    completedAtMs: 25,
    latencyMs: 15,
    httpStatus: classification === 'ACCEPTED' ? 201 : 409,
    classification,
    extracted: {},
    ...extra,
  };
}

describe('invariant-engine and JSONPath assertions', () => {
  it('evaluates max-successful-operations and numeric-minimum', () => {
    const ops = [makeOp('w0-i0', 'ACCEPTED'), makeOp('w1-i0', 'ACCEPTED')];
    const results = evaluateInvariants(
      [
        { name: 'max-1', type: 'max-successful-operations', maximum: 1 },
        {
          name: 'non-negative',
          type: 'numeric-minimum',
          source: 'finalState',
          path: '$.available',
          minimum: 0,
        },
      ],
      {
        operations: ops,
        initialStateJson: { available: 1 },
        initialStateHasJson: true,
        finalStateJson: { available: -1 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );

    expect(results[0]?.passed).toBe(false);
    expect(results[1]?.passed).toBe(false);
  });

  it('evaluates balance-conservation accurately', () => {
    const passRes = evaluateInvariants(
      [
        {
          name: 'wallet-conservation',
          type: 'balance-conservation',
          path: '$.balance',
          deltaPerAcceptedOperation: -60,
        },
      ],
      {
        operations: [makeOp('w0-i0', 'ACCEPTED'), makeOp('w1-i0', 'EXPECTED_CONFLICT')],
        initialStateJson: { balance: 100 },
        initialStateHasJson: true,
        finalStateJson: { balance: 40 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );
    expect(passRes[0]?.passed).toBe(true);

    const mismatchRes = evaluateInvariants(
      [
        {
          name: 'wallet-conservation',
          type: 'balance-conservation',
          path: '$.balance',
          deltaPerAcceptedOperation: -60,
        },
      ],
      {
        operations: [makeOp('w0-i0', 'ACCEPTED'), makeOp('w1-i0', 'ACCEPTED')],
        initialStateJson: { balance: 100 },
        initialStateHasJson: true,
        finalStateJson: { balance: 40 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );
    expect(mismatchRes[0]?.passed).toBe(false);
  });

  it('prevents silent false-passes in idempotency-consistency, unique-values, and state-transition', () => {
    const opsWithoutExtract = [
      makeOp('w0-i0', 'ACCEPTED', { idempotencyKey: 'k1', extracted: {} }),
      makeOp('w1-i0', 'ACCEPTED', { idempotencyKey: 'k1', extracted: {} }),
    ];

    const res = evaluateInvariants(
      [
        { name: 'idem-missing', type: 'idempotency-consistency', extractKey: 'resultId' },
        {
          name: 'uniq-missing',
          type: 'unique-values',
          source: 'acceptedResponses',
          extractKey: 'orderId',
        },
        {
          name: 'transition-no-initial',
          type: 'state-transition',
          path: '$.status',
          allowedFrom: ['pending'],
          allowedTo: ['confirmed'],
        },
        {
          name: 'effect-missing-path',
          type: 'no-duplicate-logical-effect',
          path: '$.missingCount',
          maximumEffects: 1,
        },
      ],
      {
        operations: opsWithoutExtract,
        initialStateJson: undefined,
        initialStateHasJson: false,
        finalStateJson: { status: 'confirmed' },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );

    expect(res[0]?.passed).toBe(false);
    expect(res[0]?.inconclusive).toBe(true);
    expect(res[1]?.passed).toBe(false);
    expect(res[1]?.inconclusive).toBe(true);
    expect(res[2]?.passed).toBe(false);
    expect(res[2]?.inconclusive).toBe(true);
    expect(res[3]?.passed).toBe(false);
    expect(res[3]?.inconclusive).toBe(true);
  });

  it('supports wildcard projection in unique-values and quoted-dot JSONPath + json-assertion headers/runtimeVars', () => {
    const quoted = extractJsonPathValues(
      { 'user.profile': { 'item.id': 99 } },
      "$['user.profile']['item.id']",
    );
    expect(quoted.found).toBe(true);
    expect(quoted.values).toEqual([99]);

    const res = evaluateInvariants(
      [
        {
          name: 'unique-order-ids',
          type: 'unique-values',
          source: 'finalState',
          path: '$.orders[*].orderId',
        },
        {
          name: 'header-and-var-check',
          type: 'json-assertion',
          source: 'finalState',
          assertion: { header: 'x-request-id', equals: '${EXPECTED_REQ_ID}' },
        },
      ],
      {
        operations: [makeOp('w0-i0', 'ACCEPTED')],
        initialStateJson: undefined,
        initialStateHasJson: false,
        finalState: {
          executed: true,
          passed: true,
          status: 200,
          bodySummary: null,
          extracted: {},
          errorMessage: null,
        },
        finalStateHeaders: { 'x-request-id': 'req-42' },
        finalStateJson: { orders: [{ orderId: 'o1' }, { orderId: 'o1' }] },
        finalStateHasJson: true,
        reconcileEffectCount: null,
        runtimeVars: { EXPECTED_REQ_ID: 'req-42' },
      },
    );

    expect(res[0]?.passed).toBe(false);
    expect(res[0]?.inconclusive).toBeUndefined();
    expect(res[1]?.passed).toBe(true);
  });

  it('omits p90/p95 percentiles when sample count is below threshold', () => {
    const small = computeLatencyDistribution([10, 20, 30, 40, 50]);
    expect(small.p50).toBe(30);
    expect(small.p90).toBeNull();
    expect(small.p95).toBeNull();
    expect(small.omittedPercentiles.length).toBe(2);

    const large = computeLatencyDistribution(Array.from({ length: 20 }, (_, i) => (i + 1) * 5));
    expect(large.p90).toBe(90);
    expect(large.p95).toBe(95);
    expect(large.omittedPercentiles.length).toBe(0);
  });
});
