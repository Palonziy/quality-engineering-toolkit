import { describe, expect, it } from 'vitest';
import type { OperationRecord } from '../../src/domain/types.js';
import { computeLatencyDistribution } from '../../src/metrics/percentile.js';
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

describe('invariant-engine', () => {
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
    const ops = [makeOp('w0-i0', 'ACCEPTED'), makeOp('w1-i0', 'EXPECTED_CONFLICT')];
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
        operations: ops,
        initialStateJson: { balance: 100 },
        initialStateHasJson: true,
        finalStateJson: { balance: 40 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );
    expect(passRes[0]?.passed).toBe(true);

    const failRes = evaluateInvariants(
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
        finalStateJson: { balance: -20 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );
    expect(failRes[0]?.passed).toBe(true);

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

  it('detects duplicate extracted values and idempotency divergence', () => {
    const ops = [
      makeOp('w0-i0', 'ACCEPTED', {
        idempotencyKey: 'k1',
        extracted: { orderId: 'ord-1', resultId: 'ord-1' },
      }),
      makeOp('w1-i0', 'ACCEPTED', {
        idempotencyKey: 'k1',
        extracted: { orderId: 'ord-2', resultId: 'ord-2' },
      }),
    ];

    const res = evaluateInvariants(
      [
        {
          name: 'unique-orders',
          type: 'unique-values',
          source: 'acceptedResponses',
          extractKey: 'orderId',
        },
        {
          name: 'idem-same',
          type: 'idempotency-consistency',
          extractKey: 'resultId',
        },
      ],
      {
        operations: ops,
        initialStateJson: undefined,
        initialStateHasJson: false,
        finalStateJson: undefined,
        finalStateHasJson: false,
        reconcileEffectCount: null,
      },
    );

    expect(res[0]?.passed).toBe(true);
    expect(res[1]?.passed).toBe(false);
  });

  it('evaluates state-transition and no-duplicate-logical-effect', () => {
    const res = evaluateInvariants(
      [
        {
          name: 'valid-transition',
          type: 'state-transition',
          path: '$.status',
          allowedFrom: ['pending'],
          allowedTo: ['confirmed'],
        },
        {
          name: 'single-effect',
          type: 'no-duplicate-logical-effect',
          path: '$.orderCount',
          maximumEffects: 1,
        },
      ],
      {
        operations: [makeOp('w0-i0', 'ACCEPTED')],
        initialStateJson: { status: 'pending' },
        initialStateHasJson: true,
        finalStateJson: { status: 'confirmed', orderCount: 2 },
        finalStateHasJson: true,
        reconcileEffectCount: null,
      },
    );

    expect(res[0]?.passed).toBe(true);
    expect(res[1]?.passed).toBe(false);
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
