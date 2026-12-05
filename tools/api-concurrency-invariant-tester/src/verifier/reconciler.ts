import type { OperationRecord, ReconcileConfig } from '../domain/types.js';
import { extractJsonPathValues } from './assertions.js';
import { dispatchSpecRequest, type ExecutedRequestContext } from './state-fetcher.js';

export interface ReconciliationResult {
  summary: {
    unknownCount: number;
    resolvedCount: number;
    observedEffectCount: number | null;
  };
  parsedJson: unknown;
  hasValidJson: boolean;
}

function isUnknownOutcome(op: OperationRecord): boolean {
  return (
    op.classification === 'TIMEOUT' ||
    op.classification === 'TRANSPORT_ERROR' ||
    op.classification === 'MALFORMED_RESPONSE'
  );
}

export async function reconcileUnknownOutcomes(
  operations: OperationRecord[],
  reconcileConfig: ReconcileConfig | undefined,
  ctx: ExecutedRequestContext,
): Promise<ReconciliationResult> {
  const unknownOps = operations.filter(isUnknownOutcome);
  if (!reconcileConfig) {
    return {
      summary: {
        unknownCount: unknownOps.length,
        resolvedCount: 0,
        observedEffectCount: null,
      },
      parsedJson: undefined,
      hasValidJson: false,
    };
  }

  const res = await dispatchSpecRequest(reconcileConfig.request, ctx);
  if (
    res.transportError !== null ||
    res.status === null ||
    !reconcileConfig.expectedStatus.includes(res.status) ||
    !res.hasValidJson
  ) {
    for (const op of unknownOps) {
      op.reconciledOutcome = 'unresolved';
    }
    return {
      summary: {
        unknownCount: unknownOps.length,
        resolvedCount: 0,
        observedEffectCount: null,
      },
      parsedJson: res.parsedJson,
      hasValidJson: res.hasValidJson,
    };
  }

  let observedEffectCount: number | null = null;
  if (reconcileConfig.effectCountPath) {
    const extracted = extractJsonPathValues(res.parsedJson, reconcileConfig.effectCountPath);
    const val = extracted.values[0];
    if (extracted.found) {
      if (typeof val === 'number' && Number.isFinite(val)) {
        observedEffectCount = val;
      } else if (Array.isArray(val)) {
        observedEffectCount = val.length;
      }
    }
  }

  const acceptedCount = operations.filter((op) => op.classification === 'ACCEPTED').length;
  let resolvedCount = 0;

  if (observedEffectCount !== null && unknownOps.length > 0) {
    const extraEffects = observedEffectCount - acceptedCount;
    if (extraEffects <= 0) {
      for (const op of unknownOps) {
        op.reconciledOutcome = 'not_applied';
        resolvedCount += 1;
      }
    } else if (extraEffects >= unknownOps.length) {
      for (const op of unknownOps) {
        op.reconciledOutcome = 'applied';
        resolvedCount += 1;
      }
    } else {
      for (const op of unknownOps) {
        op.reconciledOutcome = 'unresolved';
      }
    }
  } else {
    for (const op of unknownOps) {
      op.reconciledOutcome = 'unresolved';
    }
  }

  return {
    summary: {
      unknownCount: unknownOps.length,
      resolvedCount,
      observedEffectCount,
    },
    parsedJson: res.parsedJson,
    hasValidJson: res.hasValidJson,
  };
}
