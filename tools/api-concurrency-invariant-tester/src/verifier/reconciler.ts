import type { InvariantRuleConfig, OperationRecord, ReconcileConfig } from '../domain/types.js';
import { extractJsonPathValues } from './assertions.js';
import {
  abortableDelay,
  dispatchSpecRequest,
  type ExecutedRequestContext,
} from './state-fetcher.js';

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
  if (op.notSent) {
    // Never released to the server: the outcome is known (not applied).
    return false;
  }
  return (
    op.classification === 'TIMEOUT' ||
    op.classification === 'TRANSPORT_ERROR' ||
    op.classification === 'MALFORMED_RESPONSE'
  );
}

function extractCountFromResponse(
  parsedJson: unknown,
  effectCountPath: string | undefined,
): number | null {
  if (!effectCountPath) {
    return null;
  }
  const extracted = extractJsonPathValues(parsedJson, effectCountPath);
  const val = extracted.values[0];
  if (!extracted.found) {
    return null;
  }
  if (typeof val === 'number' && Number.isFinite(val)) {
    return val;
  }
  if (Array.isArray(val)) {
    return val.length;
  }
  return null;
}

export async function reconcileUnknownOutcomes(
  operations: OperationRecord[],
  reconcileConfig: ReconcileConfig | undefined,
  ctx: ExecutedRequestContext,
  invariants: InvariantRuleConfig[] = [],
): Promise<ReconciliationResult> {
  const unknownOps = operations.filter(isUnknownOutcome);
  const needsReconcileForInvariant = invariants.some(
    (inv) => inv.type === 'no-duplicate-logical-effect' && !inv.path,
  );

  if (!reconcileConfig || (unknownOps.length === 0 && !needsReconcileForInvariant)) {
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

  if (reconcileConfig.settleDelayMs && reconcileConfig.settleDelayMs > 0) {
    const proceeded = await abortableDelay(reconcileConfig.settleDelayMs, ctx.signal);
    if (!proceeded) {
      for (const op of unknownOps) {
        op.reconciledOutcome = 'unresolved';
      }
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
  }

  const pollDeadlineMs = reconcileConfig.poll
    ? performance.now() + reconcileConfig.poll.timeoutMs
    : 0;

  let res = await dispatchSpecRequest(reconcileConfig.request, ctx);
  while (reconcileConfig.poll && !ctx.signal?.aborted && performance.now() < pollDeadlineMs) {
    const okStatus =
      res.transportError === null &&
      res.status !== null &&
      reconcileConfig.expectedStatus.includes(res.status) &&
      res.hasValidJson;
    const count = okStatus
      ? extractCountFromResponse(res.parsedJson, reconcileConfig.effectCountPath)
      : null;
    const acceptedCount = operations.filter((op) => op.classification === 'ACCEPTED').length;
    if (okStatus && (count === null || count > acceptedCount || unknownOps.length === 0)) {
      break;
    }
    const waitMs = Math.min(
      reconcileConfig.poll.intervalMs,
      Math.max(1, Math.round(pollDeadlineMs - performance.now())),
    );
    const proceeded = await abortableDelay(waitMs, ctx.signal);
    if (!proceeded) {
      break;
    }
    res = await dispatchSpecRequest(reconcileConfig.request, ctx);
  }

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

  const observedEffectCount = extractCountFromResponse(
    res.parsedJson,
    reconcileConfig.effectCountPath,
  );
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
    } else if (
      reconcileConfig.expectSingleEffect &&
      extraEffects === 1 &&
      unknownOps.length === 1
    ) {
      const firstUnknown = unknownOps[0];
      if (firstUnknown) {
        firstUnknown.reconciledOutcome = 'applied';
        resolvedCount = 1;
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
