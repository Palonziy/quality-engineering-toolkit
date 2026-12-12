import type { HttpVerb } from '../domain/types.js';
import type { HttpDispatchResult } from './http1-client.js';

export interface BatchHttpRequestItem {
  url: string;
  method: HttpVerb;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
}

/**
 * Outcome of the release barrier for one synchronized batch.
 *
 * - `formed`: every participant was staged (connection established, and for last-byte /
 *   single-packet release the request prefix written) before the final bytes were released.
 * - `not_formed`: at least one participant could not be staged before the barrier deadline,
 *   failed, or settled early. NOTHING was released: the remaining requests were not sent.
 * - `disabled`: the batch was dispatched without synchronization (`synchronizedStart: false`).
 */
export interface BatchBarrierInfo {
  status: 'formed' | 'not_formed' | 'disabled';
  expected: number;
  staged: number;
  reason?: string;
  /**
   * Client-side release window in milliseconds: from the first final-write call to the last
   * write-completion callback. null when nothing was released.
   */
  releaseSpreadMs: number | null;
}

export interface BatchDispatchOutcome {
  results: HttpDispatchResult[];
  barrier: BatchBarrierInfo;
}

export function emptyDispatchResult(
  overrides: Partial<HttpDispatchResult> & { transportError: string | null },
): HttpDispatchResult {
  const now = performance.now();
  return {
    status: null,
    headers: {},
    setCookies: [],
    bodyText: '',
    parsedJson: undefined,
    hasValidJson: false,
    bytesReceived: 0,
    timedOut: false,
    cancelled: false,
    truncated: false,
    invokedAtMs: now,
    completedAtMs: now,
    ...overrides,
  };
}

/** Result for a request that was deliberately withheld because the barrier did not form. */
export function unsentResult(reason: string): HttpDispatchResult {
  return emptyDispatchResult({
    cancelled: true,
    notSent: true,
    transportError: `Not sent: ${reason}`,
  });
}

export function computeReleaseSpreadMs(results: HttpDispatchResult[]): number | null {
  const invoked: number[] = [];
  const flushed: number[] = [];
  for (const result of results) {
    if (result.notSent) {
      continue;
    }
    invoked.push(result.invokedAtMs);
    if (result.flushedAtMs !== undefined) {
      flushed.push(result.flushedAtMs);
    }
  }
  if (invoked.length === 0 || flushed.length === 0) {
    return null;
  }
  const spread = Math.max(...flushed) - Math.min(...invoked);
  return Math.max(0, Math.round(spread * 1000) / 1000);
}

/** Outcome used when a batch cannot be staged at all: no request is released. */
export function notFormedOutcome(
  itemCount: number,
  staged: number,
  reason: string,
  culprits: ReadonlyMap<number, HttpDispatchResult> = new Map(),
): BatchDispatchOutcome {
  const results: HttpDispatchResult[] = [];
  for (let i = 0; i < itemCount; i += 1) {
    results.push(culprits.get(i) ?? unsentResult(`release barrier did not form (${reason})`));
  }
  return {
    results,
    barrier: {
      status: 'not_formed',
      expected: itemCount,
      staged,
      reason,
      releaseSpreadMs: null,
    },
  };
}

/** Resolves after `ms`, or earlier (with false) when the signal aborts. */
export function waitOrAbort(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) {
    return Promise.resolve(false);
  }
  if (ms <= 0) {
    return Promise.resolve(true);
  }
  return new Promise<boolean>((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}
