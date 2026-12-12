import net from 'node:net';
import tls from 'node:tls';
import { describeInvalidHeaders } from '../config/header-rules.js';
import type { AllowedEnvironment, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import type { RequestBudget } from './barrier.js';
import {
  computeReleaseSpreadMs,
  emptyDispatchResult,
  notFormedOutcome,
  type BatchDispatchOutcome,
  type BatchHttpRequestItem,
} from './batch-types.js';
import {
  createPinnedLookup,
  dispatchPinnedHttpRequest,
  getSniServername,
  type HttpDispatchResult,
  type LoadedTlsOptions,
} from './http1-client.js';

export interface PrewarmedBarrierOptions {
  safety: SafetyConfig;
  environment: AllowedEnvironment;
  tlsOptions?: LoadedTlsOptions;
  signal?: AbortSignal;
  /** Deadline for every connection (TCP + TLS) to be established. */
  barrierTimeoutMs?: number;
  pinnedAddress?: VerifiedTargetAddress | null;
  budget?: RequestBudget;
}

/**
 * `barrier` release with pre-warmed connections.
 *
 * One connection per request is fully established first (TCP handshake and, for https, the
 * TLS handshake). Only when all of them are ready are the requests written, in a single
 * synchronous loop. Without this step the "barrier" only synchronised the moment the
 * requests were queued: the first trial then paid one TCP/TLS handshake per request and
 * the requests reached the server tens of milliseconds apart.
 *
 * If a connection cannot be established before `barrierTimeoutMs`, nothing is sent and the
 * barrier is reported as not formed.
 */
export async function executePrewarmedBarrierBatch(
  items: BatchHttpRequestItem[],
  options: PrewarmedBarrierOptions,
): Promise<BatchDispatchOutcome> {
  const firstItem = items[0];
  if (!firstItem) {
    return {
      results: [],
      barrier: { status: 'formed', expected: 0, staged: 0, releaseSpreadMs: null },
    };
  }
  if (options.signal?.aborted) {
    return notFormedOutcome(items.length, 0, 'run was cancelled before the batch was staged');
  }

  const target = new URL(firstItem.url);
  let pinned: VerifiedTargetAddress | null;
  try {
    for (const item of items) {
      assertUrlSafetyPreFlight(item.url, options.safety, options.environment, 'http request');
      const headerProblem = describeInvalidHeaders(item.headers);
      if (headerProblem) {
        throw new Error(headerProblem);
      }
      if (new URL(item.url).origin !== target.origin) {
        throw new Error('all requests of a batch must target the same origin');
      }
    }
    pinned =
      options.pinnedAddress !== undefined
        ? options.pinnedAddress
        : await verifyTargetAddressPreConnect(firstItem.url, options.safety, options.environment);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Pre-connect preparation failed';
    const culprits = new Map<number, HttpDispatchResult>();
    for (let i = 0; i < items.length; i += 1) {
      culprits.set(i, emptyDispatchResult({ transportError: message, notSent: true }));
    }
    return notFormedOutcome(items.length, 0, message, culprits);
  }

  const isHttps = target.protocol === 'https:';
  const port = target.port ? Number(target.port) : isHttps ? 443 : 80;
  const sniServername = isHttps ? getSniServername(target.hostname) : undefined;
  const lookup = createPinnedLookup(pinned);
  const barrierTimeoutMs = options.barrierTimeoutMs ?? 5000;

  const state: {
    phase: 'staging' | 'released' | 'aborted';
    ready: number;
    failure: { index: number; message: string } | null;
    notify: (() => void) | null;
  } = { phase: 'staging', ready: 0, failure: null, notify: null };

  const readyFlags: boolean[] = items.map(() => false);
  const sockets: net.Socket[] = items.map((_item, index) => {
    const socket: net.Socket = isHttps
      ? tls.connect({
          host: target.hostname,
          port,
          ...(lookup ? { lookup } : {}),
          ...(sniServername !== undefined ? { servername: sniServername } : {}),
          ALPNProtocols: ['http/1.1'],
          rejectUnauthorized: options.tlsOptions?.rejectUnauthorized ?? true,
          ...(options.tlsOptions?.ca ? { ca: options.tlsOptions.ca } : {}),
          ...(options.tlsOptions?.cert ? { cert: options.tlsOptions.cert } : {}),
          ...(options.tlsOptions?.key ? { key: options.tlsOptions.key } : {}),
        })
      : net.connect({ host: target.hostname, port, ...(lookup ? { lookup } : {}) });
    socket.setNoDelay(true);

    const fail = (message: string): void => {
      if (state.phase !== 'staging' || state.failure) {
        return;
      }
      state.failure = { index, message };
      state.notify?.();
    };
    socket.once(isHttps ? 'secureConnect' : 'connect', () => {
      if (state.phase !== 'staging') {
        return;
      }
      readyFlags[index] = true;
      state.ready += 1;
      state.notify?.();
    });
    socket.on('error', (err) => {
      fail(`connection failed before the release: ${err.message}`);
    });
    socket.on('close', () => {
      fail('connection closed before the release');
    });
    return socket;
  });

  type StagingOutcome = 'ready' | 'failed' | 'deadline' | 'aborted';
  const stagingOutcome = await new Promise<StagingOutcome>((resolve) => {
    let finished = false;
    const done = (outcome: StagingOutcome): void => {
      if (finished) {
        return;
      }
      finished = true;
      clearTimeout(deadline);
      options.signal?.removeEventListener('abort', onAbort);
      state.notify = null;
      resolve(outcome);
    };
    const onAbort = (): void => {
      done('aborted');
    };
    const deadline = setTimeout(() => {
      done('deadline');
    }, barrierTimeoutMs);
    state.notify = () => {
      if (state.failure) {
        done('failed');
      } else if (state.ready === sockets.length) {
        done('ready');
      }
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    state.notify();
  });

  if (stagingOutcome !== 'ready') {
    state.phase = 'aborted';
    for (const socket of sockets) {
      socket.destroy();
    }
    const culprits = new Map<number, HttpDispatchResult>();
    const failure = state.failure;
    let reason: string;
    if (stagingOutcome === 'aborted') {
      reason = 'run was cancelled while connections were being established';
    } else if (failure) {
      reason = `request ${String(failure.index + 1)} of ${String(items.length)}: ${failure.message}`;
      culprits.set(
        failure.index,
        emptyDispatchResult({ transportError: failure.message, notSent: true }),
      );
    } else {
      const stalled = readyFlags.filter((ready) => !ready).length;
      reason = `${String(stalled)} of ${String(items.length)} connection(s) were not established within barrierTimeoutMs (${String(barrierTimeoutMs)}ms)`;
      readyFlags.forEach((ready, index) => {
        if (!ready) {
          culprits.set(
            index,
            emptyDispatchResult({
              timedOut: true,
              notSent: true,
              transportError: `Did not reach the release barrier within ${String(barrierTimeoutMs)}ms (connection not established)`,
            }),
          );
        }
      });
    }
    return notFormedOutcome(items.length, state.ready, reason, culprits);
  }

  // ---- Release: hand every request to its already-established connection in one loop.
  state.phase = 'released';
  const pending = items.map((item, index) => {
    const socket = sockets[index];
    return dispatchPinnedHttpRequest({
      url: item.url,
      method: item.method,
      headers: item.headers,
      ...(item.body !== undefined ? { body: item.body } : {}),
      timeoutMs: item.timeoutMs,
      safety: options.safety,
      environment: options.environment,
      pinnedAddress: pinned,
      ...(options.tlsOptions ? { tlsOptions: options.tlsOptions } : {}),
      ...(options.budget ? { budget: options.budget } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
      ...(socket ? { preconnectedSocket: socket } : {}),
    }).catch((err: unknown) =>
      emptyDispatchResult({
        transportError: err instanceof Error ? err.message : 'Request failed',
      }),
    );
  });
  const results = await Promise.all(pending);
  for (const socket of sockets) {
    socket.destroy();
  }
  return {
    results,
    barrier: {
      status: 'formed',
      expected: items.length,
      staged: items.length,
      releaseSpreadMs: computeReleaseSpreadMs(results),
    },
  };
}
