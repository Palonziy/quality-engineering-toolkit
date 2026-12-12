import http2 from 'node:http2';
import { describeInvalidHeaders } from '../config/header-rules.js';
import type { AllowedEnvironment, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import {
  computeReleaseSpreadMs,
  emptyDispatchResult,
  notFormedOutcome,
  waitOrAbort,
  type BatchDispatchOutcome,
  type BatchHttpRequestItem,
} from './batch-types.js';
import {
  createPinnedLookup,
  decompressBoundedBody,
  getSniServername,
  type HttpDispatchResult,
  type LoadedTlsOptions,
  tryParseJsonBody,
} from './http1-client.js';

export type { BatchHttpRequestItem } from './batch-types.js';

export interface Http2BatchOptions {
  safety: SafetyConfig;
  environment: AllowedEnvironment;
  tlsOptions?: LoadedTlsOptions;
  signal?: AbortSignal;
  /** Pause between "all prefixes written" and the release. */
  preFlushDelayMs?: number;
  /** Deadline for the session, the server SETTINGS and every stream prefix. */
  barrierTimeoutMs?: number;
  pinnedAddress?: VerifiedTargetAddress | null;
}

interface StreamParticipant {
  index: number;
  item: BatchHttpRequestItem;
  stream: http2.ClientHttp2Stream;
  finalChunk: Buffer | null;
  staged: boolean;
  released: boolean;
  settled: boolean;
  invokedAtMs: number;
  flushedAtMs?: number;
  timer?: NodeJS.Timeout;
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  chunks: Buffer[];
  bytesReceived: number;
  truncated: boolean;
  result?: HttpDispatchResult;
}

function describeHandshakeFailure(err: unknown, sawRemoteSettings: boolean): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (sawRemoteSettings) {
    return raw;
  }
  return `Target did not complete an HTTP/2 handshake (${raw}). It probably only speaks HTTP/1.1: use releaseMode "http1-last-byte" or "barrier" for this target.`;
}

/**
 * HTTP/2 single-packet release.
 *
 * All requests are opened as streams on one connection with END_STREAM withheld (and the
 * final body byte, when there is a body). After every stream is staged, the final frames
 * are written inside one cork/uncork so they leave in a single TCP write.
 *
 * The server's SETTINGS frame is awaited first: streams beyond
 * SETTINGS_MAX_CONCURRENT_STREAMS would be queued by the client and released one by one as
 * earlier streams finish, which is the opposite of a synchronised release. In that case
 * nothing is sent and the barrier is reported as not formed.
 */
export async function executeHttp2SinglePacketBatch(
  items: BatchHttpRequestItem[],
  options: Http2BatchOptions,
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

  const failAll = (message: string, timedOut = false): BatchDispatchOutcome => {
    const culprits = new Map<number, HttpDispatchResult>();
    for (let i = 0; i < items.length; i += 1) {
      culprits.set(i, emptyDispatchResult({ transportError: message, timedOut, notSent: true }));
    }
    return notFormedOutcome(items.length, 0, message, culprits);
  };

  const originUrl = new URL(firstItem.url);
  let pinned: VerifiedTargetAddress | null;
  try {
    for (const item of items) {
      assertUrlSafetyPreFlight(item.url, options.safety, options.environment, 'http2 batch');
      const headerProblem = describeInvalidHeaders(item.headers);
      if (headerProblem) {
        throw new Error(headerProblem);
      }
      if (new URL(item.url).origin !== originUrl.origin) {
        throw new Error('all requests of a batch must target the same origin');
      }
    }
    pinned =
      options.pinnedAddress !== undefined
        ? options.pinnedAddress
        : await verifyTargetAddressPreConnect(firstItem.url, options.safety, options.environment);
  } catch (err) {
    return failAll(err instanceof Error ? err.message : 'Pre-connect preparation failed');
  }

  const barrierTimeoutMs = options.barrierTimeoutMs ?? 5000;
  const stagingDeadlineMs = performance.now() + barrierTimeoutMs;
  const lookupFn = createPinnedLookup(pinned);
  const isHttps = originUrl.protocol === 'https:';
  const sniServername = isHttps ? getSniServername(originUrl.hostname) : undefined;

  const state: {
    phase: 'staging' | 'released' | 'aborted';
    sawRemoteSettings: boolean;
    failure: { index: number | null; message: string } | null;
    notify: (() => void) | null;
  } = { phase: 'staging', sawRemoteSettings: false, failure: null, notify: null };

  let session: http2.ClientHttp2Session;
  try {
    session = http2.connect(originUrl.origin, {
      ...(lookupFn ? { lookup: lookupFn } : {}),
      ...(isHttps
        ? {
            ...(sniServername !== undefined ? { servername: sniServername } : {}),
            rejectUnauthorized: options.tlsOptions?.rejectUnauthorized ?? true,
            ...(options.tlsOptions?.ca ? { ca: options.tlsOptions.ca } : {}),
            ...(options.tlsOptions?.cert ? { cert: options.tlsOptions.cert } : {}),
            ...(options.tlsOptions?.key ? { key: options.tlsOptions.key } : {}),
          }
        : {}),
    });
  } catch (err) {
    return failAll(describeHandshakeFailure(err, false));
  }

  const participants: StreamParticipant[] = [];
  const settleWaiters: Array<() => void> = [];

  const finishParticipant = (p: StreamParticipant, transportError: string | null): void => {
    if (p.settled) {
      return;
    }
    p.settled = true;
    if (p.timer) {
      clearTimeout(p.timer);
    }
    const decoded = decompressBoundedBody(
      Buffer.concat(p.chunks),
      p.headers['content-encoding'],
      options.safety.maxResponseBytes,
      p.truncated,
    );
    const { parsedJson, hasValidJson } = tryParseJsonBody(decoded.text);
    p.result = {
      status: p.status,
      headers: p.headers,
      setCookies: p.setCookies,
      bodyText: decoded.text,
      parsedJson,
      hasValidJson,
      bytesReceived: decoded.bytesReceived,
      timedOut: false,
      cancelled: false,
      truncated: decoded.truncated,
      transportError,
      invokedAtMs: p.invokedAtMs,
      completedAtMs: performance.now(),
      ...(p.flushedAtMs !== undefined ? { flushedAtMs: p.flushedAtMs } : {}),
    };
    for (const wake of settleWaiters.splice(0)) {
      wake();
    }
  };

  const failStaging = (index: number | null, message: string): void => {
    if (state.phase !== 'staging' || state.failure) {
      return;
    }
    state.failure = { index, message };
    state.notify?.();
  };

  const onSessionError = (err: unknown): void => {
    const message = describeHandshakeFailure(err, state.sawRemoteSettings);
    if (state.phase === 'staging') {
      failStaging(null, message);
      return;
    }
    for (const p of participants) {
      finishParticipant(p, message);
    }
  };
  const onSessionGoaway = (): void => {
    if (state.phase === 'staging') {
      failStaging(null, 'HTTP/2 session received GOAWAY before the release');
      return;
    }
    for (const p of participants) {
      finishParticipant(p, 'HTTP/2 session received GOAWAY');
    }
  };
  const onSessionClose = (): void => {
    if (state.phase === 'staging') {
      failStaging(
        null,
        describeHandshakeFailure(new Error('connection closed'), state.sawRemoteSettings),
      );
      return;
    }
    for (const p of participants) {
      finishParticipant(
        p,
        p.status === null ? 'HTTP/2 session closed before the response completed' : null,
      );
    }
  };
  session.on('error', onSessionError);
  session.on('goaway', onSessionGoaway);
  session.on('close', onSessionClose);

  const teardown = (): void => {
    session.off('goaway', onSessionGoaway);
    session.off('close', onSessionClose);
    // Keep an error listener attached: a late session error must never become an
    // unhandled 'error' event.
    if (!session.destroyed) {
      session.destroy();
    }
  };

  const waitForStaging = (
    isReady: () => boolean,
  ): Promise<'ready' | 'failed' | 'deadline' | 'aborted'> =>
    new Promise((resolve) => {
      let finished = false;
      const done = (outcome: 'ready' | 'failed' | 'deadline' | 'aborted'): void => {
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
      const deadline = setTimeout(
        () => {
          done('deadline');
        },
        Math.max(1, Math.round(stagingDeadlineMs - performance.now())),
      );
      state.notify = () => {
        if (state.failure) {
          done('failed');
        } else if (isReady()) {
          done('ready');
        }
      };
      options.signal?.addEventListener('abort', onAbort, { once: true });
      state.notify();
    });

  const abortStaging = (
    outcome: 'failed' | 'deadline' | 'aborted',
    deadlineReason: string,
  ): BatchDispatchOutcome => {
    state.phase = 'aborted';
    for (const p of participants) {
      if (!p.stream.closed && !p.stream.destroyed) {
        p.stream.close(http2.constants.NGHTTP2_CANCEL);
      }
    }
    teardown();
    const stagedCount = participants.filter((p) => p.staged).length;
    const failure = state.failure;
    if (outcome === 'aborted') {
      return notFormedOutcome(
        items.length,
        stagedCount,
        'run was cancelled while the batch was being staged',
      );
    }
    if (failure) {
      const culprits = new Map<number, HttpDispatchResult>();
      if (failure.index === null) {
        for (let i = 0; i < items.length; i += 1) {
          culprits.set(i, emptyDispatchResult({ transportError: failure.message, notSent: true }));
        }
      } else {
        culprits.set(
          failure.index,
          emptyDispatchResult({ transportError: failure.message, notSent: true }),
        );
      }
      const where =
        failure.index === null
          ? ''
          : `request ${String(failure.index + 1)} of ${String(items.length)}: `;
      return notFormedOutcome(items.length, stagedCount, `${where}${failure.message}`, culprits);
    }
    const culprits = new Map<number, HttpDispatchResult>();
    for (let i = 0; i < items.length; i += 1) {
      const p = participants[i];
      if (!p || !p.staged) {
        culprits.set(
          i,
          emptyDispatchResult({
            timedOut: true,
            notSent: true,
            transportError: `Did not reach the release barrier within ${String(barrierTimeoutMs)}ms (${deadlineReason})`,
          }),
        );
      }
    }
    return notFormedOutcome(
      items.length,
      stagedCount,
      `${deadlineReason} within barrierTimeoutMs (${String(barrierTimeoutMs)}ms)`,
      culprits,
    );
  };

  // ---- Stage 1: connection + the server's SETTINGS frame.
  session.once('remoteSettings', () => {
    state.sawRemoteSettings = true;
    state.notify?.();
  });
  const handshake = await waitForStaging(() => state.sawRemoteSettings);
  if (handshake !== 'ready') {
    return abortStaging(
      handshake,
      state.sawRemoteSettings
        ? 'HTTP/2 session was not ready'
        : 'no HTTP/2 SETTINGS frame was received from the server (it may only speak HTTP/1.1)',
    );
  }

  const maxConcurrent = session.remoteSettings.maxConcurrentStreams;
  if (typeof maxConcurrent === 'number' && items.length > maxConcurrent) {
    state.phase = 'aborted';
    teardown();
    return failAll(
      `Server allows ${String(maxConcurrent)} concurrent HTTP/2 streams (SETTINGS_MAX_CONCURRENT_STREAMS) but the scenario releases ${String(items.length)} at once; reduce concurrency.workers to ${String(maxConcurrent)} or use releaseMode "http1-last-byte"`,
    );
  }

  // ---- Stage 2: open every stream with END_STREAM (and the last body byte) withheld.
  for (const [index, item] of items.entries()) {
    const itemUrl = new URL(item.url);
    const reqHeaders: http2.OutgoingHttpHeaders = {
      ':method': item.method,
      ':path': `${itemUrl.pathname}${itemUrl.search}`,
    };
    for (const [k, v] of Object.entries(item.headers)) {
      reqHeaders[k.toLowerCase()] = v;
    }
    const bodyBuf =
      item.body !== undefined && item.body.length > 0 ? Buffer.from(item.body, 'utf8') : null;

    let stream: http2.ClientHttp2Stream;
    try {
      stream = session.request(reqHeaders, { endStream: false });
    } catch (err) {
      // session.request() throws synchronously for headers HTTP/2 forbids.
      failStaging(
        index,
        `HTTP/2 request could not be created: ${err instanceof Error ? err.message : String(err)}`,
      );
      break;
    }

    const p: StreamParticipant = {
      index,
      item,
      stream,
      finalChunk: bodyBuf ? bodyBuf.subarray(bodyBuf.byteLength - 1) : null,
      staged: false,
      released: false,
      settled: false,
      invokedAtMs: performance.now(),
      status: null,
      headers: {},
      setCookies: [],
      chunks: [],
      bytesReceived: 0,
      truncated: false,
    };
    participants.push(p);

    stream.on('response', (headers) => {
      const statusVal = headers[':status'];
      if (typeof statusVal === 'number') {
        p.status = statusVal;
      }
      for (const [k, v] of Object.entries(headers)) {
        if (k.startsWith(':') || v === undefined) {
          continue;
        }
        const lower = k.toLowerCase();
        if (lower === 'set-cookie') {
          const cookies = Array.isArray(v) ? v : [v];
          for (const cookie of cookies) {
            p.setCookies.push(cookie);
          }
          p.headers[lower] = cookies.join('; ');
        } else {
          p.headers[lower] = Array.isArray(v) ? v.join(', ') : v;
        }
      }
      if (!p.released) {
        failStaging(index, 'server responded before END_STREAM was released');
      }
    });

    stream.on('data', (chunk: Buffer) => {
      if (p.settled) {
        return;
      }
      p.bytesReceived += chunk.byteLength;
      if (p.bytesReceived > options.safety.maxResponseBytes) {
        const allowed = Math.max(
          0,
          options.safety.maxResponseBytes - (p.bytesReceived - chunk.byteLength),
        );
        if (allowed > 0) {
          p.chunks.push(chunk.subarray(0, allowed));
        }
        p.truncated = true;
        if (!stream.closed && !stream.destroyed) {
          stream.close(http2.constants.NGHTTP2_NO_ERROR);
        }
        finishParticipant(p, null);
        return;
      }
      p.chunks.push(chunk);
    });

    stream.on('end', () => {
      if (p.released) {
        finishParticipant(p, null);
      }
    });

    stream.on('close', () => {
      if (!p.released) {
        failStaging(index, 'stream was closed by the server before the release');
        return;
      }
      finishParticipant(
        p,
        p.status === null ? 'HTTP/2 stream closed before response completed' : null,
      );
    });

    stream.on('error', (err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      if (!p.released) {
        failStaging(index, `stream failed before the release: ${message}`);
        return;
      }
      finishParticipant(p, message);
    });

    const markStaged = (): void => {
      if (state.phase !== 'staging') {
        return;
      }
      p.staged = true;
      state.notify?.();
    };
    if (bodyBuf && bodyBuf.byteLength > 1) {
      stream.write(bodyBuf.subarray(0, bodyBuf.byteLength - 1), markStaged);
    } else if (typeof stream.id === 'number') {
      markStaged();
    } else {
      // Nothing to pre-send beyond HEADERS; staged once the stream id is assigned.
      stream.once('ready', markStaged);
    }
  }

  const staging = await waitForStaging(
    () => participants.length === items.length && participants.every((p) => p.staged),
  );
  let stagingOutcome: 'ready' | 'failed' | 'deadline' | 'aborted' = staging;
  if (stagingOutcome === 'ready') {
    const delay = options.preFlushDelayMs ?? 15;
    if (delay > 0) {
      const proceeded = await waitOrAbort(delay, options.signal);
      if (!proceeded) {
        stagingOutcome = 'aborted';
      } else if (state.failure) {
        stagingOutcome = 'failed';
      }
    }
  }
  if (stagingOutcome !== 'ready') {
    const stalled =
      participants.filter((p) => !p.staged).length + (items.length - participants.length);
    return abortStaging(
      stagingOutcome,
      `${String(stalled)} of ${String(items.length)} stream(s) were not staged`,
    );
  }

  // ---- Release: every final frame inside one cork/uncork => one TCP write.
  state.phase = 'released';
  const onAbortAfterRelease = (): void => {
    for (const p of participants) {
      if (!p.settled) {
        if (!p.stream.closed && !p.stream.destroyed) {
          p.stream.close(http2.constants.NGHTTP2_CANCEL);
        }
        finishParticipant(p, 'Request cancelled');
        if (p.result) {
          p.result.cancelled = true;
        }
      }
    }
  };
  options.signal?.addEventListener('abort', onAbortAfterRelease, { once: true });

  const rawSocket = session.socket as { cork?: () => void; uncork?: () => void } | undefined;
  rawSocket?.cork?.();
  try {
    for (const p of participants) {
      p.released = true;
      p.invokedAtMs = performance.now();
      const onFlushed = (): void => {
        p.flushedAtMs = performance.now();
        if (p.result) {
          p.result.flushedAtMs = p.flushedAtMs;
        }
      };
      if (p.finalChunk) {
        p.stream.end(p.finalChunk, onFlushed);
      } else {
        p.stream.end(onFlushed);
      }
    }
  } finally {
    rawSocket?.uncork?.();
  }

  for (const p of participants) {
    p.timer = setTimeout(() => {
      if (p.settled) {
        return;
      }
      if (!p.stream.closed && !p.stream.destroyed) {
        p.stream.close(http2.constants.NGHTTP2_CANCEL);
      }
      finishParticipant(p, `Request timed out after ${String(p.item.timeoutMs)}ms`);
      if (p.result) {
        p.result.timedOut = true;
      }
    }, p.item.timeoutMs);
  }

  await new Promise<void>((resolve) => {
    const check = (): void => {
      if (participants.every((p) => p.settled)) {
        resolve();
      } else {
        settleWaiters.push(check);
      }
    };
    check();
  });
  options.signal?.removeEventListener('abort', onAbortAfterRelease);
  state.phase = 'aborted';
  teardown();

  const results = participants.map(
    (p) => p.result ?? emptyDispatchResult({ transportError: 'Request did not complete' }),
  );
  return {
    results,
    barrier: {
      status: 'formed',
      expected: participants.length,
      staged: participants.length,
      releaseSpreadMs: computeReleaseSpreadMs(results),
    },
  };
}
