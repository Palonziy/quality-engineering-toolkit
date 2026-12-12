import net from 'node:net';
import tls from 'node:tls';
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
import { Http1ResponseParser } from './http1-response-parser.js';

/** Extra raw bytes tolerated above maxResponseBytes before decompression bounds apply. */
const RAW_BODY_SLACK_BYTES = 65536;

export interface Http1BatchOptions {
  safety: SafetyConfig;
  environment: AllowedEnvironment;
  tlsOptions?: LoadedTlsOptions;
  signal?: AbortSignal;
  /** Pause between "all prefixes written" and the release, so prefixes reach the server. */
  preFlushDelayMs?: number;
  /** Deadline for every participant to be staged. Independent of the request timeout. */
  barrierTimeoutMs?: number;
  /** Address validated by the caller; resolved (and validated) here when omitted. */
  pinnedAddress?: VerifiedTargetAddress | null;
}

export function buildRawHttp1RequestBuffer(item: BatchHttpRequestItem): Buffer {
  const parsed = new URL(item.url);
  const lines: string[] = [
    `${item.method} ${parsed.pathname}${parsed.search} HTTP/1.1`,
    `Host: ${parsed.host}`,
    'Connection: close',
  ];
  const bodyBuf = item.body !== undefined ? Buffer.from(item.body, 'utf8') : Buffer.alloc(0);
  for (const [k, v] of Object.entries(item.headers)) {
    lines.push(`${k}: ${v}`);
  }
  const requiresLength =
    bodyBuf.byteLength > 0 ||
    item.method === 'POST' ||
    item.method === 'PUT' ||
    item.method === 'PATCH';
  if (requiresLength) {
    lines.push(`Content-Length: ${String(bodyBuf.byteLength)}`);
  }
  const headerBuf = Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1');
  return bodyBuf.byteLength > 0 ? Buffer.concat([headerBuf, bodyBuf]) : headerBuf;
}

interface Participant {
  index: number;
  item: BatchHttpRequestItem;
  socket: net.Socket;
  parser: Http1ResponseParser;
  prefix: Buffer;
  lastByte: Buffer;
  staged: boolean;
  released: boolean;
  settled: boolean;
  invokedAtMs: number;
  flushedAtMs?: number;
  timer?: NodeJS.Timeout;
  result?: HttpDispatchResult;
}

/**
 * HTTP/1.1 last-byte synchronisation.
 *
 * Phase 1 (staging): one connection per request is opened and everything except the final
 * byte of each request is written. Staging has its own deadline (`barrierTimeoutMs`).
 * Phase 2 (release): only when EVERY participant is staged are the final bytes written, in
 * one synchronous loop. Request timeouts start at the release.
 *
 * If any participant fails, stalls or receives data before the release, the barrier is
 * reported as `not_formed` and nothing is released: firing the remaining requests one by
 * one at a deadline would be an unsynchronised burst reported as a synchronised one.
 */
export async function executeHttp1LastByteBatch(
  items: BatchHttpRequestItem[],
  options: Http1BatchOptions,
): Promise<BatchDispatchOutcome> {
  if (items.length === 0) {
    return {
      results: [],
      barrier: { status: 'formed', expected: 0, staged: 0, releaseSpreadMs: null },
    };
  }
  if (options.signal?.aborted) {
    return notFormedOutcome(items.length, 0, 'run was cancelled before the batch was staged');
  }

  const firstItem = items[0];
  if (!firstItem) {
    return notFormedOutcome(items.length, 0, 'batch is empty');
  }

  let pinned: VerifiedTargetAddress | null;
  const rawRequests: Buffer[] = [];
  try {
    for (const item of items) {
      assertUrlSafetyPreFlight(item.url, options.safety, options.environment, 'http1-last-byte');
      const headerProblem = describeInvalidHeaders(item.headers);
      if (headerProblem) {
        throw new Error(headerProblem);
      }
      if (new URL(item.url).origin !== new URL(firstItem.url).origin) {
        throw new Error('all requests of a batch must target the same origin');
      }
      rawRequests.push(buildRawHttp1RequestBuffer(item));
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

  const target = new URL(firstItem.url);
  const isHttps = target.protocol === 'https:';
  const port = target.port ? Number(target.port) : isHttps ? 443 : 80;
  const sniServername = isHttps ? getSniServername(target.hostname) : undefined;
  const lookup = createPinnedLookup(pinned);
  const barrierTimeoutMs = options.barrierTimeoutMs ?? 5000;
  const maxRawBodyBytes = options.safety.maxResponseBytes + RAW_BODY_SLACK_BYTES;

  const state: {
    phase: 'staging' | 'released' | 'aborted';
    stagedCount: number;
    failure: { index: number; message: string } | null;
    notify: (() => void) | null;
  } = { phase: 'staging', stagedCount: 0, failure: null, notify: null };
  const settleWaiters: Array<() => void> = [];

  const finishParticipant = (p: Participant, result: HttpDispatchResult): void => {
    if (p.settled) {
      return;
    }
    p.settled = true;
    if (p.timer) {
      clearTimeout(p.timer);
    }
    p.socket.destroy();
    p.result = {
      ...result,
      invokedAtMs: p.invokedAtMs,
      ...(p.flushedAtMs !== undefined ? { flushedAtMs: p.flushedAtMs } : {}),
    };
    for (const wake of settleWaiters.splice(0)) {
      wake();
    }
  };

  const failStaging = (p: Participant, message: string): void => {
    if (state.phase !== 'staging' || state.failure) {
      return;
    }
    state.failure = { index: p.index, message };
    state.notify?.();
  };

  const completeFromParser = (p: Participant): void => {
    const parsed = p.parser.result();
    const completedAtMs = performance.now();
    if (parsed.error !== null) {
      // An incomplete or malformed response is an unknown outcome, never a success: the
      // status line may say 201 while the body that proves it was cut off.
      finishParticipant(
        p,
        emptyDispatchResult({
          status: parsed.status,
          headers: parsed.headers,
          setCookies: parsed.setCookies,
          transportError: parsed.error,
          completedAtMs,
        }),
      );
      return;
    }
    const decoded = decompressBoundedBody(
      parsed.body,
      parsed.headers['content-encoding'],
      options.safety.maxResponseBytes,
      parsed.truncated,
    );
    const { parsedJson, hasValidJson } = tryParseJsonBody(decoded.text);
    finishParticipant(p, {
      status: parsed.status,
      headers: parsed.headers,
      setCookies: parsed.setCookies,
      bodyText: decoded.text,
      parsedJson,
      hasValidJson,
      bytesReceived: decoded.bytesReceived,
      timedOut: false,
      cancelled: false,
      truncated: decoded.truncated,
      transportError: null,
      invokedAtMs: p.invokedAtMs,
      completedAtMs,
    });
  };

  const participants: Participant[] = items.map((item, index) => {
    const rawReq = rawRequests[index] ?? Buffer.alloc(0);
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

    const p: Participant = {
      index,
      item,
      socket,
      parser: new Http1ResponseParser({ method: item.method, maxBodyBytes: maxRawBodyBytes }),
      prefix: rawReq.subarray(0, Math.max(0, rawReq.byteLength - 1)),
      lastByte: rawReq.subarray(Math.max(0, rawReq.byteLength - 1)),
      staged: false,
      released: false,
      settled: false,
      invokedAtMs: performance.now(),
    };

    socket.once(isHttps ? 'secureConnect' : 'connect', () => {
      if (state.phase !== 'staging' || p.settled) {
        return;
      }
      socket.write(p.prefix, (err) => {
        if (err || state.phase !== 'staging' || p.settled) {
          return;
        }
        p.staged = true;
        state.stagedCount += 1;
        state.notify?.();
      });
    });

    socket.on('data', (chunk: Buffer) => {
      if (p.settled) {
        return;
      }
      if (!p.released) {
        failStaging(p, 'server responded before the final byte was released');
        return;
      }
      p.parser.push(chunk);
      if (p.parser.done) {
        completeFromParser(p);
      }
    });

    socket.on('end', () => {
      if (p.settled) {
        return;
      }
      if (!p.released) {
        failStaging(p, 'server closed the connection before the release');
        return;
      }
      p.parser.end();
      completeFromParser(p);
    });

    socket.on('error', (err) => {
      if (p.settled) {
        return;
      }
      if (!p.released) {
        failStaging(p, `connection failed before the release: ${err.message}`);
        return;
      }
      finishParticipant(p, emptyDispatchResult({ transportError: err.message }));
    });

    socket.on('close', () => {
      if (p.settled) {
        return;
      }
      if (!p.released) {
        failStaging(p, 'connection closed before the release');
        return;
      }
      p.parser.end();
      completeFromParser(p);
    });

    return p;
  });

  const destroyAll = (): void => {
    for (const p of participants) {
      p.socket.destroy();
    }
  };

  // ---- Phase 1: wait until every participant is staged, one fails, or the deadline hits.
  const stagingStartMs = performance.now();
  type StagingOutcome = 'staged' | 'failed' | 'deadline' | 'aborted';
  let stagingOutcome = await new Promise<StagingOutcome>((resolve) => {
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
      } else if (state.stagedCount === participants.length) {
        done('staged');
      }
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    state.notify();
  });

  if (stagingOutcome === 'staged') {
    const delay = options.preFlushDelayMs ?? 10;
    if (delay > 0) {
      const proceeded = await waitOrAbort(delay, options.signal);
      if (!proceeded) {
        stagingOutcome = 'aborted';
      } else if (state.failure) {
        stagingOutcome = 'failed';
      }
    }
  }

  if (stagingOutcome !== 'staged') {
    state.phase = 'aborted';
    destroyAll();
    const failure = state.failure;
    const culprits = new Map<number, HttpDispatchResult>();
    let reason: string;
    if (stagingOutcome === 'aborted') {
      reason = 'run was cancelled while the batch was being staged';
    } else if (failure) {
      reason = `request ${String(failure.index + 1)} of ${String(participants.length)}: ${failure.message}`;
      culprits.set(
        failure.index,
        emptyDispatchResult({ transportError: failure.message, notSent: true }),
      );
    } else {
      const stalled = participants.filter((p) => !p.staged);
      reason = `${String(stalled.length)} of ${String(participants.length)} request(s) were not staged within barrierTimeoutMs (${String(barrierTimeoutMs)}ms)`;
      for (const p of stalled) {
        culprits.set(
          p.index,
          emptyDispatchResult({
            timedOut: true,
            notSent: true,
            transportError: `Did not reach the release barrier within ${String(barrierTimeoutMs)}ms (connection or request prefix stalled)`,
            invokedAtMs: stagingStartMs,
          }),
        );
      }
    }
    return notFormedOutcome(participants.length, state.stagedCount, reason, culprits);
  }

  // ---- Phase 2: release every final byte in one synchronous loop.
  state.phase = 'released';
  const onAbortAfterRelease = (): void => {
    for (const p of participants) {
      finishParticipant(
        p,
        emptyDispatchResult({ cancelled: true, transportError: 'Request cancelled' }),
      );
    }
  };
  options.signal?.addEventListener('abort', onAbortAfterRelease, { once: true });

  for (const p of participants) {
    p.released = true;
    p.invokedAtMs = performance.now();
    p.socket.write(p.lastByte, () => {
      p.flushedAtMs = performance.now();
      if (p.result) {
        p.result.flushedAtMs = p.flushedAtMs;
      }
    });
  }
  for (const p of participants) {
    p.timer = setTimeout(() => {
      finishParticipant(
        p,
        emptyDispatchResult({
          timedOut: true,
          transportError: `Request timed out after ${String(p.item.timeoutMs)}ms`,
        }),
      );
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
