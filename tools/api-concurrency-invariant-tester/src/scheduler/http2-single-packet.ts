import http2 from 'node:http2';
import type { AllowedEnvironment, HttpVerb, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import {
  createPinnedLookup,
  decompressBoundedBody,
  getSniServername,
  type HttpDispatchResult,
  type LoadedTlsOptions,
  tryParseJsonBody,
} from './http1-client.js';

export interface BatchHttpRequestItem {
  url: string;
  method: HttpVerb;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
}

interface PendingStreamController {
  finishWithError: (message: string) => void;
  closeStream: () => void;
  flushFinalPacket: () => void;
}

export async function executeHttp2SinglePacketBatch(
  items: BatchHttpRequestItem[],
  options: {
    safety: SafetyConfig;
    environment: AllowedEnvironment;
    tlsOptions?: LoadedTlsOptions;
    signal?: AbortSignal;
    preFlushDelayMs?: number;
  },
): Promise<HttpDispatchResult[]> {
  if (items.length === 0) {
    return [];
  }

  const firstItem = items[0];
  if (!firstItem) {
    return [];
  }

  const originUrl = new URL(firstItem.url);
  assertUrlSafetyPreFlight(firstItem.url, options.safety, options.environment, 'http2 batch');
  const pinned = await verifyTargetAddressPreConnect(
    firstItem.url,
    options.safety,
    options.environment,
  );

  if (options.signal?.aborted) {
    const now = performance.now();
    return items.map(() => ({
      status: null,
      headers: {},
      setCookies: [],
      bodyText: '',
      parsedJson: undefined,
      hasValidJson: false,
      bytesReceived: 0,
      timedOut: false,
      cancelled: true,
      truncated: false,
      transportError: 'Request aborted before HTTP/2 batch dispatch',
      invokedAtMs: now,
      completedAtMs: now,
    }));
  }

  const lookupFn = createPinnedLookup(pinned);
  const isHttps = originUrl.protocol === 'https:';
  const sniServername = isHttps ? getSniServername(originUrl.hostname) : undefined;

  const session = http2.connect(originUrl.origin, {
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

  try {
    await new Promise<void>((resolve, reject) => {
      let done = false;
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          reject(new Error('HTTP/2 session connect timed out'));
        }
      }, firstItem.timeoutMs);

      session.once('connect', () => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolve();
        }
      });
      session.once('error', (err: unknown) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  } catch (err) {
    session.destroy();
    const now = performance.now();
    const message = err instanceof Error ? err.message : 'HTTP/2 connection failed';
    return items.map(() => ({
      status: null,
      headers: {},
      setCookies: [],
      bodyText: '',
      parsedJson: undefined,
      hasValidJson: false,
      bytesReceived: 0,
      timedOut: message.includes('timed out'),
      cancelled: false,
      truncated: false,
      transportError: message,
      invokedAtMs: now,
      completedAtMs: now,
    }));
  }

  const controllers: PendingStreamController[] = [];

  const onSessionError = (err: unknown): void => {
    const msg = err instanceof Error ? err.message : 'HTTP/2 session error';
    for (const ctrl of controllers) {
      ctrl.finishWithError(msg);
    }
  };
  const onSessionGoaway = (): void => {
    for (const ctrl of controllers) {
      ctrl.finishWithError('HTTP/2 session received GOAWAY');
    }
  };
  session.on('error', onSessionError);
  session.on('goaway', onSessionGoaway);

  let releaseInvokedAtMs = performance.now();

  const streamPromises = items.map((item) => {
    return new Promise<HttpDispatchResult>((resolve) => {
      if (options.signal?.aborted) {
        const now = performance.now();
        resolve({
          status: null,
          headers: {},
          setCookies: [],
          bodyText: '',
          parsedJson: undefined,
          hasValidJson: false,
          bytesReceived: 0,
          timedOut: false,
          cancelled: true,
          truncated: false,
          transportError: 'Request aborted before HTTP/2 stream dispatch',
          invokedAtMs: now,
          completedAtMs: now,
        });
        return;
      }

      const itemUrl = new URL(item.url);
      const reqHeaders: http2.OutgoingHttpHeaders = {
        ':method': item.method,
        ':path': `${itemUrl.pathname}${itemUrl.search}`,
      };
      for (const [k, v] of Object.entries(item.headers)) {
        const lower = k.toLowerCase();
        if (lower === 'connection' || lower === 'host' || lower === 'content-length') {
          continue;
        }
        reqHeaders[lower] = v;
      }

      const bodyBuf =
        item.body !== undefined && item.body.length > 0 ? Buffer.from(item.body, 'utf8') : null;

      let settled = false;
      let timedOut = false;
      let cancelled = false;
      let truncated = false;
      let status: number | null = null;
      const respHeaders: Record<string, string> = {};
      const setCookies: string[] = [];
      const chunks: Buffer[] = [];
      let bytesReceived = 0;

      const finish = (transportError: string | null): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        options.signal?.removeEventListener('abort', onAbort);
        const rawBuf = Buffer.concat(chunks);
        const decoded = decompressBoundedBody(
          rawBuf,
          respHeaders['content-encoding'],
          options.safety.maxResponseBytes,
          truncated,
        );
        const { parsedJson, hasValidJson } = tryParseJsonBody(decoded.text);
        resolve({
          status,
          headers: respHeaders,
          setCookies,
          bodyText: decoded.text,
          parsedJson,
          hasValidJson,
          bytesReceived: decoded.bytesReceived,
          timedOut,
          cancelled,
          truncated: decoded.truncated,
          transportError,
          invokedAtMs: releaseInvokedAtMs,
          completedAtMs: performance.now(),
        });
      };

      const stream = session.request(reqHeaders, {
        endStream: bodyBuf === null ? false : false,
      });

      const timer = setTimeout(() => {
        timedOut = true;
        if (!stream.closed && !stream.destroyed) {
          stream.close(http2.constants.NGHTTP2_CANCEL);
        }
        finish(`Request timed out after ${String(item.timeoutMs)}ms`);
      }, item.timeoutMs);

      const onAbort = (): void => {
        cancelled = true;
        if (!stream.closed && !stream.destroyed) {
          stream.close(http2.constants.NGHTTP2_CANCEL);
        }
        finish('Request cancelled');
      };

      if (options.signal) {
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      stream.on('response', (headers) => {
        const statusVal = headers[':status'];
        if (typeof statusVal === 'number') {
          status = statusVal;
        } else if (typeof statusVal === 'string') {
          const parsedStatus = Number(statusVal);
          status = Number.isFinite(parsedStatus) ? parsedStatus : null;
        }
        for (const [k, v] of Object.entries(headers)) {
          if (k.startsWith(':') || v === undefined) {
            continue;
          }
          const lower = k.toLowerCase();
          if (lower === 'set-cookie') {
            if (Array.isArray(v)) {
              for (const cookie of v) {
                setCookies.push(cookie);
              }
              respHeaders[lower] = v.join('; ');
            } else {
              setCookies.push(v);
              respHeaders[lower] = v;
            }
          } else {
            respHeaders[lower] = Array.isArray(v) ? v.join(', ') : v;
          }
        }
      });

      stream.on('data', (chunk: Buffer) => {
        if (settled) {
          return;
        }
        bytesReceived += chunk.byteLength;
        if (bytesReceived > options.safety.maxResponseBytes) {
          const allowed = Math.max(
            0,
            options.safety.maxResponseBytes - (bytesReceived - chunk.byteLength),
          );
          if (allowed > 0) {
            chunks.push(chunk.subarray(0, allowed));
          }
          truncated = true;
          bytesReceived = options.safety.maxResponseBytes;
          if (!stream.closed && !stream.destroyed) {
            stream.close(http2.constants.NGHTTP2_NO_ERROR);
          }
          finish(null);
          return;
        }
        chunks.push(chunk);
      });

      stream.on('end', () => {
        finish(null);
      });

      stream.on('close', () => {
        if (!settled) {
          finish(status === null ? 'HTTP/2 stream closed before response completed' : null);
        }
      });

      stream.on('error', (err: unknown) => {
        finish(err instanceof Error ? err.message : String(err));
      });

      // Pre-stage prefix bytes (everything except final byte) without END_STREAM
      if (bodyBuf && bodyBuf.byteLength > 1) {
        stream.write(bodyBuf.subarray(0, bodyBuf.byteLength - 1));
      }

      controllers.push({
        finishWithError: (msg) => finish(msg),
        closeStream: () => {
          if (!stream.closed && !stream.destroyed) {
            stream.close(http2.constants.NGHTTP2_CANCEL);
          }
        },
        flushFinalPacket: () => {
          if (settled || stream.closed || stream.destroyed) {
            return;
          }
          if (bodyBuf && bodyBuf.byteLength > 0) {
            stream.end(bodyBuf.subarray(bodyBuf.byteLength - 1));
          } else {
            stream.end();
          }
        },
      });
    });
  });

  // Allow staged prefixes to flush, then cork underlying socket and flush all END_STREAM frames together
  const preFlushDelay = options.preFlushDelayMs ?? 15;
  if (preFlushDelay > 0 && !options.signal?.aborted) {
    await new Promise<void>((resolve) => setTimeout(resolve, preFlushDelay));
  }

  const rawSocket = session.socket as { cork?: () => void; uncork?: () => void } | undefined;
  rawSocket?.cork?.();
  try {
    releaseInvokedAtMs = performance.now();
    for (const ctrl of controllers) {
      ctrl.flushFinalPacket();
    }
  } finally {
    rawSocket?.uncork?.();
  }

  try {
    return await Promise.all(streamPromises);
  } finally {
    session.off('error', onSessionError);
    session.off('goaway', onSessionGoaway);
    if (!session.closed && !session.destroyed) {
      session.close();
    }
  }
}
