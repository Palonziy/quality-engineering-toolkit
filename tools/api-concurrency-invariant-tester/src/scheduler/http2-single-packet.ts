import http2 from 'node:http2';
import type { LookupFunction } from 'node:net';
import { StringDecoder } from 'node:string_decoder';
import type { AllowedEnvironment, HttpVerb, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import {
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

export async function executeHttp2SinglePacketBatch(
  items: BatchHttpRequestItem[],
  options: {
    safety: SafetyConfig;
    environment: AllowedEnvironment;
    tlsOptions?: LoadedTlsOptions;
    signal?: AbortSignal;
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

  const lookupFn: LookupFunction | undefined = pinned
    ? (_hostname, _opts, cb) => {
        cb(null, pinned.address, pinned.family);
      }
    : undefined;

  const isHttps = originUrl.protocol === 'https:';
  const session = http2.connect(originUrl.origin, {
    ...(lookupFn ? { lookup: lookupFn } : {}),
    ...(isHttps
      ? {
          servername: originUrl.hostname,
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

  const streamPromises = items.map((item) => {
    return new Promise<HttpDispatchResult>((resolve) => {
      const invokedAtMs = performance.now();
      if (options.signal?.aborted) {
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
          invokedAtMs,
          completedAtMs: performance.now(),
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

      let settled = false;
      let timedOut = false;
      let cancelled = false;
      let truncated = false;
      let status: number | null = null;
      const respHeaders: Record<string, string> = {};
      const setCookies: string[] = [];
      const decoder = new StringDecoder('utf8');
      const chunks: string[] = [];
      let bytesReceived = 0;

      const finish = (transportError: string | null): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        options.signal?.removeEventListener('abort', onAbort);
        const bodyText = chunks.join('') + decoder.end();
        const { parsedJson, hasValidJson } = tryParseJsonBody(bodyText);
        resolve({
          status,
          headers: respHeaders,
          setCookies,
          bodyText,
          parsedJson,
          hasValidJson,
          bytesReceived,
          timedOut,
          cancelled,
          truncated,
          transportError,
          invokedAtMs,
          completedAtMs: performance.now(),
        });
      };

      const stream = session.request(reqHeaders);

      const timer = setTimeout(() => {
        timedOut = true;
        stream.close(http2.constants.NGHTTP2_CANCEL);
        finish(`Request timed out after ${String(item.timeoutMs)}ms`);
      }, item.timeoutMs);

      const onAbort = (): void => {
        cancelled = true;
        stream.close(http2.constants.NGHTTP2_CANCEL);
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
            chunks.push(decoder.write(chunk.subarray(0, allowed)));
          }
          truncated = true;
          bytesReceived = options.safety.maxResponseBytes;
          stream.close(http2.constants.NGHTTP2_NO_ERROR);
          finish(null);
          return;
        }
        chunks.push(decoder.write(chunk));
      });

      stream.on('end', () => {
        finish(null);
      });

      stream.on('error', (err: unknown) => {
        finish(err instanceof Error ? err.message : String(err));
      });

      if (item.body !== undefined && item.body.length > 0) {
        stream.write(item.body);
      }
      stream.end();
    });
  });

  try {
    return await Promise.all(streamPromises);
  } finally {
    session.close();
  }
}
