import net from 'node:net';
import tls from 'node:tls';
import { EXIT_CODES } from '../cli/exit-codes.js';
import { RaceGuardError } from '../domain/errors.js';
import type { AllowedEnvironment, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import { ReleaseBarrier } from './barrier.js';
import {
  decompressBoundedBody,
  getSniServername,
  type HttpDispatchResult,
  type LoadedTlsOptions,
  tryParseJsonBody,
} from './http1-client.js';
import type { BatchHttpRequestItem } from './http2-single-packet.js';

function validateHeaderPart(name: string, value: string): void {
  if (/[\r\n\0]/.test(name) || /[\r\n\0]/.test(value)) {
    throw new RaceGuardError(
      'Header name or value contains disallowed CR/LF or null characters',
      EXIT_CODES.INPUT_ERROR,
    );
  }
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new RaceGuardError(`Invalid HTTP header name "${name}"`, EXIT_CODES.INPUT_ERROR);
  }
}

function decodeChunkedBody(raw: Buffer): { decoded: Buffer; complete: boolean } {
  const parts: Buffer[] = [];
  let offset = 0;
  let complete = false;
  while (offset < raw.length) {
    const lineEnd = raw.indexOf('\r\n', offset);
    if (lineEnd === -1) {
      break;
    }
    const sizeHex = raw.subarray(offset, lineEnd).toString('ascii').split(';')[0]?.trim() ?? '';
    const chunkSize = Number.parseInt(sizeHex, 16);
    if (!Number.isFinite(chunkSize) || chunkSize < 0) {
      break;
    }
    if (chunkSize === 0) {
      complete = raw.indexOf('\r\n\r\n', lineEnd) !== -1 || raw.indexOf('\r\n', lineEnd + 2) !== -1;
      break;
    }
    const dataStart = lineEnd + 2;
    const dataEnd = dataStart + chunkSize;
    if (dataEnd > raw.length) {
      parts.push(raw.subarray(dataStart));
      break;
    }
    parts.push(raw.subarray(dataStart, dataEnd));
    offset = dataEnd + 2;
  }
  return { decoded: Buffer.concat(parts), complete };
}

function skipInterim1xxHeaders(raw: Buffer): { headerStart: number; headerEnd: number } | null {
  let searchFrom = 0;
  while (searchFrom < raw.length) {
    const headerEnd = raw.indexOf('\r\n\r\n', searchFrom);
    if (headerEnd === -1) {
      return null;
    }
    const block = raw.subarray(searchFrom, headerEnd).toString('latin1');
    const firstLine = block.split('\r\n')[0] ?? '';
    const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(firstLine);
    const code = m ? Number(m[1]) : null;
    if (code !== null && code >= 100 && code < 200) {
      searchFrom = headerEnd + 4;
      continue;
    }
    return { headerStart: searchFrom, headerEnd };
  }
  return null;
}

function isHttp1ResponseComplete(raw: Buffer): boolean {
  const headerPos = skipInterim1xxHeaders(raw);
  if (!headerPos) {
    return false;
  }
  const headerText = raw.subarray(headerPos.headerStart, headerPos.headerEnd).toString('latin1');
  const lines = headerText.split('\r\n').slice(1);
  let transferEncoding = '';
  let contentLength: number | null = null;

  for (const line of lines) {
    const colon = line.indexOf(':');
    if (colon <= 0) {
      continue;
    }
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (key === 'transfer-encoding') {
      transferEncoding = val.toLowerCase();
    } else if (key === 'content-length') {
      const parsed = Number.parseInt(val, 10);
      if (Number.isFinite(parsed) && parsed >= 0) {
        contentLength = parsed;
      }
    }
  }

  const bodyRaw = raw.subarray(headerPos.headerEnd + 4);
  if (transferEncoding.includes('chunked')) {
    return decodeChunkedBody(bodyRaw).complete;
  }
  if (contentLength !== null) {
    return bodyRaw.byteLength >= contentLength;
  }
  return false;
}

function parseRawHttp1Response(
  raw: Buffer,
  maxResponseBytes: number,
  forcedTruncated = false,
): {
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  bodyText: string;
  bytesReceived: number;
  truncated: boolean;
} {
  const headerPos = skipInterim1xxHeaders(raw);
  if (!headerPos) {
    return {
      status: null,
      headers: {},
      setCookies: [],
      bodyText: '',
      bytesReceived: 0,
      truncated: forcedTruncated,
    };
  }

  const headerText = raw.subarray(headerPos.headerStart, headerPos.headerEnd).toString('latin1');
  const lines = headerText.split('\r\n');
  const statusLine = lines[0] ?? '';
  const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(statusLine);
  const status = statusMatch ? Number(statusMatch[1]) : null;

  const headers: Record<string, string> = {};
  const setCookies: string[] = [];

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line) {
      continue;
    }
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) {
      continue;
    }
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (key === 'set-cookie') {
      setCookies.push(val);
      headers[key] = headers[key] ? `${headers[key]}; ${val}` : val;
    } else {
      headers[key] = headers[key] ? `${headers[key]}, ${val}` : val;
    }
  }

  let bodyBuf = raw.subarray(headerPos.headerEnd + 4);
  const isChunked = (headers['transfer-encoding'] ?? '').toLowerCase().includes('chunked');
  if (isChunked) {
    bodyBuf = decodeChunkedBody(bodyBuf).decoded;
  } else if (headers['content-length'] !== undefined) {
    const declaredLen = Number.parseInt(headers['content-length'], 10);
    if (Number.isFinite(declaredLen) && declaredLen >= 0 && bodyBuf.byteLength > declaredLen) {
      bodyBuf = bodyBuf.subarray(0, declaredLen);
    }
  }

  const decoded = decompressBoundedBody(
    bodyBuf,
    headers['content-encoding'],
    maxResponseBytes,
    forcedTruncated,
  );

  return {
    status,
    headers,
    setCookies,
    bodyText: decoded.text,
    bytesReceived: decoded.bytesReceived,
    truncated: decoded.truncated,
  };
}

function buildRawHttp1RequestBuffer(item: BatchHttpRequestItem): Buffer {
  const parsed = new URL(item.url);
  const hostHeader = parsed.host;
  const lines: string[] = [
    `${item.method} ${parsed.pathname}${parsed.search} HTTP/1.1`,
    `Host: ${hostHeader}`,
    'Connection: close',
  ];

  const hasContentLength = Object.keys(item.headers).some(
    (k) => k.toLowerCase() === 'content-length',
  );
  const bodyBuf = item.body !== undefined ? Buffer.from(item.body, 'utf8') : Buffer.alloc(0);

  for (const [k, v] of Object.entries(item.headers)) {
    validateHeaderPart(k, v);
    const lower = k.toLowerCase();
    if (lower === 'host' || lower === 'connection') {
      continue;
    }
    lines.push(`${k}: ${v}`);
  }

  const requiresLength =
    bodyBuf.byteLength > 0 ||
    item.method === 'POST' ||
    item.method === 'PUT' ||
    item.method === 'PATCH';
  if (requiresLength && !hasContentLength) {
    lines.push(`Content-Length: ${String(bodyBuf.byteLength)}`);
  }

  const headerBuf = Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'utf8');
  return bodyBuf.byteLength > 0 ? Buffer.concat([headerBuf, bodyBuf]) : headerBuf;
}

export async function executeHttp1LastByteBatch(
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
      transportError: 'Request aborted before http1-last-byte batch dispatch',
      invokedAtMs: now,
      completedAtMs: now,
    }));
  }

  const barrier = new ReleaseBarrier(items.length);

  return Promise.all(
    items.map(async (item) => {
      let host: string;
      let parsed: URL;
      let rawReq: Buffer;

      try {
        assertUrlSafetyPreFlight(item.url, options.safety, options.environment, 'http1-last-byte');
        const pinned = await verifyTargetAddressPreConnect(
          item.url,
          options.safety,
          options.environment,
        );
        parsed = new URL(item.url);
        host = pinned ? pinned.address : parsed.hostname;
        rawReq = buildRawHttp1RequestBuffer(item);
      } catch (err) {
        barrier.releaseAll();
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
          transportError: err instanceof Error ? err.message : 'Pre-connect preparation failed',
          invokedAtMs: now,
          completedAtMs: now,
        };
      }

      const isHttps = parsed.protocol === 'https:';
      const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
      const sniServername = isHttps ? getSniServername(parsed.hostname) : undefined;
      const prefix = rawReq.subarray(0, Math.max(0, rawReq.byteLength - 1));
      const lastByte = rawReq.subarray(Math.max(0, rawReq.byteLength - 1));

      return new Promise<HttpDispatchResult>((resolve) => {
        if (options.signal?.aborted) {
          barrier.releaseAll();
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
            transportError: 'Request cancelled before connect',
            invokedAtMs: now,
            completedAtMs: now,
          });
          return;
        }

        let settled = false;
        let timedOut = false;
        let cancelled = false;
        let forcedTruncated = false;
        let invokedAtMs = performance.now();
        const chunks: Buffer[] = [];
        let totalRawBytes = 0;

        const socket: net.Socket = isHttps
          ? tls.connect({
              host,
              port,
              ...(sniServername !== undefined ? { servername: sniServername } : {}),
              rejectUnauthorized: options.tlsOptions?.rejectUnauthorized ?? true,
              ...(options.tlsOptions?.ca ? { ca: options.tlsOptions.ca } : {}),
              ...(options.tlsOptions?.cert ? { cert: options.tlsOptions.cert } : {}),
              ...(options.tlsOptions?.key ? { key: options.tlsOptions.key } : {}),
            })
          : net.connect({ host, port });

        socket.setNoDelay(true);

        const finish = (transportError: string | null): void => {
          if (settled) {
            return;
          }
          settled = true;
          clearTimeout(timer);
          barrier.releaseAll();
          options.signal?.removeEventListener('abort', onAbort);
          socket.destroy();
          const completedAtMs = performance.now();
          if (transportError) {
            resolve({
              status: null,
              headers: {},
              setCookies: [],
              bodyText: '',
              parsedJson: undefined,
              hasValidJson: false,
              bytesReceived: 0,
              timedOut,
              cancelled,
              truncated: false,
              transportError,
              invokedAtMs,
              completedAtMs,
            });
            return;
          }

          const rawBuf = Buffer.concat(chunks);
          const parsedResp = parseRawHttp1Response(
            rawBuf,
            options.safety.maxResponseBytes,
            forcedTruncated,
          );
          const { parsedJson, hasValidJson } = tryParseJsonBody(parsedResp.bodyText);
          resolve({
            status: parsedResp.status,
            headers: parsedResp.headers,
            setCookies: parsedResp.setCookies,
            bodyText: parsedResp.bodyText,
            parsedJson,
            hasValidJson,
            bytesReceived: parsedResp.bytesReceived,
            timedOut: false,
            cancelled: false,
            truncated: parsedResp.truncated,
            transportError: parsedResp.status === null ? 'Malformed HTTP/1.1 response' : null,
            invokedAtMs,
            completedAtMs,
          });
        };

        const timer = setTimeout(() => {
          timedOut = true;
          finish(`Request timed out after ${String(item.timeoutMs)}ms`);
        }, item.timeoutMs);

        const onAbort = (): void => {
          cancelled = true;
          finish('Request cancelled');
        };
        if (options.signal) {
          options.signal.addEventListener('abort', onAbort, { once: true });
        }

        const connectEvent = isHttps ? 'secureConnect' : 'connect';
        socket.once(connectEvent, () => {
          if (settled) {
            return;
          }
          socket.write(prefix, () => {
            const delay = options.preFlushDelayMs ?? 10;
            const afterDelay = (): void => {
              void barrier.arriveAndWait(options.signal).then(() => {
                if (settled) {
                  return;
                }
                invokedAtMs = performance.now();
                socket.write(lastByte);
              });
            };
            if (delay > 0) {
              setTimeout(afterDelay, delay);
            } else {
              afterDelay();
            }
          });
        });

        socket.on('data', (chunk: Buffer) => {
          if (settled) {
            return;
          }
          totalRawBytes += chunk.byteLength;
          chunks.push(chunk);
          const combined = Buffer.concat(chunks);
          if (totalRawBytes > options.safety.maxResponseBytes + 65536) {
            forcedTruncated = true;
            finish(null);
            return;
          }
          if (isHttp1ResponseComplete(combined)) {
            finish(null);
          }
        });

        socket.on('end', () => {
          finish(null);
        });

        socket.on('error', (err) => {
          finish(err.message);
        });
      });
    }),
  );
}
