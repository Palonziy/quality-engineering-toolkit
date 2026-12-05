import net from 'node:net';
import tls from 'node:tls';
import type { AllowedEnvironment, SafetyConfig } from '../domain/types.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';
import { ReleaseBarrier } from './barrier.js';
import {
  type HttpDispatchResult,
  type LoadedTlsOptions,
  tryParseJsonBody,
} from './http1-client.js';
import type { BatchHttpRequestItem } from './http2-single-packet.js';

function decodeChunkedBody(raw: Buffer): Buffer {
  const parts: Buffer[] = [];
  let offset = 0;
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
  return Buffer.concat(parts);
}

function parseRawHttp1Response(
  raw: Buffer,
  maxResponseBytes: number,
): {
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  bodyText: string;
  bytesReceived: number;
  truncated: boolean;
} {
  const headerEnd = raw.indexOf('\r\n\r\n');
  if (headerEnd === -1) {
    return {
      status: null,
      headers: {},
      setCookies: [],
      bodyText: '',
      bytesReceived: 0,
      truncated: false,
    };
  }

  const headerText = raw.subarray(0, headerEnd).toString('latin1');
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

  let bodyBuf = raw.subarray(headerEnd + 4);
  if ((headers['transfer-encoding'] ?? '').toLowerCase().includes('chunked')) {
    bodyBuf = decodeChunkedBody(bodyBuf);
  }

  let truncated = false;
  if (bodyBuf.byteLength > maxResponseBytes) {
    bodyBuf = bodyBuf.subarray(0, maxResponseBytes);
    truncated = true;
  }

  return {
    status,
    headers,
    setCookies,
    bodyText: bodyBuf.toString('utf8'),
    bytesReceived: bodyBuf.byteLength,
    truncated,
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
    const lower = k.toLowerCase();
    if (lower === 'host' || lower === 'connection') {
      continue;
    }
    lines.push(`${k}: ${v}`);
  }

  if (bodyBuf.byteLength > 0 && !hasContentLength) {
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
  },
): Promise<HttpDispatchResult[]> {
  if (items.length === 0) {
    return [];
  }

  const barrier = new ReleaseBarrier(items.length);

  return Promise.all(
    items.map(async (item) => {
      assertUrlSafetyPreFlight(item.url, options.safety, options.environment, 'http1-last-byte');
      const pinned = await verifyTargetAddressPreConnect(
        item.url,
        options.safety,
        options.environment,
      );
      const parsed = new URL(item.url);
      const isHttps = parsed.protocol === 'https:';
      const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
      const host = pinned ? pinned.address : parsed.hostname;
      const rawReq = buildRawHttp1RequestBuffer(item);
      const prefix = rawReq.subarray(0, Math.max(0, rawReq.byteLength - 1));
      const lastByte = rawReq.subarray(Math.max(0, rawReq.byteLength - 1));

      return new Promise<HttpDispatchResult>((resolve) => {
        let settled = false;
        let timedOut = false;
        let cancelled = false;
        let invokedAtMs = performance.now();
        const chunks: Buffer[] = [];
        let totalRawBytes = 0;

        const socket: net.Socket = isHttps
          ? tls.connect({
              host,
              port,
              servername: parsed.hostname,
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
          const parsedResp = parseRawHttp1Response(rawBuf, options.safety.maxResponseBytes);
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
            void barrier.arriveAndWait(options.signal).then(() => {
              if (settled) {
                return;
              }
              invokedAtMs = performance.now();
              socket.write(lastByte);
            });
          });
        });

        socket.on('data', (chunk: Buffer) => {
          totalRawBytes += chunk.byteLength;
          chunks.push(chunk);
          if (totalRawBytes > options.safety.maxResponseBytes + 65536) {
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
