import http from 'node:http';
import https from 'node:https';
import net, { type LookupFunction } from 'node:net';
import zlib from 'node:zlib';
import { EXIT_CODES } from '../cli/exit-codes.js';
import { RaceGuardError } from '../domain/errors.js';
import { describeInvalidHeaders } from '../config/header-rules.js';
import type { AllowedEnvironment, HttpVerb, SafetyConfig, TlsConfig } from '../domain/types.js';
import { readBoundedTextFile, resolveContainedFilePath } from '../input/file-reader.js';
import {
  assertUrlSafetyPreFlight,
  MAX_REDIRECT_HOPS,
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import type { RequestBudget } from './barrier.js';

const DEFAULT_MAX_REDIRECTS = MAX_REDIRECT_HOPS;

export interface LoadedTlsOptions {
  ca?: string;
  cert?: string;
  key?: string;
  rejectUnauthorized: boolean;
}

export interface PinnedHttpRequestOptions {
  url: string;
  method: HttpVerb;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  safety: SafetyConfig;
  environment: AllowedEnvironment;
  signal?: AbortSignal;
  tlsOptions?: LoadedTlsOptions;
  pinnedAddress?: VerifiedTargetAddress | null;
  agent?: http.Agent | https.Agent;
  budget?: RequestBudget;
  redirectDepth?: number;
  initialInvokedAtMs?: number;
  deadlineMs?: number;
  /** Label used in safety refusals; "auth.<name>..." keeps the auth-URL exemption at run time. */
  safetyLabel?: string;
  /** Count redirect hops against the budget without ever refusing (cleanup requests). */
  budgetForce?: boolean;
  /**
   * An already connected (and, for https, TLS-established) socket to send this request on.
   * Used by the pre-warmed release barrier; the request is sent with `Connection: close`.
   */
  preconnectedSocket?: net.Socket;
}

export interface HttpDispatchResult {
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  bodyText: string;
  parsedJson: unknown;
  hasValidJson: boolean;
  bytesReceived: number;
  timedOut: boolean;
  cancelled: boolean;
  truncated: boolean;
  transportError: string | null;
  invokedAtMs: number;
  completedAtMs: number;
  /** When the final request bytes were handed to the transport (write-completion callback). */
  flushedAtMs?: number;
  /** The request was never released to the server. */
  notSent?: boolean;
}

export function createPinnedLookup(
  pinned: VerifiedTargetAddress | null,
): LookupFunction | undefined {
  if (!pinned) {
    return undefined;
  }
  const records =
    pinned.all && pinned.all.length > 0
      ? pinned.all
      : [{ address: pinned.address, family: pinned.family }];
  return (_hostname, opts, cb) => {
    if (opts.all) {
      // Every pinned record was validated, so the connection may fall back between them
      // (IPv6 -> IPv4) without another DNS lookup.
      cb(
        null,
        records.map((r) => ({ address: r.address, family: r.family })),
      );
      return;
    }
    const wanted = opts.family === 4 || opts.family === 6 ? opts.family : undefined;
    const chosen = (wanted ? records.find((r) => r.family === wanted) : undefined) ?? records[0];
    cb(null, chosen?.address ?? pinned.address, chosen?.family ?? pinned.family);
  };
}

export function getSniServername(hostname: string): string | undefined {
  const bare = hostname.replace(/^\[|\]$/g, '');
  return net.isIP(bare) === 0 ? hostname : undefined;
}

export function decompressBoundedBody(
  rawBody: Buffer,
  contentEncoding: string | undefined,
  maxBytes: number,
  alreadyTruncated = false,
): { text: string; bytesReceived: number; truncated: boolean } {
  if (rawBody.byteLength === 0) {
    return { text: '', bytesReceived: 0, truncated: alreadyTruncated };
  }

  const enc = (contentEncoding ?? '').toLowerCase().split(',')[0]?.trim() ?? '';
  let decoded = rawBody;
  let truncated = alreadyTruncated;

  if (enc === 'gzip' || enc === 'x-gzip' || enc === 'deflate' || enc === 'br') {
    try {
      const zlibOpts = { maxOutputLength: maxBytes + 1 };
      if (enc === 'gzip' || enc === 'x-gzip') {
        decoded = zlib.gunzipSync(rawBody, zlibOpts);
      } else if (enc === 'deflate') {
        decoded = zlib.inflateSync(rawBody, zlibOpts);
      } else {
        decoded = zlib.brotliDecompressSync(rawBody, zlibOpts);
      }
    } catch {
      // Fallback: if maxOutputLength exceeded or truncated stream, return bounded prefix
      decoded = rawBody.subarray(0, maxBytes);
      truncated = true;
    }
  }

  if (decoded.byteLength > maxBytes) {
    decoded = decoded.subarray(0, maxBytes);
    truncated = true;
  }

  return {
    text: decoded.toString('utf8'),
    bytesReceived: decoded.byteLength,
    truncated,
  };
}

export function loadTlsRequestOptions(
  tls: TlsConfig | undefined,
  baseDir: string = process.cwd(),
): LoadedTlsOptions {
  if (!tls) {
    return { rejectUnauthorized: true };
  }

  const out: LoadedTlsOptions = {
    rejectUnauthorized: tls.rejectUnauthorized ?? true,
  };

  if (tls.caFile) {
    const resolvedCa = resolveContainedFilePath(tls.caFile, baseDir, 'TLS CA');
    out.ca = readBoundedTextFile(resolvedCa, 'TLS CA file', 1024 * 1024).content;
  }
  if (tls.certFile) {
    const resolvedCert = resolveContainedFilePath(tls.certFile, baseDir, 'TLS cert');
    out.cert = readBoundedTextFile(resolvedCert, 'TLS cert file', 1024 * 1024).content;
  }
  if (tls.keyFile) {
    const resolvedKey = resolveContainedFilePath(tls.keyFile, baseDir, 'TLS key');
    out.key = readBoundedTextFile(resolvedKey, 'TLS key file', 1024 * 1024).content;
  }

  return out;
}

export function buildSafeTargetUrl(
  baseUrl: string,
  pathAndQuery: string,
  query?: Record<string, string>,
): string {
  const base = new URL(baseUrl);
  const resolved = new URL(pathAndQuery, base);
  if (resolved.origin !== base.origin) {
    throw new RaceGuardError(
      `Request path "${pathAndQuery}" escaped target origin "${base.origin}"`,
      EXIT_CODES.INPUT_ERROR,
    );
  }
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      resolved.searchParams.append(k, v);
    }
  }
  return resolved.toString();
}

export function normalizeResponseHeaders(rawHeaders: http.IncomingHttpHeaders): {
  headers: Record<string, string>;
  setCookies: string[];
} {
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];

  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) {
      continue;
    }
    const lowerKey = key.toLowerCase();
    if (lowerKey === 'set-cookie') {
      if (Array.isArray(value)) {
        for (const cookie of value) {
          setCookies.push(cookie);
        }
      } else {
        setCookies.push(value);
      }
      headers[lowerKey] = Array.isArray(value) ? value.join('; ') : value;
      continue;
    }
    headers[lowerKey] = Array.isArray(value) ? value.join(', ') : value;
  }

  return { headers, setCookies };
}

export function tryParseJsonBody(bodyText: string): {
  parsedJson: unknown;
  hasValidJson: boolean;
} {
  const trimmed = bodyText.trim();
  if (trimmed.length === 0) {
    return { parsedJson: undefined, hasValidJson: false };
  }
  try {
    return { parsedJson: JSON.parse(trimmed) as unknown, hasValidJson: true };
  } catch {
    return { parsedJson: undefined, hasValidJson: false };
  }
}

function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function stripBodyHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === 'content-length' || lower === 'content-type' || lower === 'transfer-encoding') {
      continue;
    }
    out[k] = v;
  }
  return out;
}

export async function dispatchPinnedHttpRequest(
  options: PinnedHttpRequestOptions,
): Promise<HttpDispatchResult> {
  const redirectDepth = options.redirectDepth ?? 0;
  const initialInvokedAtMs = options.initialInvokedAtMs ?? performance.now();
  const deadlineMs = options.deadlineMs ?? initialInvokedAtMs + options.timeoutMs;

  assertUrlSafetyPreFlight(
    options.url,
    options.safety,
    options.environment,
    options.safetyLabel ?? 'http request',
  );
  const headerProblem = describeInvalidHeaders(options.headers ?? {});
  if (headerProblem) {
    // Reported as a failed request instead of letting node:http throw from inside the
    // dispatch promise (which used to surface as a crash with a stack trace).
    options.preconnectedSocket?.destroy();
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
      transportError: headerProblem,
      invokedAtMs: initialInvokedAtMs,
      completedAtMs: performance.now(),
      notSent: true,
    };
  }
  const pinned =
    options.pinnedAddress !== undefined
      ? options.pinnedAddress
      : await verifyTargetAddressPreConnect(options.url, options.safety, options.environment);

  const parsedUrl = new URL(options.url);
  const isHttps = parsedUrl.protocol === 'https:';
  const remainingTimeoutMs = Math.max(1, Math.round(deadlineMs - performance.now()));

  if (options.signal?.aborted) {
    options.preconnectedSocket?.destroy();
    return {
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
      transportError: 'Request aborted before dispatch',
      invokedAtMs: initialInvokedAtMs,
      completedAtMs: performance.now(),
      notSent: true,
    };
  }

  const lookupFn = createPinnedLookup(pinned);
  const sniServername = isHttps ? getSniServername(parsedUrl.hostname) : undefined;
  const invokedAtMs = redirectDepth === 0 ? performance.now() : initialInvokedAtMs;
  let flushedAtMs: number | undefined;
  const preconnected = options.preconnectedSocket;

  const rawResult = await new Promise<{
    status: number | null;
    headers: Record<string, string>;
    setCookies: string[];
    bodyBuffer: Buffer;
    timedOut: boolean;
    cancelled: boolean;
    truncated: boolean;
    transportError: string | null;
    redirectLocation?: string;
  }>((resolve) => {
    let settled = false;
    let timedOut = false;
    let cancelled = false;
    let truncated = false;

    const finish = (result: {
      status: number | null;
      headers: Record<string, string>;
      setCookies: string[];
      bodyBuffer: Buffer;
      timedOut: boolean;
      cancelled: boolean;
      truncated: boolean;
      transportError: string | null;
      redirectLocation?: string;
    }): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      resolve(result);
    };

    const requestHeaders: Record<string, string> = { ...(options.headers ?? {}) };
    if (options.body !== undefined) {
      requestHeaders['Content-Length'] = String(Buffer.byteLength(options.body, 'utf8'));
    }

    const commonRequestOptions: http.RequestOptions = {
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      method: options.method,
      headers: requestHeaders,
      ...(preconnected
        ? { createConnection: () => preconnected }
        : {
            ...(options.agent ? { agent: options.agent } : {}),
            ...(lookupFn ? { lookup: lookupFn } : {}),
          }),
    };

    const handleResponse = (res: http.IncomingMessage): void => {
      const { headers, setCookies } = normalizeResponseHeaders(res.headers);
      const status = res.statusCode ?? null;
      const location = headers['location'];

      if (
        status !== null &&
        isRedirectStatus(status) &&
        location &&
        options.safety.followRedirects === 'same-origin-allowlisted'
      ) {
        res.resume();
        finish({
          status,
          headers,
          setCookies,
          bodyBuffer: Buffer.alloc(0),
          timedOut: false,
          cancelled: false,
          truncated: false,
          transportError: null,
          redirectLocation: location,
        });
        return;
      }

      const chunks: Buffer[] = [];
      let bytesReceived = 0;

      res.on('data', (chunk: Buffer) => {
        if (settled) {
          return;
        }
        bytesReceived += chunk.byteLength;
        if (bytesReceived > options.safety.maxResponseBytes) {
          const allowedBytes = Math.max(
            0,
            options.safety.maxResponseBytes - (bytesReceived - chunk.byteLength),
          );
          if (allowedBytes > 0) {
            chunks.push(chunk.subarray(0, allowedBytes));
          }
          truncated = true;
          res.destroy();
          finish({
            status,
            headers,
            setCookies,
            bodyBuffer: Buffer.concat(chunks),
            timedOut: false,
            cancelled: false,
            truncated: true,
            transportError: null,
          });
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        finish({
          status,
          headers,
          setCookies,
          bodyBuffer: Buffer.concat(chunks),
          timedOut: false,
          cancelled: false,
          truncated,
          transportError: null,
        });
      });

      res.on('close', () => {
        if (!settled && !res.complete) {
          finish({
            status,
            headers,
            setCookies,
            bodyBuffer: Buffer.concat(chunks),
            timedOut,
            cancelled,
            truncated,
            transportError: timedOut
              ? `Request timed out after ${String(options.timeoutMs)}ms`
              : cancelled
                ? 'Request cancelled'
                : 'Response stream closed before completion',
          });
        }
      });

      res.on('error', (err) => {
        finish({
          status,
          headers,
          setCookies,
          bodyBuffer: Buffer.concat(chunks),
          timedOut,
          cancelled,
          truncated,
          transportError: err.message,
        });
      });
    };

    let req: http.ClientRequest | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      req?.destroy(new Error(`Request timed out after ${String(options.timeoutMs)}ms`));
    }, remainingTimeoutMs);

    const onAbort = (): void => {
      cancelled = true;
      req?.destroy(new Error('Request cancelled'));
    };

    try {
      req = isHttps
        ? https.request(
            {
              ...commonRequestOptions,
              ...(sniServername !== undefined ? { servername: sniServername } : {}),
              rejectUnauthorized: options.tlsOptions?.rejectUnauthorized ?? true,
              ...(options.tlsOptions?.ca ? { ca: options.tlsOptions.ca } : {}),
              ...(options.tlsOptions?.cert ? { cert: options.tlsOptions.cert } : {}),
              ...(options.tlsOptions?.key ? { key: options.tlsOptions.key } : {}),
            },
            handleResponse,
          )
        : http.request(commonRequestOptions, handleResponse);
    } catch (err) {
      preconnected?.destroy();
      finish({
        status: null,
        headers: {},
        setCookies: [],
        bodyBuffer: Buffer.alloc(0),
        timedOut: false,
        cancelled: false,
        truncated: false,
        transportError: `Request could not be created: ${err instanceof Error ? err.message : String(err)}`,
      });
      return;
    }

    if (options.signal) {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    req.on('error', (err) => {
      finish({
        status: null,
        headers: {},
        setCookies: [],
        bodyBuffer: Buffer.alloc(0),
        timedOut,
        cancelled,
        truncated: false,
        transportError: err.message,
      });
    });

    const onFlushed = (): void => {
      flushedAtMs = performance.now();
    };
    if (options.body !== undefined) {
      req.end(options.body, 'utf8', onFlushed);
    } else {
      req.end(onFlushed);
    }
  });

  if (
    rawResult.redirectLocation &&
    rawResult.status !== null &&
    isRedirectStatus(rawResult.status) &&
    options.safety.followRedirects === 'same-origin-allowlisted'
  ) {
    if (redirectDepth >= DEFAULT_MAX_REDIRECTS) {
      return {
        status: rawResult.status,
        headers: rawResult.headers,
        setCookies: rawResult.setCookies,
        bodyText: '',
        parsedJson: undefined,
        hasValidJson: false,
        bytesReceived: 0,
        timedOut: false,
        cancelled: false,
        truncated: false,
        transportError: `Exceeded maximum redirect depth (${String(DEFAULT_MAX_REDIRECTS)})`,
        invokedAtMs,
        completedAtMs: performance.now(),
      };
    }

    let nextParsed: URL;
    try {
      nextParsed = new URL(rawResult.redirectLocation, parsedUrl);
    } catch {
      return {
        status: rawResult.status,
        headers: rawResult.headers,
        setCookies: rawResult.setCookies,
        bodyText: '',
        parsedJson: undefined,
        hasValidJson: false,
        bytesReceived: 0,
        timedOut: false,
        cancelled: false,
        truncated: false,
        transportError: 'Invalid redirect Location URL received',
        invokedAtMs,
        completedAtMs: performance.now(),
      };
    }

    if (nextParsed.origin !== parsedUrl.origin) {
      return {
        status: rawResult.status,
        headers: rawResult.headers,
        setCookies: rawResult.setCookies,
        bodyText: '',
        parsedJson: undefined,
        hasValidJson: false,
        bytesReceived: 0,
        timedOut: false,
        cancelled: false,
        truncated: false,
        transportError: `Blocked cross-origin redirect to ${nextParsed.origin}`,
        invokedAtMs,
        completedAtMs: performance.now(),
      };
    }

    if (options.budget) {
      options.budget.consume(1, options.budgetForce ?? false);
    }

    const isSeeOther = rawResult.status === 303;
    const nextMethod: HttpVerb = isSeeOther ? 'GET' : options.method;
    const nextHeaders = isSeeOther ? stripBodyHeaders(options.headers ?? {}) : options.headers;

    const nextOptions: PinnedHttpRequestOptions = {
      url: nextParsed.toString(),
      method: nextMethod,
      timeoutMs: options.timeoutMs,
      safety: options.safety,
      environment: options.environment,
      redirectDepth: redirectDepth + 1,
      initialInvokedAtMs: invokedAtMs,
      deadlineMs,
      ...(nextHeaders ? { headers: nextHeaders } : {}),
      ...(!isSeeOther && options.body !== undefined ? { body: options.body } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.tlsOptions ? { tlsOptions: options.tlsOptions } : {}),
      ...(options.budget ? { budget: options.budget } : {}),
      ...(options.budgetForce ? { budgetForce: true } : {}),
      ...(options.safetyLabel ? { safetyLabel: options.safetyLabel } : {}),
      ...(options.agent ? { agent: options.agent } : {}),
      ...(pinned ? { pinnedAddress: pinned } : {}),
    };

    return dispatchPinnedHttpRequest(nextOptions);
  }

  const completedAtMs = performance.now();
  const decoded = decompressBoundedBody(
    rawResult.bodyBuffer,
    rawResult.headers['content-encoding'],
    options.safety.maxResponseBytes,
    rawResult.truncated,
  );
  const { parsedJson, hasValidJson } = tryParseJsonBody(decoded.text);

  return {
    status: rawResult.status,
    headers: rawResult.headers,
    setCookies: rawResult.setCookies,
    bodyText: decoded.text,
    parsedJson,
    hasValidJson,
    bytesReceived: decoded.bytesReceived,
    timedOut: rawResult.timedOut,
    cancelled: rawResult.cancelled,
    truncated: decoded.truncated,
    transportError: rawResult.transportError,
    invokedAtMs,
    completedAtMs,
    ...(flushedAtMs !== undefined ? { flushedAtMs } : {}),
  };
}
