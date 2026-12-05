import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { StringDecoder } from 'node:string_decoder';
import { EXIT_CODES } from '../cli/exit-codes.js';
import { RaceGuardError } from '../domain/errors.js';
import type { AllowedEnvironment, HttpVerb, SafetyConfig, TlsConfig } from '../domain/types.js';
import { readBoundedTextFile, resolveContainedFilePath } from '../input/file-reader.js';
import {
  assertUrlSafetyPreFlight,
  verifyTargetAddressPreConnect,
} from '../security/safety-guards.js';

const DEFAULT_MAX_REDIRECTS = 5;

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
  redirectDepth?: number;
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

export async function dispatchPinnedHttpRequest(
  options: PinnedHttpRequestOptions,
): Promise<HttpDispatchResult> {
  const redirectDepth = options.redirectDepth ?? 0;
  assertUrlSafetyPreFlight(options.url, options.safety, options.environment, 'http request');
  const pinned = await verifyTargetAddressPreConnect(
    options.url,
    options.safety,
    options.environment,
  );

  const parsedUrl = new URL(options.url);
  const isHttps = parsedUrl.protocol === 'https:';
  const invokedAtMs = performance.now();

  if (options.signal?.aborted) {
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
      invokedAtMs,
      completedAtMs: performance.now(),
    };
  }

  const lookupFn: LookupFunction | undefined = pinned
    ? (_hostname, _opts, cb) => {
        cb(null, pinned.address, pinned.family);
      }
    : undefined;

  const rawResult = await new Promise<{
    status: number | null;
    headers: Record<string, string>;
    setCookies: string[];
    bodyText: string;
    bytesReceived: number;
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
      bodyText: string;
      bytesReceived: number;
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
    if (
      options.body !== undefined &&
      !requestHeaders['content-length'] &&
      !requestHeaders['Content-Length']
    ) {
      requestHeaders['Content-Length'] = String(Buffer.byteLength(options.body, 'utf8'));
    }

    const commonRequestOptions: http.RequestOptions = {
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      method: options.method,
      headers: requestHeaders,
      ...(lookupFn ? { lookup: lookupFn } : {}),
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
          bodyText: '',
          bytesReceived: 0,
          timedOut: false,
          cancelled: false,
          truncated: false,
          transportError: null,
          redirectLocation: location,
        });
        return;
      }

      const decoder = new StringDecoder('utf8');
      const chunks: string[] = [];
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
            chunks.push(decoder.write(chunk.subarray(0, allowedBytes)));
          }
          truncated = true;
          res.destroy();
          const bodyText = chunks.join('') + decoder.end();
          finish({
            status,
            headers,
            setCookies,
            bodyText,
            bytesReceived: options.safety.maxResponseBytes,
            timedOut: false,
            cancelled: false,
            truncated: true,
            transportError: null,
          });
          return;
        }
        chunks.push(decoder.write(chunk));
      });

      res.on('end', () => {
        const bodyText = chunks.join('') + decoder.end();
        finish({
          status,
          headers,
          setCookies,
          bodyText,
          bytesReceived,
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
            bodyText: chunks.join('') + decoder.end(),
            bytesReceived,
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
          bodyText: chunks.join('') + decoder.end(),
          bytesReceived,
          timedOut,
          cancelled,
          truncated,
          transportError: err.message,
        });
      });
    };

    const req = isHttps
      ? https.request(
          {
            ...commonRequestOptions,
            servername: parsedUrl.hostname,
            rejectUnauthorized: options.tlsOptions?.rejectUnauthorized ?? true,
            ...(options.tlsOptions?.ca ? { ca: options.tlsOptions.ca } : {}),
            ...(options.tlsOptions?.cert ? { cert: options.tlsOptions.cert } : {}),
            ...(options.tlsOptions?.key ? { key: options.tlsOptions.key } : {}),
          },
          handleResponse,
        )
      : http.request(commonRequestOptions, handleResponse);

    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy(new Error(`Request timed out after ${String(options.timeoutMs)}ms`));
    }, options.timeoutMs);

    const onAbort = (): void => {
      cancelled = true;
      req.destroy(new Error('Request cancelled'));
    };

    if (options.signal) {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    req.on('error', (err) => {
      finish({
        status: null,
        headers: {},
        setCookies: [],
        bodyText: '',
        bytesReceived: 0,
        timedOut,
        cancelled,
        truncated: false,
        transportError: err.message,
      });
    });

    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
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

    const nextUrl = new URL(rawResult.redirectLocation, parsedUrl).toString();
    if (new URL(nextUrl).origin !== parsedUrl.origin) {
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
        transportError: `Blocked cross-origin redirect to ${new URL(nextUrl).origin}`,
        invokedAtMs,
        completedAtMs: performance.now(),
      };
    }

    const nextMethod: HttpVerb = rawResult.status === 303 ? 'GET' : options.method;
    const nextBody = rawResult.status === 303 ? undefined : options.body;

    return dispatchPinnedHttpRequest({
      ...options,
      url: nextUrl,
      method: nextMethod,
      ...(nextBody !== undefined ? { body: nextBody } : {}),
      redirectDepth: redirectDepth + 1,
    });
  }

  const completedAtMs = performance.now();
  const { parsedJson, hasValidJson } = tryParseJsonBody(rawResult.bodyText);

  return {
    status: rawResult.status,
    headers: rawResult.headers,
    setCookies: rawResult.setCookies,
    bodyText: rawResult.bodyText,
    parsedJson,
    hasValidJson,
    bytesReceived: rawResult.bytesReceived,
    timedOut: rawResult.timedOut,
    cancelled: rawResult.cancelled,
    truncated: rawResult.truncated,
    transportError: rawResult.transportError,
    invokedAtMs,
    completedAtMs,
  };
}
