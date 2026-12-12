import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import path from 'node:path';
import { InputFileError } from '../domain/errors.js';
import type { TlsConfig } from '../domain/types.js';
import type { VerifiedTargetAddress } from '../security/safety-guards.js';

export interface TlsRequestOptions {
  ca?: Buffer;
  cert?: Buffer;
  key?: Buffer;
  rejectUnauthorized?: boolean;
}

export interface RawHttpResponse {
  status: number;
  contentType: string | null;
  location: string | null;
  setCookies: string[];
  bodyText: string;
  truncated: boolean;
}

/** Raised when a request exceeds safety.timeoutMs (connect, headers or body). */
export class HttpTimeoutError extends Error {
  readonly timeoutMs: number;

  constructor(timeoutMs: number) {
    super(`Request timed out after ${String(timeoutMs)}ms`);
    this.name = 'TimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

/**
 * Dedicated agents. They are created without any proxy configuration, so — unlike Node's global
 * agent under NODE_USE_ENV_PROXY=1 — HTTP(S)_PROXY can never reroute a credentialed request away
 * from the allowlisted, DNS-pinned address.
 */
let directHttpAgent: http.Agent | null = null;
let directHttpsAgent: https.Agent | null = null;

function getHttpAgent(): http.Agent {
  directHttpAgent ??= new http.Agent({ keepAlive: true });
  return directHttpAgent;
}

function getHttpsAgent(): https.Agent {
  directHttpsAgent ??= new https.Agent({ keepAlive: true });
  return directHttpsAgent;
}

/** Closes pooled keep-alive sockets. Safe to call repeatedly; agents are recreated on demand. */
export function destroyHttpAgents(): void {
  directHttpAgent?.destroy();
  directHttpsAgent?.destroy();
  directHttpAgent = null;
  directHttpsAgent = null;
}

export function resolveTlsFilePaths(tls?: TlsConfig): string[] {
  if (!tls) return [];
  return [tls.caFile, tls.certFile, tls.keyFile]
    .filter((p): p is string => typeof p === 'string' && p.length > 0)
    .map((p) => path.resolve(p));
}

function readTlsPemFile(filePath: string, label: string): Buffer {
  if (filePath.includes('\0')) {
    throw new InputFileError(`Invalid null byte in TLS ${label} path.`);
  }
  const resolved = path.resolve(filePath);
  try {
    const stat = fs.statSync(resolved);
    if (!stat.isFile() || stat.size > 1024 * 1024) {
      throw new InputFileError(`TLS ${label} file "${filePath}" must be a file under 1 MB.`);
    }
    return fs.readFileSync(resolved);
  } catch (err) {
    if (err instanceof InputFileError) throw err;
    throw new InputFileError(
      `Failed to read TLS ${label} file "${filePath}": ${(err as Error).message}`,
    );
  }
}

export function loadTlsRequestOptions(tls?: TlsConfig): TlsRequestOptions {
  if (!tls) return {};
  return {
    ...(tls.caFile ? { ca: readTlsPemFile(tls.caFile, 'caFile') } : {}),
    ...(tls.certFile ? { cert: readTlsPemFile(tls.certFile, 'certFile') } : {}),
    ...(tls.keyFile ? { key: readTlsPemFile(tls.keyFile, 'keyFile') } : {}),
    ...(tls.rejectUnauthorized !== undefined ? { rejectUnauthorized: tls.rejectUnauthorized } : {}),
  };
}

function createPinnedLookup(pinned: VerifiedTargetAddress): LookupFunction {
  return (_hostname, options, callback) => {
    if ('all' in options && options.all) {
      callback(null, [{ address: pinned.address, family: pinned.family }]);
      return;
    }
    callback(null, pinned.address, pinned.family);
  };
}

export async function dispatchPinnedHttpRequest(options: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxResponseBytes: number;
  pinnedAddress: VerifiedTargetAddress | null;
  tlsOptions?: TlsRequestOptions;
}): Promise<RawHttpResponse> {
  const { url, method, headers, body, timeoutMs, maxResponseBytes, pinnedAddress, tlsOptions } =
    options;
  if (url.username !== '' || url.password !== '') {
    // Node would silently turn userinfo into an "Authorization: Basic" header.
    throw new Error('Refusing to send a request to a URL that embeds credentials (userinfo).');
  }
  const isHttps = url.protocol === 'https:';

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const signal = AbortSignal.timeout(timeoutMs);
    const reqHeaders: Record<string, string> = { ...headers };
    if (body !== undefined) {
      reqHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    }
    let settled = false;

    const fail = (err: unknown): void => {
      if (settled) return;
      settled = true;
      if (signal.aborted) {
        reject(new HttpTimeoutError(timeoutMs));
        return;
      }
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const handleResponse = (res: http.IncomingMessage) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;

      const finish = () => {
        if (settled) return;
        settled = true;
        const merged = Buffer.concat(chunks, totalBytes);
        const ctHeader = res.headers['content-type'];
        const locHeader = res.headers['location'];
        const rawCookies = res.headers['set-cookie'];
        resolve({
          status: res.statusCode ?? 0,
          contentType: typeof ctHeader === 'string' ? ctHeader : null,
          location: typeof locHeader === 'string' ? locHeader : null,
          setCookies: Array.isArray(rawCookies)
            ? rawCookies
            : typeof rawCookies === 'string'
              ? [rawCookies]
              : [],
          bodyText: merged.toString('utf8'),
          truncated,
        });
      };

      res.on('data', (chunk: Buffer) => {
        if (truncated) return;
        if (totalBytes + chunk.byteLength > maxResponseBytes) {
          const remaining = maxResponseBytes - totalBytes;
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
            totalBytes += remaining;
          }
          truncated = true;
          finish();
          res.destroy();
          return;
        }
        chunks.push(chunk);
        totalBytes += chunk.byteLength;
      });

      res.on('end', finish);
      res.on('close', () => {
        if (res.complete || truncated) {
          finish();
        } else {
          fail(new Error('Response stream closed before the body completed.'));
        }
      });
      res.on('error', fail);
    };

    const baseOpts = {
      method,
      headers: reqHeaders,
      signal,
      ...(pinnedAddress ? { lookup: createPinnedLookup(pinnedAddress) } : {}),
    };

    const req = isHttps
      ? https.request(
          url,
          { ...baseOpts, ...(tlsOptions ?? {}), agent: getHttpsAgent() },
          handleResponse,
        )
      : http.request(url, { ...baseOpts, agent: getHttpAgent() }, handleResponse);

    req.on('error', fail);

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}
