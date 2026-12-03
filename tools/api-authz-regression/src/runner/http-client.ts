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
  const isHttps = url.protocol === 'https:';

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const signal = AbortSignal.timeout(timeoutMs);
    const reqHeaders: Record<string, string> = { ...headers };
    if (body !== undefined) {
      reqHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    }

    const handleResponse = (res: http.IncomingMessage) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;
      let settled = false;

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
          res.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        totalBytes += chunk.byteLength;
      });

      res.on('end', finish);
      res.on('close', finish);
      res.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    };

    const baseOpts = {
      method,
      headers: reqHeaders,
      signal,
      ...(pinnedAddress ? { lookup: createPinnedLookup(pinnedAddress) } : {}),
    };

    const req = isHttps
      ? https.request(url, { ...baseOpts, ...(tlsOptions ?? {}) }, handleResponse)
      : http.request(url, baseOpts, handleResponse);

    req.on('error', (err) => {
      reject(err);
    });

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}
