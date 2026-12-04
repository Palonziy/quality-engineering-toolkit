import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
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
  headers: Record<string, string>;
  setCookies: string[];
  bodyText: string;
  truncated: boolean;
  startNs: bigint;
  endNs: bigint;
}

function readTlsPemFile(filePath: string, label: string): Buffer {
  if (filePath.includes('\0')) {
    throw new InputFileError(`Invalid null byte in TLS ${label} path.`);
  }
  const resolved = path.resolve(filePath);
  try {
    const real = fs.realpathSync.native(resolved);
    const stat = fs.statSync(real);
    if (!stat.isFile() || stat.size > 1024 * 1024) {
      throw new InputFileError(`TLS ${label} file "${filePath}" must be a file under 1 MB.`);
    }
    return fs.readFileSync(real);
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
  signal: AbortSignal;
  maxResponseBytes: number;
  pinnedAddress: VerifiedTargetAddress | null;
  tlsOptions?: TlsRequestOptions;
}): Promise<RawHttpResponse> {
  const { url, method, headers, body, signal, maxResponseBytes, pinnedAddress, tlsOptions } =
    options;
  const isHttps = url.protocol === 'https:';
  const startNs = process.hrtime.bigint();

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const reqHeaders: Record<string, string> = { ...headers };
    if (
      body !== undefined &&
      !Object.keys(reqHeaders).some((k) => {
        const lower = k.toLowerCase();
        return lower === 'content-length' || lower === 'transfer-encoding';
      })
    ) {
      reqHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    }

    let requestSettled = false;

    const handleResponse = (res: http.IncomingMessage) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;
      let ended = false;

      const finish = () => {
        if (requestSettled) return;
        requestSettled = true;
        const endNs = process.hrtime.bigint();
        const merged = Buffer.concat(chunks, totalBytes);
        const bodyText = truncated
          ? new StringDecoder('utf8').write(merged)
          : merged.toString('utf8');
        const flatHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') {
            flatHeaders[k.toLowerCase()] = v;
          } else if (Array.isArray(v)) {
            flatHeaders[k.toLowerCase()] = v.join(', ');
          }
        }
        const rawCookies = res.headers['set-cookie'];
        resolve({
          status: res.statusCode ?? 0,
          headers: flatHeaders,
          setCookies: Array.isArray(rawCookies)
            ? rawCookies
            : typeof rawCookies === 'string'
              ? [rawCookies]
              : [],
          bodyText,
          truncated,
          startNs,
          endNs,
        });
      };

      res.on('data', (chunk: Buffer) => {
        if (truncated || requestSettled) return;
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

      res.on('end', () => {
        ended = true;
        finish();
      });
      res.on('close', () => {
        if (requestSettled || truncated || ended) return;
        if (res.complete) {
          finish();
          return;
        }
        requestSettled = true;
        reject(
          signal.aborted
            ? signal.reason instanceof Error
              ? signal.reason
              : new Error('Request aborted before response completed')
            : new Error('Response stream closed prematurely before completion'),
        );
      });
      res.on('error', (err) => {
        if (requestSettled) return;
        requestSettled = true;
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
      if (requestSettled) return;
      requestSettled = true;
      reject(err);
    });

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}
