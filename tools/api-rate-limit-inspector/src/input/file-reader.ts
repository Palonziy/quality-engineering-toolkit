import fs from 'node:fs';
import path from 'node:path';
import { InputFileError } from '../domain/errors.js';
import { sanitizeDisplayText } from '../domain/redaction.js';

export const DEFAULT_MAX_INPUT_BYTES = 100 * 1024 * 1024; // 100 MiB (Newman JSON embeds response streams)
export const MAX_ALLOWED_INPUT_BYTES = 512 * 1024 * 1024; // 512 MiB ceiling
const MAX_EAGAIN_RETRIES = 200;

function resolveEffectiveMaxBytes(maxBytes: number): number {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new InputFileError('Maximum input byte limit must be a positive finite number.');
  }
  return Math.min(maxBytes, MAX_ALLOWED_INPUT_BYTES);
}

function sleepBrieflySync(ms: number): void {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    // SharedArrayBuffer may be unavailable in hardened runtimes; fall through.
  }
}

export interface ReadJsonResult {
  resolvedPath: string | null;
  fileName: string;
  data: unknown;
}

export function validatePathString(rawPath: string, label: string): string {
  if (!rawPath || rawPath.trim().length === 0) {
    throw new InputFileError(`${label} path must not be empty.`);
  }
  if (rawPath.includes('\0')) {
    throw new InputFileError(`${label} path contains invalid null byte.`);
  }
  return path.resolve(rawPath);
}

function parseJsonContent(content: string, sourceLabel: string): unknown {
  if (content.trim().length === 0) {
    throw new InputFileError(`Input ${sourceLabel} is empty.`);
  }

  try {
    return JSON.parse(content);
  } catch (err) {
    throw new InputFileError(`Invalid JSON in ${sourceLabel}: ${(err as Error).message}`);
  }
}

export function readJsonFromStdin(
  maxBytes: number = DEFAULT_MAX_INPUT_BYTES,
  fd = 0,
): ReadJsonResult {
  const effectiveMax = resolveEffectiveMaxBytes(maxBytes);
  const chunks: Buffer[] = [];
  const buf = Buffer.allocUnsafe(64 * 1024);
  let totalBytes = 0;
  let eagainRetries = 0;

  for (;;) {
    let bytesRead: number;
    try {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      eagainRetries = 0;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EAGAIN') {
        eagainRetries += 1;
        if (eagainRetries > MAX_EAGAIN_RETRIES) {
          throw new InputFileError('Timed out waiting for data from non-blocking stdin (EAGAIN).');
        }
        sleepBrieflySync(5);
        continue;
      }
      if (code === 'EOF') {
        break;
      }
      throw new InputFileError(`Failed to read from stdin: ${(err as Error).message}`);
    }
    if (bytesRead === 0) {
      break;
    }
    totalBytes += bytesRead;
    if (totalBytes > effectiveMax) {
      const limitMb = (effectiveMax / (1024 * 1024)).toFixed(2);
      throw new InputFileError(
        `Stdin input exceeded the configured size limit of ${limitMb} MB. Use --max-input-mb to adjust if needed.`,
      );
    }
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
  }

  const content = Buffer.concat(chunks, totalBytes).toString('utf8');
  return {
    resolvedPath: null,
    fileName: 'stdin',
    data: parseJsonContent(content, 'stdin'),
  };
}

export function readJsonReportFile(
  rawInputPath: string,
  maxBytes: number = DEFAULT_MAX_INPUT_BYTES,
): ReadJsonResult {
  if (rawInputPath.trim() === '-') {
    return readJsonFromStdin(maxBytes);
  }

  const effectiveMax = resolveEffectiveMaxBytes(maxBytes);
  const resolvedPath = validatePathString(rawInputPath, 'Input');

  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new InputFileError(`Input file not found: "${rawInputPath}".`);
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new InputFileError(`Permission denied reading input file: "${rawInputPath}".`);
    }
    throw new InputFileError(
      `Unable to access input file "${rawInputPath}": ${(err as Error).message}`,
    );
  }

  if (!stats.isFile()) {
    throw new InputFileError(`Input path is not a regular file: "${rawInputPath}".`);
  }

  if (stats.size === 0) {
    throw new InputFileError(`Input file is empty: "${rawInputPath}".`);
  }

  if (stats.size > effectiveMax) {
    const sizeMb = (stats.size / (1024 * 1024)).toFixed(2);
    const limitMb = (effectiveMax / (1024 * 1024)).toFixed(2);
    throw new InputFileError(
      `Input file "${rawInputPath}" is ${sizeMb} MB, exceeding the configured limit of ${limitMb} MB. Use --max-input-mb to adjust if needed.`,
    );
  }

  let content: string;
  try {
    content = fs.readFileSync(resolvedPath, 'utf8');
  } catch (err) {
    throw new InputFileError(
      `Failed to read input file "${rawInputPath}": ${(err as Error).message}`,
    );
  }

  return {
    resolvedPath,
    fileName: sanitizeDisplayText(path.basename(resolvedPath)),
    data: parseJsonContent(content, `"${rawInputPath}"`),
  };
}
