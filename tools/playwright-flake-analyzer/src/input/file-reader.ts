import fs from 'node:fs';
import path from 'node:path';
import { InputFileError } from '../domain/errors.js';

export const DEFAULT_MAX_INPUT_BYTES = 50 * 1024 * 1024; // 50 MiB
// Upper bound accepted by --max-input-mb. Analysis keeps the parsed report and the generated
// report in memory (roughly 25x the input size), so inputs near this ceiling need a larger
// V8 heap (NODE_OPTIONS=--max-old-space-size).
export const MAX_ALLOWED_INPUT_BYTES = 512 * 1024 * 1024; // 512 MiB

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

/**
 * Decodes JSON bytes to text. JSON is UTF-8 by specification, but reports redirected through
 * Windows PowerShell 5.1 (`> report.json`) are UTF-16LE with a byte order mark, and some
 * editors prepend a UTF-8 byte order mark. Both are detected and decoded; UTF-32 is rejected
 * with a precise message.
 */
export function decodeJsonBuffer(buffer: Buffer, sourceLabel: string): string {
  const b0 = buffer[0];
  const b1 = buffer[1];
  const b2 = buffer[2];
  const b3 = buffer[3];

  if (
    (b0 === 0xff && b1 === 0xfe && b2 === 0x00 && b3 === 0x00) ||
    (b0 === 0x00 && b1 === 0x00 && b2 === 0xfe && b3 === 0xff)
  ) {
    throw new InputFileError(
      `Input ${sourceLabel} is UTF-32 encoded, which is not supported. Re-save the report as UTF-8.`,
    );
  }
  if (b0 === 0xef && b1 === 0xbb && b2 === 0xbf) {
    return buffer.toString('utf8', 3);
  }
  if (b0 === 0xff && b1 === 0xfe) {
    return buffer.toString('utf16le', 2);
  }
  if (b0 === 0xfe && b1 === 0xff) {
    return decodeUtf16BigEndian(buffer.subarray(2), sourceLabel);
  }
  // JSON starts with an ASCII character, so a NUL in the first two bytes means BOM-less UTF-16.
  if (buffer.length >= 2 && b0 !== 0x00 && b1 === 0x00) {
    return buffer.toString('utf16le');
  }
  if (buffer.length >= 2 && b0 === 0x00 && b1 !== 0x00) {
    return decodeUtf16BigEndian(buffer, sourceLabel);
  }
  return buffer.toString('utf8');
}

function decodeUtf16BigEndian(bytes: Buffer, sourceLabel: string): string {
  if (bytes.length % 2 !== 0) {
    throw new InputFileError(
      `Input ${sourceLabel} looks like UTF-16 but has an odd number of bytes. Re-save the report as UTF-8.`,
    );
  }
  return Buffer.from(bytes).swap16().toString('utf16le');
}

function parseJsonContent(content: string, sourceLabel: string): unknown {
  if (content.trim().length === 0) {
    throw new InputFileError(`Input ${sourceLabel} is empty.`);
  }

  try {
    return JSON.parse(content);
  } catch (err) {
    if (err instanceof RangeError) {
      throw new InputFileError(
        `Input ${sourceLabel} is nested too deeply to be parsed as a Playwright JSON report.`,
      );
    }
    throw new InputFileError(`Invalid JSON in ${sourceLabel}: ${(err as Error).message}`);
  }
}

export function readJsonFromStdin(
  maxBytes: number = DEFAULT_MAX_INPUT_BYTES,
  fd = 0,
): ReadJsonResult {
  const effectiveMax = Math.min(maxBytes, MAX_ALLOWED_INPUT_BYTES);
  const chunks: Buffer[] = [];
  const buf = Buffer.allocUnsafe(64 * 1024);
  let totalBytes = 0;

  for (;;) {
    let bytesRead: number;
    try {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EAGAIN') {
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

  const content = decodeJsonBuffer(Buffer.concat(chunks, totalBytes), 'stdin');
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

  const effectiveMax = Math.min(maxBytes, MAX_ALLOWED_INPUT_BYTES);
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

  let bytes: Buffer;
  try {
    bytes = fs.readFileSync(resolvedPath);
  } catch (err) {
    throw new InputFileError(
      `Failed to read input file "${rawInputPath}": ${(err as Error).message}`,
    );
  }

  const sourceLabel = `"${rawInputPath}"`;
  return {
    resolvedPath,
    fileName: path.basename(resolvedPath),
    data: parseJsonContent(decodeJsonBuffer(bytes, sourceLabel), sourceLabel),
  };
}
