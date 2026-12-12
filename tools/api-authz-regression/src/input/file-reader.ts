import fs from 'node:fs';
import path from 'node:path';
import { InputFileError } from '../domain/errors.js';

export const DEFAULT_POLICY_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB
export const DEFAULT_OPENAPI_MAX_BYTES = 20 * 1024 * 1024; // 20 MiB

export interface ReadTextFileResult {
  resolvedPath: string;
  fileName: string;
  content: string;
}

export function validateInputPath(rawPath: string, label: string): string {
  if (!rawPath || !rawPath.trim()) {
    throw new InputFileError(`${label} path must not be empty.`);
  }
  if (rawPath.includes('\0')) {
    throw new InputFileError(`${label} path contains invalid null byte.`);
  }
  return path.resolve(rawPath);
}

export function readBoundedTextFile(
  rawPath: string,
  label: string,
  maxBytes: number,
): ReadTextFileResult {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new InputFileError(`Maximum byte limit for ${label} must be a positive finite number.`);
  }
  const resolvedPath = validateInputPath(rawPath, label);

  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new InputFileError(`${label} file not found: "${rawPath}".`);
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new InputFileError(`Permission denied reading ${label} file: "${rawPath}".`);
    }
    throw new InputFileError(
      `Unable to inspect ${label} file "${rawPath}": ${(err as Error).message}`,
    );
  }

  if (!stats.isFile()) {
    throw new InputFileError(`${label} path is not a regular file: "${rawPath}".`);
  }
  if (stats.size === 0) {
    throw new InputFileError(`${label} file is empty: "${rawPath}".`);
  }
  if (stats.size > maxBytes) {
    const sizeMb = (stats.size / (1024 * 1024)).toFixed(2);
    const limitMb = (maxBytes / (1024 * 1024)).toFixed(2);
    throw new InputFileError(
      `${label} file "${rawPath}" is ${sizeMb} MB, exceeding limit of ${limitMb} MB.`,
    );
  }

  let content: string;
  try {
    content = fs.readFileSync(resolvedPath, 'utf8');
  } catch (err) {
    throw new InputFileError(
      `Failed to read ${label} file "${rawPath}": ${(err as Error).message}`,
    );
  }

  // A UTF-8 byte-order mark (written by default by some Windows editors) is not content.
  if (content.charCodeAt(0) === 0xfeff) {
    content = content.slice(1);
  }

  if (!content.trim()) {
    throw new InputFileError(`${label} file is empty: "${rawPath}".`);
  }

  return {
    resolvedPath,
    fileName: path.basename(resolvedPath),
    content,
  };
}
