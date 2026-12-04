import fs from 'node:fs';
import path from 'node:path';
import { InputFileError } from '../domain/errors.js';

export const DEFAULT_CONFIG_MAX_BYTES = 2 * 1024 * 1024; // 2 MB
export const DEFAULT_BODY_MAX_BYTES = 1024 * 1024; // 1 MB
export const DEFAULT_BASELINE_MAX_BYTES = 20 * 1024 * 1024; // 20 MB

const IS_CASE_INSENSITIVE_FS = process.platform === 'win32' || process.platform === 'darwin';

function canonicalizeExistingOrParent(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  try {
    const real = fs.realpathSync.native(resolved);
    return IS_CASE_INSENSITIVE_FS ? real.toLowerCase() : real;
  } catch {
    try {
      const parentReal = fs.realpathSync.native(path.dirname(resolved));
      const combined = path.join(parentReal, path.basename(resolved));
      return IS_CASE_INSENSITIVE_FS ? combined.toLowerCase() : combined;
    } catch {
      return IS_CASE_INSENSITIVE_FS ? resolved.toLowerCase() : resolved;
    }
  }
}

export function resolveContainedFilePath(
  rawFilePath: string,
  baseDir: string,
  label: string,
): string {
  if (!rawFilePath || !rawFilePath.trim()) {
    throw new InputFileError(`${label} path must not be empty.`);
  }
  if (rawFilePath.includes('\0')) {
    throw new InputFileError(`${label} path contains invalid null byte.`);
  }
  const absTarget = path.resolve(baseDir, rawFilePath);
  const absBase = path.resolve(baseDir);

  let realTarget: string;
  try {
    realTarget = fs.realpathSync.native(absTarget);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new InputFileError(`${label} file not found: "${rawFilePath}".`);
    }
    throw new InputFileError(
      `Failed to resolve ${label} path "${rawFilePath}": ${(err as Error).message}`,
    );
  }

  const cmpTarget = IS_CASE_INSENSITIVE_FS ? realTarget.toLowerCase() : realTarget;
  const cmpBase = canonicalizeExistingOrParent(absBase);
  const normBase = cmpBase.endsWith(path.sep) ? cmpBase : `${cmpBase}${path.sep}`;
  if (!cmpTarget.startsWith(normBase) && cmpTarget !== cmpBase) {
    throw new InputFileError(
      `Disallowed ${label} path "${rawFilePath}" escaping config directory "${absBase}".`,
    );
  }
  return realTarget;
}

export interface LoadedTextFile {
  resolvedPath: string;
  fileName: string;
  content: string;
}

export function readBoundedTextFile(
  rawPath: string,
  label: string,
  maxBytes: number,
): LoadedTextFile {
  if (!rawPath || !rawPath.trim()) {
    throw new InputFileError(`${label} file path must not be empty.`);
  }
  if (rawPath.includes('\0')) {
    throw new InputFileError(`${label} file path contains invalid null byte.`);
  }

  const resolvedPath = path.resolve(rawPath);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new InputFileError(`${label} file not found: "${rawPath}".`);
    }
    throw new InputFileError(
      `Failed to inspect ${label} file "${rawPath}": ${(err as Error).message}`,
    );
  }

  if (!stats.isFile()) {
    throw new InputFileError(`${label} path is not a regular file: "${rawPath}".`);
  }
  if (stats.size === 0) {
    throw new InputFileError(`${label} file is empty: "${rawPath}".`);
  }
  if (stats.size > maxBytes) {
    throw new InputFileError(
      `${label} file "${rawPath}" exceeds maximum allowed size of ${String(maxBytes)} bytes.`,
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

  if (content.trim().length === 0) {
    throw new InputFileError(`${label} file contains only whitespace: "${rawPath}".`);
  }

  return {
    resolvedPath,
    fileName: path.basename(resolvedPath),
    content,
  };
}
