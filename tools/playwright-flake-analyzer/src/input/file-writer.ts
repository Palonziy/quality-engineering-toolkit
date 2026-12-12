import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { OutputFileError } from '../domain/errors.js';

export interface ProtectedPath {
  /** Path of a file that must never be replaced by generated output. */
  path: string;
  /** Human-readable role used in the refusal message, e.g. "baseline file". */
  label: string;
}

export interface WriteOutputOptions {
  inputResolvedPath?: string | null;
  overwrite?: boolean;
  /** Additional files (baseline, history ledger, config) that output must not overwrite. */
  protectedPaths?: ProtectedPath[];
}

const IS_CASE_INSENSITIVE_FS = process.platform === 'win32' || process.platform === 'darwin';

function canonicalizePath(targetPath: string): string {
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

export function sameUnderlyingFile(pathA: string, pathB: string): boolean {
  if (canonicalizePath(pathA) === canonicalizePath(pathB)) {
    return true;
  }
  try {
    const statA = fs.statSync(pathA);
    const statB = fs.statSync(pathB);
    return statA.ino !== 0 && statB.ino !== 0 && statA.dev === statB.dev && statA.ino === statB.ino;
  } catch {
    return false;
  }
}

export function validateOutputPath(
  rawOutputPath: string,
  options: WriteOutputOptions = {},
): string {
  if (!rawOutputPath || rawOutputPath.trim().length === 0) {
    throw new OutputFileError('Output path must not be empty.');
  }
  if (rawOutputPath.includes('\0')) {
    throw new OutputFileError('Output path contains invalid null byte.');
  }

  const resolvedOutput = path.resolve(rawOutputPath);

  if (options.inputResolvedPath && sameUnderlyingFile(options.inputResolvedPath, resolvedOutput)) {
    throw new OutputFileError(
      `Refusing to write output to "${rawOutputPath}" because it refers to the same file as the input report.`,
    );
  }

  for (const guarded of options.protectedPaths ?? []) {
    if (guarded.path && sameUnderlyingFile(guarded.path, resolvedOutput)) {
      throw new OutputFileError(
        `Refusing to write output to "${rawOutputPath}" because it refers to the same file as the ${guarded.label}.`,
      );
    }
  }

  let lstats: fs.Stats | null = null;
  try {
    lstats = fs.lstatSync(resolvedOutput);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      throw new OutputFileError(
        `Cannot inspect output path "${rawOutputPath}": ${(err as Error).message}`,
      );
    }
  }

  if (lstats) {
    if (lstats.isSymbolicLink()) {
      let targetStats: fs.Stats;
      try {
        targetStats = fs.statSync(resolvedOutput);
      } catch {
        throw new OutputFileError(
          `Refusing to write through dangling symbolic link at "${rawOutputPath}".`,
        );
      }
      if (targetStats.isDirectory()) {
        throw new OutputFileError(`Output path "${rawOutputPath}" resolves to a directory.`);
      }
    } else if (lstats.isDirectory()) {
      throw new OutputFileError(`Output path "${rawOutputPath}" is a directory.`);
    }

    if (!options.overwrite) {
      throw new OutputFileError(
        `Output file "${rawOutputPath}" already exists. Pass --overwrite to replace it.`,
      );
    }
  }

  const parentDir = path.dirname(resolvedOutput);
  let parentStats: fs.Stats;
  try {
    parentStats = fs.statSync(parentDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new OutputFileError(
        `Output directory does not exist: "${parentDir}". Create the directory first or choose a valid path.`,
      );
    }
    throw new OutputFileError(
      `Cannot access output directory "${parentDir}": ${(err as Error).message}`,
    );
  }

  if (!parentStats.isDirectory()) {
    throw new OutputFileError(`Output parent path is not a directory: "${parentDir}".`);
  }

  return resolvedOutput;
}

export function writeOutputFile(
  rawOutputPath: string,
  content: string,
  options: WriteOutputOptions = {},
): string {
  const resolvedOutput = validateOutputPath(rawOutputPath, options);
  const targetDir = path.dirname(resolvedOutput);
  const tempPath = path.join(
    targetDir,
    `.pw-flake-tmp-${String(process.pid)}-${crypto.randomBytes(6).toString('hex')}`,
  );

  try {
    fs.writeFileSync(tempPath, content, 'utf8');
    fs.renameSync(tempPath, resolvedOutput);
    return resolvedOutput;
  } catch (err) {
    try {
      fs.rmSync(tempPath, { force: true });
    } catch {
      // Ignore cleanup failure of temp file.
    }
    throw new OutputFileError(
      `Failed to write output file "${rawOutputPath}": ${(err as Error).message}`,
    );
  }
}
