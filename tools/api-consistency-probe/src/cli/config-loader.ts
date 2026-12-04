import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { CliUsageError, InputFileError } from '../domain/errors.js';

export const DEFAULT_CONFIG_FILENAMES = [
  '.consistencyproberc.json',
  'consistency-probe.config.json',
] as const;

const CliRcSchema = z
  .object({
    config: z.string().min(1).optional(),
    format: z.enum(['terminal', 'json', 'markdown', 'html']).optional(),
    maxDisplay: z.number().int().min(0).max(1_000_000).optional(),
    redact: z.boolean().optional(),
    color: z.boolean().optional(),
    quiet: z.boolean().optional(),
  })
  .strict();

export type ConsistencyCliRcConfig = z.infer<typeof CliRcSchema>;

export interface LoadedCliRc {
  configPath: string | null;
  config: ConsistencyCliRcConfig;
}

export function loadCliRcConfig(explicitPath?: string, cwd: string = process.cwd()): LoadedCliRc {
  let targetPath: string | null = null;

  if (explicitPath !== undefined) {
    if (!explicitPath.trim() || explicitPath.includes('\0')) {
      throw new CliUsageError('RC config path must not be empty or contain null bytes.');
    }
    const resolved = path.resolve(cwd, explicitPath);
    let stats: fs.Stats;
    try {
      stats = fs.statSync(resolved);
    } catch {
      throw new InputFileError(`RC config file not found: "${explicitPath}".`);
    }
    if (!stats.isFile() || stats.size > 1024 * 1024) {
      throw new InputFileError(`RC config "${explicitPath}" must be a regular file <= 1 MB.`);
    }
    targetPath = resolved;
  } else {
    for (const candidate of DEFAULT_CONFIG_FILENAMES) {
      const resolved = path.resolve(cwd, candidate);
      try {
        const stats = fs.statSync(resolved);
        if (stats.isFile() && stats.size <= 1024 * 1024) {
          targetPath = resolved;
          break;
        }
      } catch {
        continue;
      }
    }
  }

  if (!targetPath) return { configPath: null, config: {} };

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
  } catch (err) {
    throw new InputFileError(
      `Invalid JSON in RC config "${targetPath}": ${(err as Error).message}`,
    );
  }

  const validated = CliRcSchema.safeParse(parsedJson);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new CliUsageError(
      `Invalid RC config "${targetPath}" (${issue?.path.join('.') || 'root'}: ${issue?.message ?? 'invalid'}).`,
    );
  }
  return { configPath: targetPath, config: validated.data };
}
