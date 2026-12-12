import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { CliUsageError, InputFileError } from '../domain/errors.js';

export const DEFAULT_CONFIG_FILENAMES = ['.authzcheckrc.json', 'authz-check.config.json'] as const;

const CliConfigSchema = z
  .object({
    policy: z.string().min(1).optional(),
    openapi: z.string().min(1).optional(),
    format: z.enum(['terminal', 'json', 'markdown', 'html']).optional(),
    failOnRegression: z.boolean().optional(),
    failOnUncoveredOperations: z.boolean().optional(),
    failOnError: z.boolean().optional(),
    allowUnmatchedRules: z.boolean().optional(),
    maxDisplay: z.number().int().min(0).max(1_000_000).optional(),
    redact: z.boolean().optional(),
    color: z.boolean().optional(),
    quiet: z.boolean().optional(),
  })
  .strict();

export type AuthzCheckConfig = z.infer<typeof CliConfigSchema>;

export interface LoadedCliConfig {
  configPath: string | null;
  config: AuthzCheckConfig;
}

export function loadCliConfig(
  explicitConfigPath?: string,
  cwd: string = process.cwd(),
): LoadedCliConfig {
  let targetPath: string | null = null;

  if (explicitConfigPath !== undefined) {
    if (!explicitConfigPath.trim() || explicitConfigPath.includes('\0')) {
      throw new CliUsageError('Config path must not be empty or contain null bytes.');
    }
    const resolved = path.resolve(cwd, explicitConfigPath);
    let stats: fs.Stats;
    try {
      stats = fs.statSync(resolved);
    } catch {
      throw new InputFileError(`Config file not found: "${explicitConfigPath}".`);
    }
    if (!stats.isFile()) {
      throw new InputFileError(`Config path is not a regular file: "${explicitConfigPath}".`);
    }
    if (stats.size > 1024 * 1024) {
      throw new InputFileError(`Config file "${explicitConfigPath}" exceeds 1 MB limit.`);
    }
    targetPath = resolved;
  } else {
    for (const candidate of DEFAULT_CONFIG_FILENAMES) {
      const resolved = path.resolve(cwd, candidate);
      let stats: fs.Stats;
      try {
        stats = fs.statSync(resolved);
      } catch {
        continue;
      }
      if (!stats.isFile()) continue;
      if (stats.size > 1024 * 1024) {
        throw new InputFileError(`Config file "${resolved}" exceeds 1 MB limit.`);
      }
      targetPath = resolved;
      break;
    }
  }

  if (!targetPath) {
    return { configPath: null, config: {} };
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(targetPath, 'utf8');
  } catch (err) {
    throw new InputFileError(
      `Failed to read config file "${targetPath}": ${(err as Error).message}`,
    );
  }

  let parsedJson: unknown;
  try {
    // Tolerate a UTF-8 byte-order mark (Windows PowerShell 5.1 writes one by default).
    parsedJson = JSON.parse(rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText);
  } catch (err) {
    throw new InputFileError(
      `Invalid JSON in config file "${targetPath}": ${(err as Error).message}`,
    );
  }

  const validated = CliConfigSchema.safeParse(parsedJson);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    const detail = issue ? `${issue.path.join('.') || 'root'}: ${issue.message}` : 'invalid schema';
    throw new CliUsageError(`Invalid config in "${targetPath}" (${detail}).`);
  }

  return {
    configPath: targetPath,
    config: validated.data,
  };
}
