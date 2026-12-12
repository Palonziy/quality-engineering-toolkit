import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import { decodeJsonBuffer } from '../input/file-reader.js';

export const DEFAULT_CONFIG_FILENAMES = ['.pwflakerc.json', 'pw-flake.config.json'] as const;

const ConfigSchema = z
  .object({
    format: z.enum(['terminal', 'json', 'markdown', 'html', 'github-annotations']).optional(),
    baseline: z.string().min(1).optional(),
    history: z.string().min(1).optional(),
    historyLimit: z.number().int().min(1).max(1000).optional(),
    maxFlakyRate: z.number().min(0).max(100).optional(),
    maxFlakyCount: z.number().int().min(0).max(1_000_000).optional(),
    maxNewFlakyCount: z.number().int().min(0).max(1_000_000).optional(),
    maxNewFlakyRate: z.number().min(0).max(100).optional(),
    maxFailureRate: z.number().min(0).max(100).optional(),
    maxFailedCount: z.number().int().min(0).max(1_000_000).optional(),
    failOnInterrupted: z.boolean().optional(),
    failOnInconclusive: z.boolean().optional(),
    allowEmpty: z.boolean().optional(),
    allowGlobalErrors: z.boolean().optional(),
    pathPrefix: z.string().max(1024).optional(),
    slowLimit: z.number().int().min(0).max(1000).optional(),
    slowThreshold: z.number().min(0).max(86_400_000).optional(),
    maxDisplay: z.number().int().min(0).max(1_000_000).optional(),
    maxInputMb: z.number().min(0.001).max(512).optional(),
    project: z.array(z.string().min(1)).optional(),
    tag: z.array(z.string().min(1)).optional(),
    redact: z.boolean().optional(),
    color: z.boolean().optional(),
    quiet: z.boolean().optional(),
  })
  .strict();

export type PwFlakeFileConfig = z.infer<typeof ConfigSchema>;

export interface LoadedConfigResult {
  configPath: string | null;
  config: PwFlakeFileConfig;
}

/**
 * Resolves a path written in a config file. Relative paths are relative to the directory of
 * the config file. For compatibility with releases that resolved them against the working
 * directory, a path that only exists relative to the working directory is still accepted.
 */
export function resolveConfigRelativePath(
  value: string,
  configPath: string | null,
  cwd: string = process.cwd(),
): string {
  if (configPath === null || path.isAbsolute(value) || value.trim() === '-') {
    return value;
  }
  const besideConfig = path.resolve(path.dirname(configPath), value);
  if (fs.existsSync(besideConfig)) {
    return besideConfig;
  }
  const besideCwd = path.resolve(cwd, value);
  return fs.existsSync(besideCwd) ? besideCwd : besideConfig;
}

export function loadCliConfig(
  explicitConfigPath?: string,
  cwd: string = process.cwd(),
): LoadedConfigResult {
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
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        if (fs.statSync(resolved).size > 1024 * 1024) {
          throw new InputFileError(`Config file "${resolved}" exceeds 1 MB limit.`);
        }
        targetPath = resolved;
        break;
      }
    }
  }

  if (!targetPath) {
    return { configPath: null, config: {} };
  }

  let rawText: string;
  try {
    rawText = decodeJsonBuffer(fs.readFileSync(targetPath), `config file "${targetPath}"`);
  } catch (err) {
    if (err instanceof InputFileError) {
      throw err;
    }
    throw new InputFileError(
      `Failed to read config file "${targetPath}": ${(err as Error).message}`,
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err) {
    throw new InputFileError(
      `Invalid JSON in config file "${targetPath}": ${(err as Error).message}`,
    );
  }

  const validated = ConfigSchema.safeParse(parsedJson);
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
