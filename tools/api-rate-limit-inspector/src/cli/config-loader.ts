import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { compileSafeScopeRegex } from '../analyzer/endpoint-normalizer.js';
import { CliUsageError, InputFileError } from '../domain/errors.js';

export const DEFAULT_CONFIG_FILENAMES = [
  '.rateinspectrc.json',
  'rate-inspect.config.json',
] as const;

const CustomHeaderRuleSchema = z
  .object({
    header: z.string().min(1),
    role: z.enum(['limit', 'remaining', 'reset', 'policy', 'retry_after']),
    resetUnit: z.enum(['seconds', 'ms', 'epoch_seconds', 'epoch_ms', 'duration_string']).optional(),
  })
  .strict();

const ScopeRuleSchema = z
  .object({
    name: z.string().min(1),
    hostPattern: z.string().min(1).optional(),
    method: z.string().min(1).optional(),
    pathPattern: z.string().min(1).optional(),
    bucketName: z.string().min(1),
    identityLabel: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((rule, ctx) => {
    for (const [field, val] of [
      ['hostPattern', rule.hostPattern],
      ['pathPattern', rule.pathPattern],
    ] as const) {
      if (!val) continue;
      try {
        compileSafeScopeRegex(val, field);
      } catch (err) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: err instanceof Error ? err.message : 'invalid pattern',
        });
      }
    }
  });

const ConfigSchema = z
  .object({
    adapter: z
      .enum([
        'auto',
        'newman',
        'newman-json',
        'postman-cli',
        'postman-cli-json',
        'har',
        'har-json',
        'bruno',
        'bruno-json',
      ])
      .transform((v) => {
        if (v === 'newman') return 'newman-json';
        if (v === 'postman-cli') return 'postman-cli-json';
        if (v === 'har') return 'har-json';
        if (v === 'bruno') return 'bruno-json';
        return v;
      })
      .optional(),
    provider: z.enum(['auto', 'github', 'openai', 'cloudflare', 'shopify', 'custom']).optional(),
    format: z.enum(['terminal', 'json', 'markdown', 'html']).optional(),
    max429Count: z.number().int().min(0).max(1_000_000).optional(),
    max429Rate: z.number().min(0).max(100).optional(),
    failOnSuspectedThrottle: z.boolean().optional(),
    maxDisplay: z.number().int().min(0).max(1_000_000).optional(),
    maxInputMb: z.number().min(0.001).max(512).optional(),
    redact: z.boolean().optional(),
    color: z.boolean().optional(),
    quiet: z.boolean().optional(),
    customHeaderRules: z.array(CustomHeaderRuleSchema).optional(),
    scopeRules: z.array(ScopeRuleSchema).optional(),
  })
  .strict();

export type RateInspectConfig = z.infer<typeof ConfigSchema>;

export interface LoadedConfigResult {
  configPath: string | null;
  config: RateInspectConfig;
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
      let stats: fs.Stats;
      try {
        stats = fs.statSync(resolved);
      } catch {
        continue;
      }
      if (!stats.isFile()) {
        continue;
      }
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
