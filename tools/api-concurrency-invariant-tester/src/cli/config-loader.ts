import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';
import type { AllowedEnvironment, ReleaseMode } from '../domain/types.js';
import { readBoundedTextFile } from '../input/file-reader.js';

export interface CliDefaultsConfig {
  environment?: AllowedEnvironment | undefined;
  releaseMode?: ReleaseMode | undefined;
  format?: 'terminal' | 'json' | 'markdown' | 'html' | 'github' | undefined;
}

const CliDefaultsSchema = z
  .object({
    environment: z
      .enum(['local', 'dev', 'development', 'test', 'ci', 'staging', 'sandbox'])
      .optional(),
    releaseMode: z.enum(['barrier', 'http2-single-packet', 'http1-last-byte']).optional(),
    format: z.enum(['terminal', 'json', 'markdown', 'html', 'github']).optional(),
  })
  .strict();

const CONFIG_FILENAMES = ['.raceguardrc.json', 'raceguard.config.json'];

export async function loadCliDefaults(cwd: string = process.cwd()): Promise<CliDefaultsConfig> {
  for (const filename of CONFIG_FILENAMES) {
    const candidate = path.join(cwd, filename);
    try {
      await fs.access(candidate);
    } catch {
      continue;
    }

    const loaded = readBoundedTextFile(candidate, 'CLI config', 64 * 1024);
    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(loaded.content);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON';
      throw new InputFileError(`Malformed CLI config "${filename}": ${msg}`);
    }

    const result = CliDefaultsSchema.safeParse(rawParsed);
    if (!result.success) {
      const first = result.error.issues[0];
      const msg = first ? `${first.path.join('.') || 'root'}: ${first.message}` : 'invalid schema';
      throw new InputFileError(`Invalid CLI config "${filename}" (${msg}).`);
    }
    return result.data;
  }
  return {};
}
