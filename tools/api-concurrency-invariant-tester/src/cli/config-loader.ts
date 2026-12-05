import fs from 'node:fs/promises';
import path from 'node:path';
import type { AllowedEnvironment, ReleaseMode } from '../domain/types.js';
import { readBoundedTextFile } from '../input/file-reader.js';

export interface CliDefaultsConfig {
  environment?: AllowedEnvironment;
  releaseMode?: ReleaseMode;
  format?: 'terminal' | 'json' | 'markdown' | 'html' | 'github';
}

const CONFIG_FILENAMES = ['.raceguardrc.json', 'raceguard.config.json'];

export async function loadCliDefaults(cwd: string = process.cwd()): Promise<CliDefaultsConfig> {
  for (const filename of CONFIG_FILENAMES) {
    const candidate = path.join(cwd, filename);
    try {
      await fs.access(candidate);
    } catch {
      continue;
    }
    try {
      const loaded = readBoundedTextFile(candidate, 'CLI config', 64 * 1024);
      const parsed = JSON.parse(loaded.content) as unknown;
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      return {};
    }
  }
  return {};
}
