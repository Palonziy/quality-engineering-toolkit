import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadCliConfig } from '../../src/cli/config-loader.js';
import { CliUsageError, InputFileError } from '../../src/domain/errors.js';

describe('loadCliConfig', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-cfg-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('returns empty config when no config file exists in cwd', () => {
    const loaded = loadCliConfig(undefined, tempDir);
    expect(loaded.configPath).toBeNull();
    expect(loaded.config).toEqual({});
  });

  it('auto-discovers .pwflakerc.json and validates strict schema', () => {
    const cfgPath = path.join(tempDir, '.pwflakerc.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        format: 'markdown',
        maxFlakyRate: 3.5,
        failOnInterrupted: true,
        project: ['chromium'],
      }),
      'utf8',
    );

    const loaded = loadCliConfig(undefined, tempDir);
    expect(loaded.configPath).toBe(cfgPath);
    expect(loaded.config.maxFlakyRate).toBe(3.5);
    expect(loaded.config.failOnInterrupted).toBe(true);
  });

  it('rejects unknown keys, missing explicit config paths, and invalid JSON', () => {
    const badKeyPath = path.join(tempDir, 'pw-flake.config.json');
    fs.writeFileSync(badKeyPath, JSON.stringify({ unknownSetting: true }), 'utf8');
    expect(() => loadCliConfig(badKeyPath, tempDir)).toThrow(CliUsageError);

    expect(() => loadCliConfig(path.join(tempDir, 'missing.json'), tempDir)).toThrow(
      InputFileError,
    );

    const badJsonPath = path.join(tempDir, 'bad.json');
    fs.writeFileSync(badJsonPath, '{bad', 'utf8');
    expect(() => loadCliConfig(badJsonPath, tempDir)).toThrow(InputFileError);
  });
});
