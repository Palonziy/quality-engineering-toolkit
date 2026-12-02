import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import { runCli } from '../../src/cli/program.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(currentDir, '../..');
const binPath = path.join(pkgRoot, 'dist', 'cli', 'bin.js');
const fixture0Path = path.resolve(currentDir, '../fixtures/genuine-newman-report.json');
const fixtureDelayPath = path.resolve(currentDir, '../fixtures/genuine-newman-delayed-report.json');

function invokeInMemory(args: string[]) {
  let stdout = '';
  let stderr = '';
  return runCli(['node', 'rate-inspect', ...args], {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
    isStdoutTty: false,
    noColorEnv: true,
  }).then((exitCode) => ({ exitCode, stdout, stderr }));
}

describe('rate-inspect CLI commands & exit codes', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rate-inspect-cli-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('prints help and version with exit code 0', async () => {
    const helpRes = await invokeInMemory(['--help']);
    expect(helpRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(helpRes.stdout).toContain('rate-inspect');
    expect(helpRes.stdout).toContain('analyze');
    expect(helpRes.stdout).toContain('compare');
    expect(helpRes.stdout).toContain('explain');

    const verRes = await invokeInMemory(['--version']);
    expect(verRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(verRes.stdout.trim()).toBe('0.1.0');
  });

  it('supports analyze, explain, compare (--profile & --profiles-file), and --config precedence', async () => {
    const termRes = await invokeInMemory(['analyze', fixture0Path]);
    expect(termRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(termRes.stdout).toContain('API RATE LIMIT INSPECTOR');
    expect(termRes.stdout).toContain('Affected Endpoints');

    const cmpTermRes = await invokeInMemory([
      'compare',
      fixture0Path,
      fixtureDelayPath,
      '--profile',
      '0:delay=0',
      '--profile',
      '1:delay=60',
    ]);
    expect(cmpTermRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(cmpTermRes.stdout).toContain('API RATE LIMIT PACING COMPARISON');

    const jsonRes = await invokeInMemory(['analyze', fixture0Path, '--format', 'json']);
    expect(jsonRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    const parsedJson = JSON.parse(jsonRes.stdout) as {
      schemaVersion: string;
      metrics: { rateLimitedCount: number };
    };
    expect(parsedJson.schemaVersion).toBe('1.0.0');
    expect(parsedJson.metrics.rateLimitedCount).toBe(2);

    const explainRes = await invokeInMemory(['explain', fixture0Path]);
    expect(explainRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(explainRes.stdout).toContain('RATE-INSPECT EXPLAIN');
    expect(explainRes.stdout).toContain('First Trigger:');

    const cmpRes = await invokeInMemory([
      'compare',
      fixture0Path,
      fixtureDelayPath,
      '--profile',
      '0:delay=0,label=no-delay',
      '--profile',
      '1:delay=60,label=delayed',
      '--format',
      'markdown',
    ]);
    expect(cmpRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(cmpRes.stdout).toContain('# API Rate Limit Pacing Profile Comparison');
    expect(cmpRes.stdout).toContain('no-delay');
    expect(cmpRes.stdout).toContain('-2');

    // Test --profiles-file
    const manifestPath = path.join(tempDir, 'profiles.json');
    fs.writeFileSync(
      manifestPath,
      JSON.stringify([
        { report: fixture0Path, label: 'baseline-0ms', delayRequestMs: 0 },
        { report: fixtureDelayPath, label: 'paced-60ms', delayRequestMs: 60 },
      ]),
      'utf8',
    );
    const manifestCmp = await invokeInMemory([
      'compare',
      '--profiles-file',
      manifestPath,
      '--format',
      'json',
    ]);
    expect(manifestCmp.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect((JSON.parse(manifestCmp.stdout) as { profiles: unknown[] }).profiles).toHaveLength(2);

    // Config file with custom scope rule
    const cfgPath = path.join(tempDir, '.rateinspectrc.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        format: 'json',
        scopeRules: [
          {
            name: 'export-bucket',
            method: 'POST',
            pathPattern: '/export$',
            bucketName: 'heavy-exports',
          },
        ],
      }),
      'utf8',
    );
    const cfgRun = await invokeInMemory([fixture0Path, '--config', cfgPath]);
    expect(cfgRun.exitCode).toBe(EXIT_CODES.SUCCESS);
    const parsedCfg = JSON.parse(cfgRun.stdout) as {
      affectedEndpoints: Array<{ bucketKey: string }>;
    };
    expect(parsedCfg.affectedEndpoints[0]?.bucketKey).toBe('bucket:heavy-exports');

    // Windows drive-prefixed --profile spec and "adapter": "newman" config alias
    const winProfileCmp = await invokeInMemory([
      'compare',
      fixture0Path,
      fixtureDelayPath,
      '--profile',
      `${fixture0Path}:delay=0,label=win-base`,
      '--profile',
      `${fixtureDelayPath}:delay=60,label=win-paced`,
      '--format',
      'json',
    ]);
    expect(winProfileCmp.exitCode).toBe(EXIT_CODES.SUCCESS);
    const parsedWinCmp = JSON.parse(winProfileCmp.stdout) as {
      profiles: Array<{ label: string; delayRequestMs: number | null }>;
    };
    expect(parsedWinCmp.profiles[0]?.label).toBe('win-base');
    expect(parsedWinCmp.profiles[0]?.delayRequestMs).toBe(0);
    expect(parsedWinCmp.profiles[1]?.label).toBe('win-paced');

    const aliasCfgPath = path.join(tempDir, 'alias.config.json');
    fs.writeFileSync(aliasCfgPath, JSON.stringify({ adapter: 'newman', format: 'json' }), 'utf8');
    expect((await invokeInMemory([fixture0Path, '--config', aliasCfgPath])).exitCode).toBe(
      EXIT_CODES.SUCCESS,
    );

    const badRegexCfgPath = path.join(tempDir, 'bad-regex.config.json');
    fs.writeFileSync(
      badRegexCfgPath,
      JSON.stringify({
        scopeRules: [{ name: 'r1', hostPattern: '(a+)+', bucketName: 'b1' }],
      }),
      'utf8',
    );
    expect((await invokeInMemory([fixture0Path, '--config', badRegexCfgPath])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );

    const htmlOut = path.join(tempDir, 'report.html');
    const htmlRes = await invokeInMemory([
      'analyze',
      fixture0Path,
      '--format',
      'html',
      '--output',
      htmlOut,
    ]);
    expect(htmlRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(fs.readFileSync(htmlOut, 'utf8')).toContain('API Rate Limit Diagnostic Report');

    const cmpHtmlRes = await invokeInMemory([
      'compare',
      fixture0Path,
      fixtureDelayPath,
      '--format',
      'html',
    ]);
    expect(cmpHtmlRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(cmpHtmlRes.stdout).toContain('API Rate Limit Pacing Profile Comparison');
  });

  it('enforces quality gates (exit 2), CLI usage errors (exit 3), input errors (exit 4), and output safety (exit 5)', async () => {
    const outPath = path.join(tempDir, 'gate.md');
    const gateFail = await invokeInMemory([
      'analyze',
      fixture0Path,
      '--format',
      'markdown',
      '--output',
      outPath,
      '--max-429-count',
      '0',
    ]);
    expect(gateFail.exitCode).toBe(EXIT_CODES.QUALITY_GATE_FAILED);
    expect(gateFail.stderr).toContain('Quality gate failed [max429Count]');
    expect(fs.existsSync(outPath)).toBe(true);

    expect((await invokeInMemory(['analyze', fixture0Path, '--format', 'xml'])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );
    expect((await invokeInMemory(['compare', fixture0Path])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );
    expect((await invokeInMemory(['analyze', path.join(tempDir, 'missing.json')])).exitCode).toBe(
      EXIT_CODES.INPUT_ERROR,
    );

    const copyIn = path.join(tempDir, 'copy.json');
    fs.copyFileSync(fixture0Path, copyIn);
    expect(
      (
        await invokeInMemory([
          'analyze',
          copyIn,
          '--format',
          'json',
          '--output',
          copyIn,
          '--overwrite',
        ])
      ).exitCode,
    ).toBe(EXIT_CODES.OUTPUT_ERROR);
  });

  it('executes built dist CLI binary via child process across stdin and exit codes 0, 2, 3, 4, 5', () => {
    const out = execFileSync(
      process.execPath,
      [binPath, 'analyze', fixture0Path, '--format', 'json'],
      { encoding: 'utf8' },
    );
    expect(
      (JSON.parse(out) as { metrics: { rateLimitedCount: number } }).metrics.rateLimitedCount,
    ).toBe(2);

    const stdinRun = spawnSync(process.execPath, [binPath, 'analyze', '-', '--format', 'json'], {
      input: fs.readFileSync(fixture0Path, 'utf8'),
      encoding: 'utf8',
    });
    expect(stdinRun.status).toBe(EXIT_CODES.SUCCESS);

    expect(
      spawnSync(process.execPath, [binPath, 'analyze', fixture0Path, '--fail-on-429'], {
        encoding: 'utf8',
      }).status,
    ).toBe(EXIT_CODES.QUALITY_GATE_FAILED);

    expect(
      spawnSync(process.execPath, [binPath, 'analyze', fixture0Path, '--bad-opt'], {
        encoding: 'utf8',
      }).status,
    ).toBe(EXIT_CODES.INVALID_ARGUMENTS);

    expect(
      spawnSync(process.execPath, [binPath, 'analyze', path.join(tempDir, 'nope.json')], {
        encoding: 'utf8',
      }).status,
    ).toBe(EXIT_CODES.INPUT_ERROR);

    expect(
      spawnSync(
        process.execPath,
        [binPath, 'analyze', fixture0Path, '--output', fixture0Path, '--overwrite'],
        { encoding: 'utf8' },
      ).status,
    ).toBe(EXIT_CODES.OUTPUT_ERROR);
  });
});
