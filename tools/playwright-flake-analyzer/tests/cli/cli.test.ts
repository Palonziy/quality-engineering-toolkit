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
const fixturePath = path.resolve(currentDir, '../fixtures/genuine-playwright-report.json');

function invokeInMemory(args: string[]) {
  let stdout = '';
  let stderr = '';
  return runCli(['node', 'pw-flake', ...args], {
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

describe('CLI behavior and exit codes', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-cli-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('prints help and version with exit code 0', async () => {
    const helpRes = await invokeInMemory(['--help']);
    expect(helpRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(helpRes.stdout).toContain('pw-flake');
    expect(helpRes.stdout).toContain('analyze');

    const verRes = await invokeInMemory(['--version']);
    expect(verRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(verRes.stdout.trim()).toBe('0.1.1');
  });

  it('analyzes genuine Playwright report in terminal, JSON, and Markdown formats with --quiet and --project filters', async () => {
    const termRes = await invokeInMemory(['analyze', fixturePath]);
    expect(termRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(termRes.stdout).toContain('PLAYWRIGHT FLAKE ANALYZER');
    expect(termRes.stdout).toContain('Analysis completed.');

    const quietRes = await invokeInMemory(['analyze', fixturePath, '--quiet']);
    expect(quietRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(quietRes.stdout).not.toContain('PLAYWRIGHT FLAKE ANALYZER');
    expect(quietRes.stdout).not.toContain('Analysis completed.');

    const filteredRes = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'json',
      '--project',
      'chromium',
    ]);
    expect(filteredRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    const parsed = JSON.parse(filteredRes.stdout) as {
      metrics: { totalLogicalTests: number; flakyTests: number };
    };
    expect(parsed.metrics.totalLogicalTests).toBe(9);
    expect(parsed.metrics.flakyTests).toBe(1);

    const outMd = path.join(tempDir, 'nested folder with spaces', 'reliability report.md');
    fs.mkdirSync(path.dirname(outMd), { recursive: true });
    const mdRes = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'markdown',
      '--output',
      outMd,
    ]);
    expect(mdRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(mdRes.stdout).toBe('');
    expect(fs.readFileSync(outMd, 'utf8')).toContain('# Playwright Reliability & Flake Analysis');

    const outHtml = path.join(tempDir, 'reliability-report.html');
    const htmlRes = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'html',
      '--output',
      outHtml,
    ]);
    expect(htmlRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    const htmlContent = fs.readFileSync(outHtml, 'utf8');
    expect(htmlContent).toContain('<!DOCTYPE html>');
    expect(htmlContent).toContain('Playwright Flake Analyzer');

    const annRes = await invokeInMemory(['analyze', fixturePath, '--format', 'github-annotations']);
    expect(annRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(annRes.stdout).toContain('::warning file=auth.spec.mjs');

    // Default command shorthand (omitting "analyze")
    const defaultCmdRes = await invokeInMemory([fixturePath, '--format', 'json']);
    expect(defaultCmdRes.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect((JSON.parse(defaultCmdRes.stdout) as { schemaVersion: string }).schemaVersion).toBe(
      '1.1.0',
    );
  });

  it('supports --config and --baseline with CLI flags overriding config values', async () => {
    const cfgPath = path.join(tempDir, 'pw-flake.config.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        format: 'json',
        maxNewFlakyCount: 0,
        baseline: fixturePath,
      }),
      'utf8',
    );

    const res = await invokeInMemory(['analyze', fixturePath, '--config', cfgPath]);
    expect(res.exitCode).toBe(EXIT_CODES.SUCCESS);
    const parsed = JSON.parse(res.stdout) as {
      baseline: { knownFlakyCount: number; newFlakyCount: number };
    };
    expect(parsed.baseline.knownFlakyCount).toBe(2);
    expect(parsed.baseline.newFlakyCount).toBe(0);
  });

  it('updates and reports --history across runs in JSON and Markdown formats', async () => {
    const histPath = path.join(tempDir, 'history.json');
    const run1 = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'json',
      '--history',
      histPath,
    ]);
    expect(run1.exitCode).toBe(EXIT_CODES.SUCCESS);

    const run2 = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'markdown',
      '--history',
      histPath,
    ]);
    expect(run2.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(run2.stdout).toContain('## Chronic Flaky Tests (History)');
    expect(run2.stdout).toContain('(2 recorded run(s))');
  });

  it('enforces quality gates, exits with code 2, and prints gate failures to stderr when --output is set', async () => {
    const outJson = path.join(tempDir, 'gate-report.json');
    const failRes = await invokeInMemory([
      'analyze',
      fixturePath,
      '--format',
      'json',
      '--output',
      outJson,
      '--max-flaky-rate',
      '5',
    ]);
    expect(failRes.exitCode).toBe(EXIT_CODES.QUALITY_GATE_FAILED);
    expect(failRes.stderr).toContain('Quality gate failed [maxFlakyRate]');
    const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8')) as {
      qualityGate: { passed: boolean };
    };
    expect(parsed.qualityGate.passed).toBe(false);
  });

  it('returns exit code 3 for invalid CLI flags, formats, or thresholds', async () => {
    expect((await invokeInMemory(['analyze', fixturePath, '--format', 'xml'])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );
    expect(
      (await invokeInMemory(['analyze', fixturePath, '--max-flaky-rate', '150'])).exitCode,
    ).toBe(EXIT_CODES.INVALID_ARGUMENTS);
    expect(
      (await invokeInMemory(['analyze', fixturePath, '--max-input-mb', '1000'])).exitCode,
    ).toBe(EXIT_CODES.INVALID_ARGUMENTS);
    expect((await invokeInMemory(['analyze', fixturePath, '--history-limit', '0'])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );
    expect((await invokeInMemory(['analyze', fixturePath, '--unknown-flag'])).exitCode).toBe(
      EXIT_CODES.INVALID_ARGUMENTS,
    );
  });

  it('returns exit code 4 for missing, empty, invalid JSON, and unsupported schemas', async () => {
    expect((await invokeInMemory(['analyze', path.join(tempDir, 'nope.json')])).exitCode).toBe(
      EXIT_CODES.INPUT_ERROR,
    );

    const badJson = path.join(tempDir, 'bad.json');
    fs.writeFileSync(badJson, '{bad', 'utf8');
    expect((await invokeInMemory(['analyze', badJson])).exitCode).toBe(EXIT_CODES.INPUT_ERROR);

    const wrongSchema = path.join(tempDir, 'wrong.json');
    fs.writeFileSync(wrongSchema, '{"hello":"world"}', 'utf8');
    expect((await invokeInMemory(['analyze', wrongSchema])).exitCode).toBe(EXIT_CODES.INPUT_ERROR);
  });

  it('returns exit code 5 when output already exists without --overwrite or matches input path', async () => {
    const inputCopy = path.join(tempDir, 'report.json');
    fs.copyFileSync(fixturePath, inputCopy);

    const sameFileRes = await invokeInMemory([
      'analyze',
      inputCopy,
      '--format',
      'json',
      '--output',
      inputCopy,
      '--overwrite',
    ]);
    expect(sameFileRes.exitCode).toBe(EXIT_CODES.OUTPUT_ERROR);

    const existingOut = path.join(tempDir, 'out.md');
    fs.writeFileSync(existingOut, 'existing', 'utf8');
    const noOverwriteRes = await invokeInMemory([
      'analyze',
      inputCopy,
      '--format',
      'markdown',
      '--output',
      existingOut,
    ]);
    expect(noOverwriteRes.exitCode).toBe(EXIT_CODES.OUTPUT_ERROR);
    expect(fs.readFileSync(existingOut, 'utf8')).toBe('existing');
  });

  it('runs the built dist CLI binary as a child process across stdin and exit codes 0, 2, 3, 4, 5', () => {
    // Exit 0 via file
    const stdout = execFileSync(
      process.execPath,
      [binPath, 'analyze', fixturePath, '--format', 'json'],
      {
        encoding: 'utf8',
      },
    );
    const parsed = JSON.parse(stdout) as {
      schemaVersion: string;
      metrics: { totalLogicalTests: number };
    };
    expect(parsed.schemaVersion).toBe('1.1.0');
    expect(parsed.metrics.totalLogicalTests).toBe(18);

    // Exit 0 via stdin "-"
    const fixtureContent = fs.readFileSync(fixturePath, 'utf8');
    const stdinRun = spawnSync(process.execPath, [binPath, 'analyze', '-', '--format', 'json'], {
      input: fixtureContent,
      encoding: 'utf8',
    });
    expect(stdinRun.status).toBe(EXIT_CODES.SUCCESS);
    expect((JSON.parse(stdinRun.stdout) as { input: { fileName: string } }).input.fileName).toBe(
      'stdin',
    );

    // Exit 2 (quality gate failed)
    const gateFail = spawnSync(
      process.execPath,
      [binPath, 'analyze', fixturePath, '--max-flaky-rate', '1'],
      { encoding: 'utf8' },
    );
    expect(gateFail.status).toBe(EXIT_CODES.QUALITY_GATE_FAILED);

    // Exit 3 (invalid CLI args)
    const badArg = spawnSync(process.execPath, [binPath, 'analyze', fixturePath, '--bad-flag'], {
      encoding: 'utf8',
    });
    expect(badArg.status).toBe(EXIT_CODES.INVALID_ARGUMENTS);

    // Exit 4 (missing input)
    const missingInput = spawnSync(
      process.execPath,
      [binPath, 'analyze', path.join(tempDir, 'missing.json')],
      { encoding: 'utf8' },
    );
    expect(missingInput.status).toBe(EXIT_CODES.INPUT_ERROR);

    // Exit 5 (output conflict)
    const outputConflict = spawnSync(
      process.execPath,
      [binPath, 'analyze', fixturePath, '--output', fixturePath, '--overwrite'],
      { encoding: 'utf8' },
    );
    expect(outputConflict.status).toBe(EXIT_CODES.OUTPUT_ERROR);
  });
});
