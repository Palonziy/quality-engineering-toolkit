import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import { runCli } from '../../src/cli/program.js';
import {
  startSyntheticRaceServer,
  type SyntheticRaceServerHandle,
} from '../fixtures/synthetic-race-api.js';

describe('CLI commands and baseline comparison', () => {
  let server: SyntheticRaceServerHandle;
  let tmpDir: string;

  beforeAll(async () => {
    server = await startSyntheticRaceServer({
      inventoryBuggy: false,
      deterministicRaceBarrierCount: 0,
    });
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'raceguard-cli-'));
  });

  afterAll(async () => {
    await server.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('runs init, validate, quick, and compare end-to-end', async () => {
    const stdoutLogs: string[] = [];
    const stderrLogs: string[] = [];
    const io = {
      stdout: (s: string) => stdoutLogs.push(s),
      stderr: (s: string) => stderrLogs.push(s),
    };

    const policyFile = path.join(tmpDir, 'policy.yaml');
    const initCode = await runCli(
      ['init', '--out', policyFile, '--base-url', server.http1BaseUrl],
      io,
    );
    expect(initCode).toBe(EXIT_CODES.SUCCESS);

    const validateCode = await runCli(['validate', policyFile], io);
    expect(validateCode).toBe(EXIT_CODES.SUCCESS);

    const report1Path = path.join(tmpDir, 'report-base.json');
    const quickCode1 = await runCli(
      [
        'quick',
        `${server.http1BaseUrl}/api/coupon/redeem`,
        '--method',
        'POST',
        '--workers',
        '3',
        '--trials',
        '1',
        '--max-success',
        '1',
        '--allow-writes',
        '--format',
        'json',
        '--out',
        report1Path,
      ],
      io,
    );
    expect(quickCode1).toBe(EXIT_CODES.SUCCESS);

    const report2Path = path.join(tmpDir, 'report-curr.json');
    const quickCode2 = await runCli(
      [
        'quick',
        `${server.http1BaseUrl}/api/coupon/redeem`,
        '--method',
        'POST',
        '--workers',
        '3',
        '--trials',
        '1',
        '--max-success',
        '1',
        '--allow-writes',
        '--format',
        'json',
        '--out',
        report2Path,
      ],
      io,
    );
    expect(quickCode2).toBe(EXIT_CODES.SUCCESS);

    const compareCode = await runCli(
      ['compare', '--baseline', report1Path, '--current', report2Path, '--format', 'markdown'],
      io,
    );
    expect(compareCode).toBe(EXIT_CODES.SUCCESS);
    expect(stdoutLogs.join('')).toContain('RaceGuard Comparison');
    expect(stderrLogs.join('')).toBe('');
  });

  it('returns INVALID_ARGUMENTS on invalid CLI flags', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runCli(['quick', 'not-a-valid-url'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
    });
    expect(code).toBe(EXIT_CODES.INVALID_ARGUMENTS);
  });
});
