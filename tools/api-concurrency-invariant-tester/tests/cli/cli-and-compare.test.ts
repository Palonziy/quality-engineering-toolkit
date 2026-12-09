import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import { runCli } from '../../src/cli/program.js';
import {
  formatRaceTerminalReport,
  formatSuiteTerminalReport,
} from '../../src/reporters/terminal-reporter.js';
import { executeRacePolicySuite } from '../../src/scheduler/suite-runner.js';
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

  it('runs init, init --force, init --from-openapi, validate, run --out --overwrite, quick, and compare', async () => {
    const stdoutLogs: string[] = [];
    const stderrLogs: string[] = [];
    const io = {
      stdout: (s: string) => stdoutLogs.push(s),
      stderr: (s: string) => stderrLogs.push(s),
      env: { ...process.env, CLI_TEST_TOKEN: 'cli-secret-token-val' },
    };

    const policyFile = path.join(tmpDir, 'policy.yaml');
    const initCode = await runCli(
      ['init', '--out', policyFile, '--base-url', server.http1BaseUrl],
      io,
    );
    expect(initCode).toBe(EXIT_CODES.SUCCESS);

    // init --force should succeed and overwrite cleanly
    const initForceCode = await runCli(
      ['init', '--out', policyFile, '--base-url', server.http1BaseUrl, '--force'],
      io,
    );
    expect(initForceCode).toBe(EXIT_CODES.SUCCESS);

    // init --from-openapi
    const openApiPath = path.join(tmpDir, 'openapi.yaml');
    await fs.writeFile(
      openApiPath,
      `
openapi: 3.0.0
servers:
  - url: ${server.http1BaseUrl}
paths:
  /api/inventory/{product-id}:
    get:
      responses:
        '200': { description: ok }
  /api/orders:
    post:
      operationId: createOrder
      responses:
        '201': { description: created }
`,
      'utf8',
    );
    const oaPolicyPath = path.join(tmpDir, 'oa-policy.yaml');
    const oaCode = await runCli(['init', '--from-openapi', openApiPath, '--out', oaPolicyPath], io);
    expect(oaCode).toBe(EXIT_CODES.SUCCESS);
    const oaGenerated = await fs.readFile(oaPolicyPath, 'utf8');
    expect(oaGenerated).toContain('${product_id}');

    const validateCode = await runCli(['validate', policyFile], io);
    expect(validateCode).toBe(EXIT_CODES.SUCCESS);

    // run --out first write + --overwrite second write
    const runHtmlOut = path.join(tmpDir, 'report.html');
    const runCode1 = await runCli(
      ['run', '--config', policyFile, '--allow-writes', '--format', 'html', '--out', runHtmlOut],
      io,
    );
    expect(runCode1).toBe(EXIT_CODES.SUCCESS);
    const runCode2 = await runCli(
      [
        'run',
        '--config',
        policyFile,
        '--allow-writes',
        '--format',
        'html',
        '--out',
        runHtmlOut,
        '--overwrite',
      ],
      io,
    );
    expect(runCode2).toBe(EXIT_CODES.SUCCESS);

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
        '--auth-bearer-env',
        'CLI_TEST_TOKEN',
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

    const suiteReport = await executeRacePolicySuite([policyFile], { allowWrites: true });
    expect(suiteReport.qualityGate.passed).toBe(true);
    expect(suiteReport.summary.passedScenarios).toBe(1);
    expect(formatSuiteTerminalReport(suiteReport)).toContain('RaceGuard Suite Report');
    if (suiteReport.scenarios[0]) {
      expect(formatRaceTerminalReport(suiteReport.scenarios[0].report)).toContain(
        'RaceGuard Report',
      );
    }
  });

  it('catches safety violations during validate and malformed JSON during compare', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      stdout: (s: string) => out.push(s),
      stderr: (s: string) => err.push(s),
    };

    const unsafePolicy = path.join(tmpDir, 'unsafe.yaml');
    await fs.writeFile(
      unsafePolicy,
      `
version: 1
target:
  baseUrl: https://evil.example.com
  environment: staging
safety:
  allowedHosts: [staging.example.internal]
scenario:
  id: bad-host
  operation:
    method: GET
    path: /status
    readOnly: true
  invariants:
    - name: max1
      type: max-successful-operations
      maximum: 1
`,
      'utf8',
    );
    const valCode = await runCli(['validate', unsafePolicy], io);
    expect(valCode).toBe(EXIT_CODES.INVALID_ARGUMENTS);

    const badReport = path.join(tmpDir, 'bad-report.json');
    await fs.writeFile(badReport, '{"notAReport":true}', 'utf8');
    const badCmpCode = await runCli(
      ['compare', '--baseline', badReport, '--current', badReport],
      io,
    );
    expect(badCmpCode).toBe(EXIT_CODES.INPUT_ERROR);

    const urlCode = await runCli(['quick', 'not-a-valid-url'], io);
    expect(urlCode).toBe(EXIT_CODES.INVALID_ARGUMENTS);
  });
});
