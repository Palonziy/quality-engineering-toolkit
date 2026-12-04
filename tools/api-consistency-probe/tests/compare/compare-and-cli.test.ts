import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import { compareConsistencyReports } from '../../src/compare/baseline-comparator.js';
import type { ConsistencyReport } from '../../src/domain/types.js';
import { TOOL_NAME, TOOL_VERSION, REPORT_SCHEMA_VERSION } from '../../src/domain/types.js';
import {
  extractPullRequestNumber,
  renderGithubAnnotations,
  STICKY_COMMENT_MARKER,
} from '../../src/reporters/github-reporter.js';
import {
  startSyntheticEventualServer,
  type SyntheticEventualServer,
} from '../fixtures/synthetic-eventual-api.js';

const execFileAsync = promisify(execFile);
const BIN_PATH = path.resolve(process.cwd(), 'dist/cli/bin.js');

async function runBinAsync(
  args: string[],
  env: Record<string, string | undefined> = process.env,
): Promise<{ status: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, [BIN_PATH, ...args], { env });
    return { status: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const execErr = err as { code?: number; stdout?: string; stderr?: string };
    return {
      status: typeof execErr.code === 'number' ? execErr.code : 1,
      stdout: execErr.stdout ?? '',
      stderr: execErr.stderr ?? '',
    };
  }
}

function makeSyntheticReport(
  overrides: Partial<{
    p50Detail: number;
    p95Detail: number;
    p50Search: number;
    p95Search: number;
    timeoutSearch: number;
    samples: number;
    env: 'staging' | 'local';
    searchSlo: number;
  }>,
): ConsistencyReport {
  const samples = overrides.samples ?? 25;
  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: '2026-12-04T00:00:00.000Z',
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: {
      baseUrl: 'https://staging.example.test',
      environment: overrides.env ?? 'staging',
      writesEnabled: true,
    },
    scenario: {
      id: 'orders',
      configuredSamples: samples,
      executedSamples: samples,
      completedSamples: samples,
      failedWrites: 0,
      incompleteSamples: 0,
      totalHttpRequests: samples * 4,
      durationMs: 2500,
    },
    probes: {
      'order-detail': {
        probeName: 'order-detail',
        consistencyConfig: {
          maxStalenessMs: 500,
          overallTimeoutMs: 1500,
          pollIntervalMs: 50,
          transientStatuses: [],
          stabilityWindowChecks: 0,
        },
        counts: {
          scheduled: samples,
          executed: samples,
          converged: samples,
          withinSlo: samples,
          sloBreached: 0,
          timedOut: 0,
          terminalErrors: 0,
          versionRegressions: 0,
          skipped: 0,
        },
        rates: {
          convergenceSuccessRatePercent: 100,
          sloComplianceRatePercent: 100,
          sloBreachRatePercent: 0,
          timeoutRatePercent: 0,
        },
        latencyMs: {
          sampleCount: samples,
          min: 20,
          mean: overrides.p50Detail ?? 100,
          p50: overrides.p50Detail ?? 100,
          p90: 150,
          p95: overrides.p95Detail ?? 180,
          p99: null,
          max: 210,
          omittedPercentiles: [{ percentile: 'p99', reason: 'Need >= 100' }],
        },
        attempts: { min: 1, mean: 1.5, max: 3, total: samples * 2 },
      },
      'order-search': {
        probeName: 'order-search',
        consistencyConfig: {
          maxStalenessMs: overrides.searchSlo ?? 2000,
          overallTimeoutMs: 3500,
          pollIntervalMs: 100,
          transientStatuses: [],
          stabilityWindowChecks: 0,
        },
        counts: {
          scheduled: samples,
          executed: samples,
          converged: samples - Math.round((samples * (overrides.timeoutSearch ?? 0)) / 100),
          withinSlo: samples,
          sloBreached: 0,
          timedOut: Math.round((samples * (overrides.timeoutSearch ?? 0)) / 100),
          terminalErrors: 0,
          versionRegressions: 0,
          skipped: 0,
        },
        rates: {
          convergenceSuccessRatePercent: 100 - (overrides.timeoutSearch ?? 0),
          sloComplianceRatePercent: 100,
          sloBreachRatePercent: 0,
          timeoutRatePercent: overrides.timeoutSearch ?? 0,
        },
        latencyMs: {
          sampleCount: samples,
          min: 100,
          mean: overrides.p50Search ?? 350,
          p50: overrides.p50Search ?? 350,
          p90: 500,
          p95: overrides.p95Search ?? 600,
          p99: null,
          max: 700,
          omittedPercentiles: [{ percentile: 'p99', reason: 'Need >= 100' }],
        },
        attempts: { min: 1, mean: 3, max: 6, total: samples * 3 },
      },
    },
    samples: [],
    warnings: [],
    qualityGate: { configured: true, passed: true, checks: [] },
  };
}

describe('baseline comparison & built CLI binary workflows', () => {
  let server: SyntheticEventualServer | null = null;
  let tempDir = '';

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
      tempDir = '';
    }
  });

  it('detects per-probe latency regression independently even when another probe improves', () => {
    const baseline = makeSyntheticReport({ p50Detail: 150, p95Detail: 250, p95Search: 400 });
    const current = makeSyntheticReport({
      p50Detail: 80, // improved!
      p95Detail: 140,
      p95Search: 950, // regressed +550ms!
      timeoutSearch: 8,
      env: 'local',
      searchSlo: 3000,
    });

    const cmp = compareConsistencyReports(baseline, current, {
      maxP95DeltaMs: 200,
      maxTimeoutRateDelta: 2,
      minSamples: 30,
    });

    expect(cmp.qualityGate.passed).toBe(false);
    expect(cmp.warnings.some((w) => w.includes('Environment changed'))).toBe(true);
    expect(cmp.warnings.some((w) => w.includes('SLO config changed'))).toBe(true);
    expect(cmp.warnings.some((w) => w.includes('Low sample count'))).toBe(true);

    const detail = cmp.probeDeltas.find((d) => d.probeName === 'order-detail');
    const search = cmp.probeDeltas.find((d) => d.probeName === 'order-search');
    expect(detail?.regressed).toBe(false);
    expect(search?.regressed).toBe(true);
  });

  it('executes built CLI across init, validate, run (JSON/HTML), compare, and exit codes 0,2,3,4,5', async () => {
    server = await startSyntheticEventualServer({ detailDelayMs: 30, searchDelayMs: 60 });
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-cli-'));

    const initPath = path.join(tempDir, 'starter.yaml');
    const initRes = await runBinAsync(['init', '--output', initPath]);
    expect(initRes.status).toBe(EXIT_CODES.SUCCESS);
    expect(fs.existsSync(initPath)).toBe(true);

    const cfgPath = path.join(tempDir, 'consistency.yaml');
    fs.writeFileSync(
      cfgPath,
      `
version: 1
target:
  baseUrl: ${server.baseUrl}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
auth:
  default:
    type: bearer
    tokenEnv: CLI_TOKEN
scenario:
  id: cli-orders
  samples: 2
  write:
    enabled: true
    method: POST
    path: /api/orders
    body:
      clientOrderId: ord-\${SAMPLE_UUID}
    expectedStatus: [201]
    extract:
      orderId: $.id
  probes:
    - name: order-detail
      method: GET
      path: /api/orders/\${orderId}
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 20
        requestTimeoutMs: 300
        overallTimeoutMs: 1000
      assertions:
        - path: $.status
          equals: CREATED
`,
      'utf8',
    );
    const env = { ...process.env, CLI_TOKEN: 'tok_cli_integration_99' };

    const valRes = await runBinAsync(['validate', cfgPath], env);
    expect(valRes.status).toBe(EXIT_CODES.SUCCESS);
    expect(valRes.stdout).toContain('Validation passed');

    // Double opt-in safety -> missing --allow-writes -> exit 3
    const noWrites = await runBinAsync(['run', cfgPath], env);
    expect(noWrites.status).toBe(EXIT_CODES.INVALID_ARGUMENTS);

    const jsonPath = path.join(tempDir, 'baseline.json');
    const runJson = await runBinAsync(
      ['run', cfgPath, '--allow-writes', '--format', 'json', '--output', jsonPath],
      env,
    );
    expect(runJson.status).toBe(EXIT_CODES.SUCCESS);
    const parsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8')) as ConsistencyReport;
    expect(parsed.scenario.completedSamples).toBe(2);

    const htmlPath = path.join(tempDir, 'report.html');
    const runHtml = await runBinAsync(
      ['run', cfgPath, '--allow-writes', '--format', 'html', '--output', htmlPath],
      env,
    );
    expect(runHtml.status).toBe(EXIT_CODES.SUCCESS);
    expect(fs.readFileSync(htmlPath, 'utf8')).toContain('API Consistency Probe Report');

    // Compare baseline vs itself -> exit 0
    const cmpOk = await runBinAsync(['compare', jsonPath, jsonPath, '--max-p50-delta-ms', '50']);
    expect(cmpOk.status).toBe(EXIT_CODES.SUCCESS);

    // Timeout gate fail -> exit 2
    server.flags.detailTransient404Ms = 5000;
    const failPath = path.join(tempDir, 'fail.json');
    const failCfgPath = path.join(tempDir, 'fail.yaml');
    fs.writeFileSync(
      failCfgPath,
      fs
        .readFileSync(cfgPath, 'utf8')
        .replace(
          'overallTimeoutMs: 1000',
          'overallTimeoutMs: 120\n        transientStatuses: [404]\n      __end__:',
        )
        .replace('maxStalenessMs: 500', 'maxStalenessMs: 100')
        .replace('      __end__:\n', '') + '\nqualityGate:\n  maxTimeoutRatePercent: 0\n',
      'utf8',
    );
    const runFail = await runBinAsync(
      ['run', failCfgPath, '--allow-writes', '--format', 'json', '--output', failPath],
      env,
    );
    expect(runFail.status).toBe(EXIT_CODES.QUALITY_GATE_FAILED);
    const failReport = JSON.parse(fs.readFileSync(failPath, 'utf8')) as ConsistencyReport;
    expect(renderGithubAnnotations(failReport)).toContain('::warning title=Consistency Timeout');
    expect(STICKY_COMMENT_MARKER).toContain('api-consistency-probe');

    // Exit 4: missing config file
    const missingFile = await runBinAsync(['validate', path.join(tempDir, 'nope.yaml')]);
    expect(missingFile.status).toBe(EXIT_CODES.INPUT_ERROR);

    // Exit 5: input self-overwrite protection
    const overwriteSelf = await runBinAsync(
      ['run', cfgPath, '--allow-writes', '--output', cfgPath, '--overwrite'],
      env,
    );
    expect(overwriteSelf.status).toBe(EXIT_CODES.OUTPUT_ERROR);

    const evt = path.join(tempDir, 'evt.json');
    fs.writeFileSync(evt, JSON.stringify({ pull_request: { number: 12 } }), 'utf8');
    expect(extractPullRequestNumber(evt)).toBe(12);
  }, 25_000);
});
