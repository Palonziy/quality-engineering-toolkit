import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import type { AuthzRegressionReport } from '../../src/domain/types.js';
import {
  extractPullRequestNumber,
  renderGithubAnnotations,
  STICKY_COMMENT_MARKER,
} from '../../src/reporters/github-reporter.js';
import {
  startSyntheticApiServer,
  type SyntheticServerHandle,
} from '../fixtures/synthetic-api-server.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(currentDir, '../..');
const binPath = path.join(pkgRoot, 'dist', 'cli', 'bin.js');

async function runBinAsync(
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ status: code, stdout, stderr }));
  });
}

describe('authz-check CLI binary & GitHub integrations', () => {
  let tempDir: string;
  let server: SyntheticServerHandle | null = null;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'authz-cli-'));
  });

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('executes built dist CLI binary across validate, plan, run, HTML output, and exit codes 0, 2, 3, 4, 5', async () => {
    server = await startSyntheticApiServer();

    const openApiPath = path.join(tempDir, 'openapi.yaml');
    fs.writeFileSync(
      openApiPath,
      `
openapi: 3.0.3
info: { title: Test API, version: '1.0' }
paths:
  /api/v1/invoices/{invoiceId}:
    get:
      operationId: getInvoice
      parameters:
        - { name: invoiceId, in: path, required: true, schema: { type: string } }
      responses: { '200': { description: OK } }
  /api/v1/admin/audit-logs:
    get:
      operationId: getAudit
      responses: { '200': { description: OK } }
`,
      'utf8',
    );

    const policyPath = path.join(tempDir, 'authz-policy.yaml');
    fs.writeFileSync(
      policyPath,
      `
version: 1
target: { baseUrl: '${server.baseUrl}', environment: ci }
safety: { allowedHosts: ['127.0.0.1'] }
actors:
  userA: { roles: [user], tenant: tenant-1, auth: { type: bearer, tokenEnv: TEST_UA } }
  userB: { roles: [user], tenant: tenant-1, auth: { type: bearer, tokenEnv: TEST_UB } }
resources:
  invA:
    operationId: getInvoice
    ownerActor: userA
    tenant: tenant-1
    parameters: { path: { invoiceId: inv-101 } }
policies:
  - id: allow-a
    actors: [userA]
    resources: [invA]
    action: read
    expected: allow
    expectedStatus: [200]
  - id: deny-b
    actors: [userB]
    resources: [invA]
    action: read
    expected: deny
    expectedStatus: [403]
`,
      'utf8',
    );

    const env = { ...process.env, TEST_UA: 'tok_t1_userA_syn999', TEST_UB: 'tok_t1_userB_syn999' };

    const helpRes = await runBinAsync(['--help']);
    expect(helpRes.status).toBe(EXIT_CODES.SUCCESS);
    expect(helpRes.stdout).toContain('authz-check');

    const valPass = await runBinAsync(
      ['validate', '--policy', policyPath, '--openapi', openApiPath],
      env,
    );
    expect(valPass.status).toBe(EXIT_CODES.SUCCESS);
    expect(valPass.stdout).toContain('OpenAPI coverage: 1/2');

    // Uncovered OpenAPI operation gate -> exit 2
    const valFailUncovered = await runBinAsync(
      [
        'validate',
        '--policy',
        policyPath,
        '--openapi',
        openApiPath,
        '--fail-on-uncovered-operations',
      ],
      env,
    );
    expect(valFailUncovered.status).toBe(EXIT_CODES.QUALITY_GATE_FAILED);

    const planRes = await runBinAsync(
      ['plan', '--policy', policyPath, '--openapi', openApiPath, '--format', 'json'],
      env,
    );
    expect(planRes.status).toBe(EXIT_CODES.SUCCESS);
    expect((JSON.parse(planRes.stdout) as { plannedCases: unknown[] }).plannedCases).toHaveLength(
      2,
    );

    const htmlOut = path.join(tempDir, 'report.html');
    const runPass = await runBinAsync(
      [
        'run',
        '--policy',
        policyPath,
        '--openapi',
        openApiPath,
        '--format',
        'html',
        '--output',
        htmlOut,
      ],
      env,
    );
    expect(runPass.status).toBe(EXIT_CODES.SUCCESS);
    expect(fs.readFileSync(htmlOut, 'utf8')).toContain('API Authorization Regression Report');

    // Flip BOLA bug ON -> regression triggers exit code 2 + verify JSON annotations
    server.flags.enableBolaBug = true;
    const jsonOut = path.join(tempDir, 'report.json');
    const runFail = await runBinAsync(
      [
        'run',
        '--policy',
        policyPath,
        '--openapi',
        openApiPath,
        '--format',
        'json',
        '--output',
        jsonOut,
      ],
      env,
    );
    expect(runFail.status).toBe(EXIT_CODES.QUALITY_GATE_FAILED);

    const parsedReport = JSON.parse(fs.readFileSync(jsonOut, 'utf8')) as AuthzRegressionReport;
    const annotations = renderGithubAnnotations(parsedReport);
    expect(annotations).toContain('::error title=FAIL_BOLA (API1%3A2023)::');
    expect(STICKY_COMMENT_MARKER).toContain('api-authz-regression');

    // Exit code 3: missing env var / bad args
    const missingEnvRun = await runBinAsync(['validate', '--policy', policyPath], {
      PATH: process.env['PATH'],
    });
    expect(missingEnvRun.status).toBe(EXIT_CODES.INVALID_ARGUMENTS);

    // Exit code 4: missing input file
    const missingFileRun = await runBinAsync([
      'validate',
      '--policy',
      path.join(tempDir, 'missing.yaml'),
    ]);
    expect(missingFileRun.status).toBe(EXIT_CODES.INPUT_ERROR);

    // Exit code 5: input self-overwrite protection
    const overwriteSelf = await runBinAsync(
      [
        'plan',
        '--policy',
        policyPath,
        '--openapi',
        openApiPath,
        '--output',
        policyPath,
        '--overwrite',
      ],
      env,
    );
    expect(overwriteSelf.status).toBe(EXIT_CODES.OUTPUT_ERROR);

    const eventPath = path.join(tempDir, 'event.json');
    fs.writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 77 } }), 'utf8');
    expect(extractPullRequestNumber(eventPath)).toBe(77);

    const initOut = path.join(tempDir, 'generated-policy.yaml');
    const initRes = await runBinAsync(['init', '--openapi', openApiPath, '--output', initOut]);
    expect(initRes.status).toBe(EXIT_CODES.SUCCESS);
    expect(fs.existsSync(initOut)).toBe(true);

    const validateInitRes = await runBinAsync(
      ['validate', '--policy', initOut, '--openapi', openApiPath],
      {
        ...process.env,
        API_BASE_URL: server.baseUrl,
        USER_A_TOKEN: 'tok_a',
        USER_B_TOKEN: 'tok_b',
        ADMIN_TOKEN: 'tok_admin',
        TEST_INVOICEID: 'inv-101',
      },
    );
    expect(validateInitRes.status).toBe(EXIT_CODES.SUCCESS);
  }, 25_000);
});
