import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveAllAuthMaterial } from '../../src/auth/auth-provider.js';
import { EXIT_CODES } from '../../src/cli/exit-codes.js';
import { loadConsistencyPolicyFile } from '../../src/config/policy-loader.js';
import { CliUsageError } from '../../src/domain/errors.js';
import { buildConsistencyReport } from '../../src/metrics/stats-aggregator.js';
import {
  renderConsistencyHtmlReport,
  renderSuiteHtmlReport,
} from '../../src/reporters/html-reporter.js';
import {
  renderConsistencyMarkdownReport,
  renderSuiteMarkdownReport,
} from '../../src/reporters/markdown-reporter.js';
import {
  renderConsistencyTerminalReport,
  renderSuiteTerminalReport,
} from '../../src/reporters/terminal-reporter.js';
import { executeConsistencySuite } from '../../src/runner/sample-executor.js';
import { runConsistencySuiteFiles } from '../../src/runner/suite-runner.js';
import { assertPolicySafetyPreFlight } from '../../src/security/safety-guards.js';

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

describe('differentiating features: setup chains, extends/defaults, 304/cache telemetry, OpenAPI init, quick, and suite', () => {
  const closers: Array<() => Promise<void>> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const c of closers.splice(0)) await c();
    for (const d of tempDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  it('executes sequential setup -> PATCH write -> conditional 304/cache telemetry probe -> cleanup', async () => {
    const items = new Map<string, { status: string; polls: number }>();
    let seq = 0;

    const srv = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        if (req.method === 'POST' && url.pathname === '/api/items') {
          seq += 1;
          const id = `item-${String(seq)}`;
          items.set(id, { status: 'DRAFT', polls: 0 });
          res.writeHead(201, { 'Content-Type': 'application/json', ETag: '"v1"' });
          res.end(JSON.stringify({ id, status: 'DRAFT' }));
          return;
        }
        if (req.method === 'PATCH' && url.pathname.startsWith('/api/items/')) {
          const id = url.pathname.split('/')[3] ?? '';
          const rec = items.get(id);
          if (!rec) {
            res.writeHead(404);
            res.end();
            return;
          }
          rec.status = 'PUBLISHED';
          res.writeHead(200, { 'Content-Type': 'application/json', ETag: '"v1"' });
          res.end(JSON.stringify({ id, status: 'PUBLISHED' }));
          return;
        }
        if (req.method === 'GET' && url.pathname.startsWith('/api/items/')) {
          const id = url.pathname.split('/')[3] ?? '';
          const rec = items.get(id);
          if (!rec) {
            res.writeHead(404);
            res.end();
            return;
          }
          rec.polls += 1;
          // Return 304 Not Modified with CDN cache headers on poll 1 & 2 when If-None-Match matches "v1"
          if (rec.polls <= 2 && req.headers['if-none-match'] === '"v1"') {
            res.writeHead(304, {
              ETag: '"v1"',
              'X-Cache': 'HIT',
              Age: '14',
            });
            res.end();
            return;
          }
          res.writeHead(200, {
            'Content-Type': 'application/json',
            ETag: '"v2"',
            'X-Cache': 'MISS',
            Age: '0',
          });
          res.end(JSON.stringify({ id, status: 'PUBLISHED' }));
          return;
        }
        if (req.method === 'DELETE' && url.pathname.startsWith('/api/items/')) {
          const id = url.pathname.split('/')[3] ?? '';
          items.delete(id);
          res.writeHead(204);
          res.end();
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => srv.close(() => resolve())));

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-setup-'));
    tempDirs.push(dir);
    const baseCfgPath = path.join(dir, 'base.yaml');
    const childCfgPath = path.join(dir, 'patch-publish.yaml');

    fs.writeFileSync(
      baseCfgPath,
      `
version: 1
target:
  baseUrl: "http://127.0.0.1:${String(addr.port)}"
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
auth:
  default: { type: none }
defaults:
  consistency:
    maxStalenessMs: 500
    pollIntervalMs: 15
    requestTimeoutMs: 300
    overallTimeoutMs: 1500
    useConditionalEtag: true
  qualityGate:
    maxTimeoutRatePercent: 0
`,
      'utf8',
    );

    fs.writeFileSync(
      childCfgPath,
      `
version: 1
extends: ./base.yaml
scenario:
  id: publish-with-setup
  samples: 2
  setup:
    - name: create-draft
      method: POST
      path: /api/items
      expectedStatus: [201]
      extract:
        itemId: $.id
  write:
    enabled: true
    method: PATCH
    path: /api/items/\${itemId}
    body: { status: PUBLISHED }
    expectedStatus: [200]
  probes:
    - name: read-published
      method: GET
      path: /api/items/\${itemId}
      assertions:
        - path: $.status
          equals: PUBLISHED
        - header: etag
          etagChanged: true
  cleanup:
    enabled: true
    method: DELETE
    path: /api/items/\${itemId}
    expectedStatus: [204]
`,
      'utf8',
    );

    const loaded = loadConsistencyPolicyFile(childCfgPath, {});
    expect(() => assertPolicySafetyPreFlight(loaded.policy, { allowWrites: false })).toThrow(
      CliUsageError,
    );
    assertPolicySafetyPreFlight(loaded.policy, { allowWrites: true });

    const authMap = await resolveAllAuthMaterial(loaded.policy, {});
    const suiteRes = await executeConsistencySuite(loaded.policy, authMap, { redact: true });
    const report = buildConsistencyReport({
      policy: loaded.policy,
      samples: suiteRes.samples,
      totalHttpRequests: suiteRes.totalHttpRequests,
      durationMs: suiteRes.durationMs,
      writesEnabled: true,
      cacheTelemetryByProbe: suiteRes.cacheTelemetryByProbe,
    });

    expect(report.qualityGate.passed).toBe(true);
    expect(report.samples.every((s) => s.cleanupStatus === 'passed')).toBe(true);
    const cache = report.probes['read-published']?.cacheTelemetry;
    expect(cache).toBeDefined();
    expect(cache?.conditional304Count).toBe(4); // 2 samples x 2 304 responses
    expect(cache?.cacheHitCount).toBe(4);
    expect(cache?.cacheMissCount).toBe(2);
    expect(cache?.maxObservedAgeSec).toBe(14);
    expect(cache?.distinctEtagsCount).toBe(2);

    expect(renderConsistencyTerminalReport(report)).toContain('Cache: hits=4 misses=2 304=4');
    expect(renderConsistencyMarkdownReport(report)).toContain(
      '## Cache & Conditional HTTP Telemetry',
    );
    expect(renderConsistencyHtmlReport(report)).toContain('Cache &amp; Conditional HTTP Telemetry');
  });

  it('rejects cyclic extends configs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-cyc-'));
    tempDirs.push(dir);
    const aPath = path.join(dir, 'a.yaml');
    const bPath = path.join(dir, 'b.yaml');
    fs.writeFileSync(aPath, 'version: 1\nextends: ./b.yaml\n', 'utf8');
    fs.writeFileSync(bPath, 'version: 1\nextends: ./a.yaml\n', 'utf8');
    expect(() => loadConsistencyPolicyFile(aPath, {})).toThrow(/Cyclic "extends"/i);
  });

  it('generates valid consistency.yaml from OpenAPI 3.x spec and runs quick + suite CLI workflows', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-cli-diff-'));
    tempDirs.push(dir);

    // 1. Test init --from-openapi -> validate
    const openApiPath = path.join(dir, 'openapi.yaml');
    fs.writeFileSync(
      openApiPath,
      `
openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://staging-orders.acme.test
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    OrderResponse:
      type: object
      properties:
        id: { type: string }
        status: { type: string }
        version: { type: integer }
    OrderList:
      type: object
      properties:
        items:
          type: array
          items:
            $ref: '#/components/schemas/OrderResponse'
paths:
  /api/orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                status: { type: string, example: CREATED }
      responses:
        '201':
          description: Created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OrderResponse'
    get:
      responses:
        '200':
          description: List
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OrderList'
  /api/orders/{id}:
    get:
      responses:
        '200':
          description: Detail
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OrderResponse'
`,
      'utf8',
    );

    const derivedCfg = path.join(dir, 'derived.yaml');
    const initRes = await runBinAsync([
      'init',
      '--from-openapi',
      openApiPath,
      '--output',
      derivedCfg,
    ]);
    expect(initRes.status).toBe(EXIT_CODES.SUCCESS);
    const derivedText = fs.readFileSync(derivedCfg, 'utf8');
    expect(derivedText).toContain('staging-orders.acme.test');
    expect(derivedText).toContain('monotonicIncrease: integer');

    const valRes = await runBinAsync(['validate', derivedCfg], {
      ...process.env,
      API_TOKEN: 'tok_openapi_valid',
    });
    expect(valRes.status).toBe(EXIT_CODES.SUCCESS);

    // 2. Live HTTP server for quick & suite CLI tests
    const orders = new Map<string, string>();
    let n = 0;
    const srv = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'POST' && url.pathname === '/api/orders') {
        n += 1;
        const id = `q-${String(n)}`;
        orders.set(id, 'CREATED');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id, status: 'CREATED' }));
        return;
      }
      if (req.method === 'GET' && url.pathname.startsWith('/api/orders/')) {
        const id = url.pathname.split('/')[3] ?? '';
        const st = orders.get(id);
        if (!st) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id, status: st }));
        return;
      }
      if (req.method === 'GET' && url.pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => srv.close(() => resolve())));
    const base = `http://127.0.0.1:${String(addr.port)}`;

    // 3. Zero-YAML quick write+read command
    const quickRes = await runBinAsync([
      'quick',
      'POST',
      `${base}/api/orders`,
      '--body',
      '{"status":"CREATED"}',
      '--extract',
      'orderId=$.id',
      '--read',
      'detail=/api/orders/${orderId}@expect:$.status=CREATED@slo:500@timeout:1200@transient:404',
      '--samples',
      '2',
      '--allow-writes',
      '--format',
      'json',
    ]);
    expect(quickRes.status).toBe(EXIT_CODES.SUCCESS);
    const parsedQuick = JSON.parse(quickRes.stdout) as { qualityGate: { passed: boolean } };
    expect(parsedQuick.qualityGate.passed).toBe(true);

    // 4. Zero-YAML quick GET read-only without --allow-writes
    const quickGet = await runBinAsync([
      'quick',
      'GET',
      `${base}/health`,
      '--samples',
      '2',
      '--format',
      'json',
    ]);
    expect(quickGet.status).toBe(EXIT_CODES.SUCCESS);

    // 5. Multi-scenario suite via programmatic API + built CLI
    const suiteDir = path.join(dir, 'suite');
    fs.mkdirSync(suiteDir);
    fs.writeFileSync(
      path.join(suiteDir, '01-health.yaml'),
      `
version: 1
target: { baseUrl: "${base}", environment: local }
safety: { allowedHosts: ['127.0.0.1'] }
auth: { default: { type: none } }
scenario:
  id: health-check
  samples: 2
  probes:
    - name: health
      method: GET
      path: /health
      consistency: { maxStalenessMs: 300, pollIntervalMs: 20, overallTimeoutMs: 600 }
      assertions: [{ path: $.ok, equals: true }]
`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(suiteDir, '02-orders.yaml'),
      `
version: 1
target: { baseUrl: "${base}", environment: local }
safety: { allowedHosts: ['127.0.0.1'] }
auth: { default: { type: none } }
scenario:
  id: orders-create
  samples: 2
  write:
    enabled: true
    method: POST
    path: /api/orders
    body: { status: CREATED }
    expectedStatus: [201]
    extract: { orderId: $.id }
  probes:
    - name: detail
      method: GET
      path: /api/orders/\${orderId}
      consistency: { maxStalenessMs: 400, pollIntervalMs: 20, overallTimeoutMs: 1000 }
      assertions: [{ path: $.status, equals: CREATED }]
`,
      'utf8',
    );

    const { suiteReport } = await runConsistencySuiteFiles({
      patterns: [`${suiteDir}/*.yaml`],
      allowWrites: true,
    });
    expect(suiteReport.summary.totalScenarios).toBe(2);
    expect(suiteReport.qualityGate.passed).toBe(true);
    expect(renderSuiteTerminalReport(suiteReport)).toContain('SUITE GATE PASSED');
    expect(renderSuiteMarkdownReport(suiteReport)).toContain('# API Consistency Suite Report');
    expect(renderSuiteHtmlReport(suiteReport)).toContain('API Consistency Suite Report');

    const suiteHtmlOut = path.join(dir, 'suite.html');
    const cliSuite = await runBinAsync([
      'suite',
      `${suiteDir}/*.yaml`,
      '--allow-writes',
      '--format',
      'html',
      '--output',
      suiteHtmlOut,
    ]);
    expect(cliSuite.status).toBe(EXIT_CODES.SUCCESS);
    expect(fs.readFileSync(suiteHtmlOut, 'utf8')).toContain('SUITE GATE PASSED');
  }, 20_000);
});
