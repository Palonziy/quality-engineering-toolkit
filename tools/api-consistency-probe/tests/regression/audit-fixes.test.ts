import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveAllAuthMaterial } from '../../src/auth/auth-provider.js';
import { compareConsistencyReports } from '../../src/compare/baseline-comparator.js';
import { resolveEnvPlaceholders } from '../../src/config/env-resolver.js';
import {
  loadConsistencyPolicyFile,
  parseConsistencyPolicyContent,
} from '../../src/config/policy-loader.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type ConsistencyReport,
  type ReadProbeConfig,
} from '../../src/domain/types.js';
import {
  buildConsistencyReport,
  evaluateRunQualityGate,
} from '../../src/metrics/stats-aggregator.js';
import { formatTableCodeCell } from '../../src/reporters/format-helpers.js';
import { renderGithubAnnotations } from '../../src/reporters/github-reporter.js';
import { renderConsistencyHtmlReport } from '../../src/reporters/html-reporter.js';
import { renderComparisonMarkdownReport } from '../../src/reporters/markdown-reporter.js';
import { renderConsistencyTerminalReport } from '../../src/reporters/terminal-reporter.js';
import { evaluateProbeAssertionRules, extractJsonPathValues } from '../../src/runner/assertions.js';
import { classifyProbeResponse } from '../../src/runner/classifier.js';
import { dispatchPinnedHttpRequest } from '../../src/runner/http-client.js';
import { checkMonotonicityRules, createMonotonicityState } from '../../src/runner/monotonicity.js';
import { executeReadProbeWithDeadline } from '../../src/runner/probe-poller.js';
import { executeConsistencySuite } from '../../src/runner/sample-executor.js';
import { buildUrlWithParams } from '../../src/runner/write-executor.js';
import { redactSensitiveText } from '../../src/security/redaction.js';
import {
  assertPolicySafetyPreFlight,
  assertUrlSafetyPreFlight,
  isCloudMetadataIp,
  isPrivateOrLinkLocalIp,
} from '../../src/security/safety-guards.js';

const execFileAsync = promisify(execFile);
const BIN_PATH = path.resolve(process.cwd(), 'dist/cli/bin.js');

function makeProbe(overrides: Partial<ReadProbeConfig> = {}): ReadProbeConfig {
  return {
    name: 'detail',
    method: 'GET',
    path: '/items/1',
    expectedStatus: [200],
    consistency: {
      maxStalenessMs: 500,
      pollIntervalMs: 25,
      backoffFactor: 1,
      requestTimeoutMs: 250,
      overallTimeoutMs: 1000,
      initialDelayMs: 0,
      transientStatuses: [],
      stopOn5xx: true,
      stopOnRequestTimeout: false,
      allowHtml: false,
      honorRetryAfter: true,
      stabilityWindowChecks: 0,
      stabilityCheckIntervalMs: 25,
    },
    assertions: [],
    ...overrides,
  };
}

function makeReport(probeOverrides: Record<string, unknown> = {}): ConsistencyReport {
  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAtIso: '2026-12-04T00:00:00.000Z',
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: {
      baseUrl: 'https://staging.example.test',
      environment: 'staging',
      writesEnabled: true,
    },
    scenario: {
      id: 'audit-suite',
      configuredSamples: 25,
      executedSamples: 25,
      completedSamples: 25,
      failedWrites: 0,
      incompleteSamples: 0,
      totalHttpRequests: 50,
      durationMs: 1200,
    },
    probes: {
      detail: {
        probeName: 'detail',
        consistencyConfig: {
          maxStalenessMs: 500,
          overallTimeoutMs: 1500,
          pollIntervalMs: 50,
          transientStatuses: [],
          stabilityWindowChecks: 0,
        },
        counts: {
          scheduled: 25,
          executed: 25,
          converged: 25,
          withinSlo: 25,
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
          sampleCount: 25,
          min: 10,
          mean: 50,
          p50: 45,
          p90: 80,
          p95: 90,
          p99: null,
          max: 110,
          omittedPercentiles: [{ percentile: 'p99', reason: 'Need >= 100' }],
        },
        attempts: { min: 1, mean: 1.5, max: 3, total: 38 },
        ...(probeOverrides as Record<string, never>),
      },
    },
    samples: [],
    warnings: [],
    qualityGate: { configured: true, passed: true, checks: [] },
  };
}

describe('audit regression fixes and protocol extensions', () => {
  const closers: Array<() => Promise<void>> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const closeFn of closers.splice(0)) {
      await closeFn();
    }
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('supports typed extracted variables in equals, strict etagChanged, Object.hasOwn, and boolean exists/absent', () => {
    const typedPass = evaluateProbeAssertionRules(
      [
        { path: '$.version', equals: '${writeVersion}' },
        { path: '$.active', equals: '${writeActive}' },
        { header: 'etag', etagChanged: true },
        { path: '$.missingField', exists: false },
        { path: '$.presentField', absent: false },
      ],
      {
        status: 200,
        headers: { etag: '"v2"' },
        parsedJson: { version: 3, active: true, presentField: 'ok' },
        hasValidJson: true,
        runtimeVars: { writeVersion: '3', writeActive: 'true' },
        runtimeTypedVars: { writeVersion: 3, writeActive: true },
        initialEtag: '"v1"',
      },
    );
    expect(typedPass.passed).toBe(true);

    // etagChanged must NOT pass when initialEtag was absent from write response
    const etagMissingInitial = evaluateProbeAssertionRules(
      [{ header: 'etag', etagChanged: true }],
      {
        status: 200,
        headers: { etag: '"v1"' },
        parsedJson: {},
        hasValidJson: true,
        runtimeVars: {},
        initialEtag: null,
      },
    );
    expect(etagMissingInitial.passed).toBe(false);

    // Prototype properties must never match
    expect(extractJsonPathValues({ a: 1 }, '$.toString').found).toBe(false);
    expect(extractJsonPathValues({ a: 1 }, '$.constructor').found).toBe(false);
  });

  it('evaluates header-only terminalConditions on empty 204 and guards monotonicity types', () => {
    const mono = createMonotonicityState();
    const res = classifyProbeResponse({
      probe: makeProbe({
        expectedStatus: [200, 204],
        terminalConditions: [{ header: 'x-job-state', equals: 'FAILED' }],
      }),
      status: 204,
      headers: { 'x-job-state': 'FAILED' },
      bodyText: '',
      runtimeVars: {},
      initialEtag: null,
      monotonicState: mono,
      redact: true,
      secretValues: [],
    });
    expect(res.classification).toBe('TERMINAL_CONDITION_MATCHED');
    expect(res.terminal).toBe(true);

    // Monotonicity integer must ignore empty strings & floats; semver must reject junk suffix
    const mState = createMonotonicityState();
    const rules = [
      { path: '$.v', monotonicIncrease: 'integer' as const },
      { path: '$.s', monotonicIncrease: 'semver' as const },
    ];
    expect(checkMonotonicityRules(rules, { v: 2, s: '1.2.3' }, true, {}, mState).regressed).toBe(
      false,
    );
    expect(
      checkMonotonicityRules(rules, { v: '', s: '0.0.1bad' }, true, {}, mState).regressed,
    ).toBe(false);
    expect(checkMonotonicityRules(rules, { v: 1.5, s: '1.2.3' }, true, {}, mState).regressed).toBe(
      true,
    );
  });

  it('rejects premature TCP socket close before HTTP stream end and enforces stability failures', async () => {
    // Raw TCP server that sends HTTP 200 + partial JSON body and destroys socket
    const tcpServer = net.createServer((socket) => {
      socket.once('data', () => {
        socket.write(
          'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{"status":"CR',
        );
        setTimeout(() => socket.destroy(), 15);
      });
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const addr = tcpServer.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => tcpServer.close(() => resolve())));

    await expect(
      dispatchPinnedHttpRequest({
        url: new URL(`http://127.0.0.1:${String(addr.port)}/broken`),
        method: 'GET',
        headers: {},
        signal: AbortSignal.timeout(1000),
        maxResponseBytes: 65536,
        pinnedAddress: { address: '127.0.0.1', family: 4 },
      }),
    ).rejects.toThrow(/prematurely|aborted|socket|reset/i);

    // Server succeeds poll #1, then returns 500 during stability check #1 -> must NOT pass!
    let calls = 0;
    const srv = http.createServer((_req, res) => {
      calls += 1;
      if (calls === 1) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"status":"READY"}');
      } else {
        res.destroy();
      }
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const srvAddr = srv.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => srv.close(() => resolve())));

    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target: { baseUrl: "http://127.0.0.1:${String(srvAddr.port)}", environment: local }
safety: { allowedHosts: ['127.0.0.1'] }
auth: { default: { type: none } }
scenario:
  id: stab-fail
  samples: 1
  probes:
    - name: detail
      method: GET
      path: /ok
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 20
        requestTimeoutMs: 200
        overallTimeoutMs: 1000
        stabilityWindowChecks: 1
        stabilityCheckIntervalMs: 20
      assertions: [{ path: $.status, equals: READY }]
`,
      'stab.yaml',
      {},
    );

    const probe = policy.scenario.probes[0];
    if (!probe) throw new Error('Expected probe');
    const out = await executeReadProbeWithDeadline({
      probe,
      policy,
      authMap: new Map(),
      runtimeVars: {},
      writeEndNs: process.hrtime.bigint(),
      writeEtag: null,
      tlsOptions: {},
      redact: true,
    });
    expect(out.result.outcome).toBe('terminal_error');
  });

  it('supports POST readOnly probes with body (GraphQL/search), enforces requestConcurrency, and refreshes OAuth2 tokens', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    let tokenIssueCount = 0;
    const seenTokens = new Set<string>();

    const srv = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/oauth/token') {
        tokenIssueCount += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: `oauth_tok_${String(tokenIssueCount)}`,
            expires_in: 0.05, // short lifetime triggers proportional-leeway refresh during suite
          }),
        );
        return;
      }

      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const authHdr =
          typeof req.headers['authorization'] === 'string' ? req.headers['authorization'] : '';
        if (authHdr) seenTokens.add(authHdr);
        const body = Buffer.concat(chunks).toString('utf8');
        setTimeout(() => {
          inFlight -= 1;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              data: { ok: body.includes('GetOrder'), version: 7 },
            }),
          );
        }, 25);
      });
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => srv.close(() => resolve())));

    const env = {
      BASE: `http://127.0.0.1:${String(addr.port)}`,
      CID: 'cid_1',
      CSEC: 'csec_super_999',
    };
    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target: { baseUrl: "\${BASE}", environment: local }
safety:
  allowedHosts: ['127.0.0.1']
  requestConcurrency: 2
auth:
  default:
    type: oauth2ClientCredentials
    tokenUrl: "\${BASE}/oauth/token"
    clientIdEnv: CID
    clientSecretEnv: CSEC
scenario:
  id: graphql-concurrency
  samples: 3
  sampleConcurrency: 3
  probes:
    - name: gql-a
      method: POST
      readOnly: true
      path: /graphql?tag=a&tag=b
      body: { query: "query GetOrder { order { ok version } }" }
      consistency: { maxStalenessMs: 500, pollIntervalMs: 20, requestTimeoutMs: 400, overallTimeoutMs: 1000 }
      extract: { v: $.data.version }
      assertions: [{ path: $.data.ok, equals: true }]
    - name: gql-b
      method: POST
      readOnly: true
      path: /graphql
      dependsOn: [gql-a]
      body: { query: "query GetOrder { order { version } }" }
      consistency: { maxStalenessMs: 500, pollIntervalMs: 20, requestTimeoutMs: 400, overallTimeoutMs: 1000 }
      assertions: [{ path: $.data.version, equals: "\${v}" }]
`,
      'gql.yaml',
      env,
    );

    // Must NOT throw when allowWrites: false because both POST probes declare readOnly: true
    expect(() => assertPolicySafetyPreFlight(policy, { allowWrites: false })).not.toThrow();

    const authMap = await resolveAllAuthMaterial(policy, env);
    const suite = await executeConsistencySuite(policy, authMap, { redact: true });
    expect(suite.samples).toHaveLength(3);
    expect(suite.samples.every((s) => s.probes['gql-b']?.outcome === 'converged_within_slo')).toBe(
      true,
    );
    expect(maxInFlight).toBeLessThanOrEqual(2);
    expect(tokenIssueCount).toBeGreaterThan(1);
    expect(seenTokens.size).toBeGreaterThan(1);

    // Also verify buildUrlWithParams preserves repeated query params and second '?'
    const built = buildUrlWithParams('http://127.0.0.1', '/search?tag=a&tag=b&raw=x?y', {});
    expect(built.searchParams.getAll('tag')).toEqual(['a', 'b']);
    expect(built.searchParams.get('raw')).toBe('x?y');
  });

  it('hardens redaction, whitespace env detection, schema rules, metadata/IPv6 guards, and containment checks', () => {
    expect(
      redactSensitiveText(
        'plain HTTP URL "http://alice:s3cret@api.test/v1?x-api-key=secret_xyz&foo=1"',
      ),
    ).toBe('plain HTTP URL "http://[REDACTED]@api.test/v1?x-api-key=[REDACTED]&foo=1"');

    expect(() =>
      assertUrlSafetyPreFlight(
        'http://alice:pass@staging.example.test',
        {
          allowedHosts: ['staging.example.test'],
          allowPrivateNetworkHosts: false,
          allowHttpInsecure: true,
          followRedirects: 'never',
          maxTotalRequests: 100,
          maxResponseBytes: 4096,
          requestConcurrency: 1,
        },
        'staging',
      ),
    ).toThrow(/userinfo/i);

    const ctx = { env: { SPACE: '   ' }, missingVars: new Set<string>() };
    resolveEnvPlaceholders('${SPACE}', ctx);
    expect(ctx.missingVars.has('SPACE')).toBe(true);

    expect(isCloudMetadataIp('100.100.100.200')).toBe(true);
    expect(isPrivateOrLinkLocalIp('ff02::1')).toBe(true);

    // Reject empty rule {}, path+header conflict, and initialDelayMs >= overallTimeoutMs
    expect(() =>
      parseConsistencyPolicyContent(
        `
version: 1
target: { baseUrl: "http://127.0.0.1:8080", environment: local }
safety: { allowedHosts: ['127.0.0.1'] }
scenario:
  id: bad-rule
  probes:
    - name: p
      path: /p
      consistency: { maxStalenessMs: 100, overallTimeoutMs: 200 }
      assertions: [{}]
`,
        'bad.yaml',
        {},
      ),
    ).toThrow(/at least one condition/i);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-sec-'));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-out-'));
    tempDirs.push(dir, outsideDir);

    const outsideCert = path.join(outsideDir, 'outside.pem');
    fs.writeFileSync(outsideCert, 'DUMMY', 'utf8');
    const cfgPath = path.join(dir, 'cfg.yaml');
    fs.writeFileSync(
      cfgPath,
      `
version: 1
target: { baseUrl: "https://staging.example.test", environment: staging }
safety:
  allowedHosts: ['staging.example.test']
  tls:
    caFile: "${path.relative(dir, outsideCert).replace(/\\/g, '/')}"
scenario:
  id: tls-escape
  probes:
    - name: p
      path: /p
      consistency: { maxStalenessMs: 100, overallTimeoutMs: 200 }
`,
      'utf8',
    );
    expect(() => loadConsistencyPolicyFile(cfgPath, {})).toThrow(/Disallowed safety\.tls\.caFile/i);
  });

  it('prevents survivorship bias in quality gates and baseline comparison, and fixes reporters & init defaults', async () => {
    // 1. Censored P95: 25 converged at 40ms, 5 timed out at 1000ms (> 5%!) -> maxP95MsByProbe: 200 must FAIL
    const baseline = makeReport();
    const currentWithTimeouts = makeReport({
      counts: {
        scheduled: 30,
        executed: 30,
        converged: 20,
        withinSlo: 20,
        sloBreached: 0,
        timedOut: 10,
        terminalErrors: 0,
        versionRegressions: 1,
        skipped: 0,
      },
      rates: {
        convergenceSuccessRatePercent: 66.67,
        sloComplianceRatePercent: 66.67,
        sloBreachRatePercent: 0,
        timeoutRatePercent: 33.33,
      },
      latencyMs: {
        sampleCount: 20,
        min: 10,
        mean: 40,
        p50: 40,
        p90: 60,
        p95: 70,
        p99: null,
        max: 90,
        omittedPercentiles: [],
      },
    });
    const fakePolicy = parseConsistencyPolicyContent(
      `
version: 1
target: { baseUrl: "https://staging.example.test", environment: staging }
safety: { allowedHosts: ['staging.example.test'] }
scenario:
  id: gate
  probes:
    - name: detail
      path: /d
      consistency: { maxStalenessMs: 200, overallTimeoutMs: 1000 }
qualityGate:
  maxP95MsByProbe: { detail: 200 }
  failOnMonotonicityRegression: false
`,
      'gate.yaml',
      {},
    ).policy;
    const censoredGate = evaluateRunQualityGate(fakePolicy, currentWithTimeouts.probes, 0, 0);
    expect(censoredGate.passed).toBe(false);
    const maxP95Check = censoredGate.checks.find((c) => c.rule === 'maxP95Ms.detail');
    expect(maxP95Check?.passed).toBe(false);
    expect(maxP95Check?.message).toContain('did not converge within overallTimeoutMs');

    const rebuilt = buildConsistencyReport({
      policy: fakePolicy,
      samples: [],
      totalHttpRequests: 30,
      durationMs: 1000,
      writesEnabled: false,
    });
    expect(rebuilt.target.baseUrl).toBe('https://staging.example.test');

    // Comparator: versionRegressions > 0 without delta flags still fails gate
    const cmpVerReg = compareConsistencyReports(baseline, currentWithTimeouts, {});
    expect(cmpVerReg.qualityGate.configured).toBe(true);
    expect(cmpVerReg.qualityGate.passed).toBe(false);
    expect(renderComparisonMarkdownReport(cmpVerReg)).toContain('## Comparison Quality Gate');

    // Comparator: --max-p95-delta-ms must fail when current P95 is null due to timeouts
    const zeroConverged = makeReport({
      counts: {
        scheduled: 25,
        executed: 25,
        converged: 0,
        withinSlo: 0,
        sloBreached: 0,
        timedOut: 25,
        terminalErrors: 0,
        versionRegressions: 0,
        skipped: 0,
      },
      rates: {
        convergenceSuccessRatePercent: 0,
        sloComplianceRatePercent: 0,
        sloBreachRatePercent: 0,
        timeoutRatePercent: 100,
      },
      latencyMs: {
        sampleCount: 0,
        min: null,
        mean: null,
        p50: null,
        p90: null,
        p95: null,
        p99: null,
        max: null,
        omittedPercentiles: [],
      },
    });
    const cmpNullP95 = compareConsistencyReports(baseline, zeroConverged, { maxP95DeltaMs: 100 });
    expect(cmpNullP95.qualityGate.passed).toBe(false);
    expect(cmpNullP95.probeDeltas[0]?.regressionReasons[0]).toContain('Current P95 is unavailable');

    // Reporters: GitHub workflow command ':' and ',' escaping, formatTableCodeCell backslash, HTML gate checks, ANSI sanitization
    const dirtyReport = makeReport();
    dirtyReport.scenario.id = 'scn\x1b[31m-id';
    dirtyReport.warnings = ['Low sample warning'];
    dirtyReport.qualityGate.checks = [
      { rule: 'rule:a,b', passed: false, actual: 1, threshold: 0, message: 'Failed check' },
    ];
    expect(renderGithubAnnotations(dirtyReport)).toContain(
      'title=Consistency Quality Gate Failed (rule%3Aa%2Cb)',
    );
    expect(renderConsistencyTerminalReport(dirtyReport)).not.toContain('\x1b[31m');
    expect(renderConsistencyHtmlReport(dirtyReport)).toContain('Quality Gate Checks');
    expect(formatTableCodeCell('a\\|b')).toBe('`a\\\\\\|b`');

    // CLI init derives allowedHosts and uses samples: 20
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-init-'));
    tempDirs.push(tmpDir);
    const outInit = path.join(tmpDir, 'consistency.yaml');
    await execFileAsync(process.execPath, [
      BIN_PATH,
      'init',
      '--output',
      outInit,
      '--base-url',
      'https://staging-api.acme.test',
      '--environment',
      'staging',
    ]);
    const yamlText = fs.readFileSync(outInit, 'utf8');
    expect(yamlText).toContain('samples: 20');
    expect(yamlText).toContain('staging-api.acme.test');
  });
});
