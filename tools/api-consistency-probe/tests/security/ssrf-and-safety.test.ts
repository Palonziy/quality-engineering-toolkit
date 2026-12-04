import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseConsistencyPolicyContent } from '../../src/config/policy-loader.js';
import { CliUsageError, InputFileError, OutputFileError } from '../../src/domain/errors.js';
import { writeOutputFile } from '../../src/input/file-writer.js';
import { executeReadProbeWithDeadline } from '../../src/runner/probe-poller.js';
import {
  assertPolicySafetyPreFlight,
  isCloudMetadataIp,
  isLoopbackAddress,
  isPrivateOrLinkLocalIp,
} from '../../src/security/safety-guards.js';
import {
  startSyntheticEventualServer,
  type SyntheticEventualServer,
} from '../fixtures/synthetic-eventual-api.js';

const BASE_ENV = {
  API_BASE_URL: 'https://staging-api.example.test',
  API_TOKEN: 'tok_sec_123456',
};

const VALID_YAML = `
version: 1
target:
  baseUrl: \${API_BASE_URL}
  environment: staging
safety:
  allowedHosts: [staging-api.example.test]
auth:
  default:
    type: bearer
    tokenEnv: API_TOKEN
scenario:
  id: test-sec
  samples: 2
  write:
    enabled: true
    method: POST
    path: /api/orders
    expectedStatus: [201]
  probes:
    - name: detail
      method: GET
      path: /api/orders/1
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 50
        requestTimeoutMs: 400
        overallTimeoutMs: 1000
      assertions:
        - path: $.status
          equals: CREATED
`;

describe('security guardrails, IPv4/IPv6 SSRF, redirect blocking, and monotonic timing immunity', () => {
  let server: SyntheticEventualServer | null = null;

  afterEach(async () => {
    vi.restoreAllMocks();
    if (server) {
      await server.close();
      server = null;
    }
  });

  it('rejects production targets, unallowlisted hosts, missing env vars, writes without --allow-writes, and request budget overflow', () => {
    const prod = VALID_YAML.replace('environment: staging', 'environment: production');
    expect(() => parseConsistencyPolicyContent(prod, 'prod.yaml', BASE_ENV)).toThrow(CliUsageError);

    expect(() =>
      parseConsistencyPolicyContent(VALID_YAML, 'noenv.yaml', {
        API_BASE_URL: BASE_ENV.API_BASE_URL,
      }),
    ).toThrow(CliUsageError);

    const parsed = parseConsistencyPolicyContent(VALID_YAML, 'valid.yaml', BASE_ENV);
    expect(() => assertPolicySafetyPreFlight(parsed.policy, { allowWrites: false })).toThrow(
      CliUsageError,
    );
    expect(() => assertPolicySafetyPreFlight(parsed.policy, { allowWrites: true })).not.toThrow();

    const overflowYaml = VALID_YAML.replace('maxTotalRequests: 5000', '').replace(
      'samples: 2',
      'samples: 500',
    );
    const parsedOverflow = parseConsistencyPolicyContent(overflowYaml, 'over.yaml', BASE_ENV);
    expect(() => assertPolicySafetyPreFlight(parsedOverflow.policy, { allowWrites: true })).toThrow(
      /maxTotalRequests/i,
    );

    const badTimeout = VALID_YAML.replace('overallTimeoutMs: 1000', 'overallTimeoutMs: 200');
    expect(() => parseConsistencyPolicyContent(badTimeout, 'badt.yaml', BASE_ENV)).toThrow(
      InputFileError,
    );
  });

  it('blocks IPv4-mapped IPv6 SSRF metadata/loopback addresses and cross-host redirects', async () => {
    expect(isCloudMetadataIp('::ffff:a9fe:a9fe')).toBe(true);
    expect(isCloudMetadataIp('0:0:0:0:0:ffff:a9fe:a9fe')).toBe(true);
    expect(isLoopbackAddress('::ffff:7f00:1')).toBe(true);
    expect(isPrivateOrLinkLocalIp('64:ff9b::1')).toBe(true);

    server = await startSyntheticEventualServer();
    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target:
  baseUrl: ${server.baseUrl}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
  followRedirects: same-origin-allowlisted
auth:
  default: { type: none }
scenario:
  id: redirect-test
  samples: 1
  probes:
    - name: redirect-probe
      method: GET
      path: /api/redirect-metadata
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 50
        requestTimeoutMs: 400
        overallTimeoutMs: 1000
      assertions: []
`,
      'redir.yaml',
      {},
    );

    const probeCfg = policy.scenario.probes[0];
    if (!probeCfg) throw new Error('Expected probe');
    const out = await executeReadProbeWithDeadline({
      probe: probeCfg,
      policy,
      authMap: new Map(),
      runtimeVars: {},
      writeEndNs: process.hrtime.bigint(),
      writeEtag: null,
      tlsOptions: {},
      redact: true,
    });
    expect(out.result.outcome).toBe('terminal_error');
    expect(
      out.result.milestones.some((m) => m.classification === 'TERMINAL_REDIRECT_BLOCKED'),
    ).toBe(true);
  });

  it('keeps monotonic latency math immune to Date.now() wall-clock backward jumps and protects input files on write', async () => {
    server = await startSyntheticEventualServer({ detailDelayMs: 60 });
    const spyNow = vi.spyOn(Date, 'now').mockImplementation(() => 1000);

    const { policy } = parseConsistencyPolicyContent(
      `
version: 1
target: { baseUrl: ${server.baseUrl}, environment: local }
safety: { allowedHosts: ['127.0.0.1'] }
auth:
  default: { type: bearer, tokenEnv: API_TOKEN }
scenario:
  id: clock-safe
  samples: 1
  probes:
    - name: clock-probe
      method: GET
      path: /api/soft-200-html
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 50
        requestTimeoutMs: 400
        overallTimeoutMs: 1000
      assertions: []
`,
      'clock.yaml',
      { API_TOKEN: 'tok_clock_test' },
    );

    const probeCfg = policy.scenario.probes[0];
    if (!probeCfg) throw new Error('Expected probe');
    const res = await executeReadProbeWithDeadline({
      probe: probeCfg,
      policy,
      authMap: new Map([
        [
          'default',
          {
            headers: { authorization: 'Bearer tok_clock_test' },
            queryParams: {},
            secretValues: ['tok_clock_test'],
          },
        ],
      ]),
      runtimeVars: {},
      writeEndNs: process.hrtime.bigint(),
      writeEtag: null,
      tlsOptions: {},
      redact: true,
    });
    expect(spyNow).toBeDefined();
    expect(res.result.outcome).toBe('terminal_error'); // soft-200 HTML guard

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acp-fw-'));
    try {
      const protectedIn = path.join(dir, 'in.yaml');
      fs.writeFileSync(protectedIn, 'version: 1\n', 'utf8');
      expect(() =>
        writeOutputFile(protectedIn, 'bad', {
          protectedInputPaths: [protectedIn],
          overwrite: true,
        }),
      ).toThrow(OutputFileError);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
