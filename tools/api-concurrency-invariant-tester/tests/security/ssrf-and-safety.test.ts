import { describe, expect, it } from 'vitest';
import { parseRacePolicyContent } from '../../src/config/policy-loader.js';
import { RaceGuardError } from '../../src/domain/errors.js';
import { formatRaceGitHubAnnotations } from '../../src/reporters/github-reporter.js';
import { executeHttp1LastByteBatch } from '../../src/scheduler/http1-last-byte.js';
import { formatSafeSummary } from '../../src/security/redaction.js';
import {
  assertPolicySafetyPreFlight,
  assertUrlSafetyPreFlight,
  isCloudMetadataIp,
  isHostAllowlisted,
  isPrivateOrLinkLocalIp,
  isProductionHostname,
} from '../../src/security/safety-guards.js';

describe('safety-guards, redaction, and reporter escaping', () => {
  it('blocks cloud metadata IPs (IPv4, ECS, expanded IPv6, NAT64) and private IPs when disabled', () => {
    expect(isCloudMetadataIp('169.254.169.254')).toBe(true);
    expect(isCloudMetadataIp('169.254.170.2')).toBe(true);
    expect(isCloudMetadataIp('fd00:ec2::254')).toBe(true);
    expect(isCloudMetadataIp('fd00:ec2:0:0:0:0:0:254')).toBe(true);
    expect(isCloudMetadataIp('64:ff9b::169.254.169.254')).toBe(true);
    expect(isPrivateOrLinkLocalIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrLinkLocalIp('192.168.1.10')).toBe(true);
    expect(isProductionHostname('api-prod.example.com')).toBe(true);
    expect(isProductionHostname('prod-api.example.com')).toBe(true);
    expect(isProductionHostname('api.staging-products.internal')).toBe(false);

    const safety = {
      allowedHosts: ['api.staging.internal'],
      allowPrivateNetworkHosts: false,
      allowHttpInsecure: false,
      followRedirects: 'never' as const,
      maxWorkers: 10,
      maxTotalRequests: 50,
      maxResponseBytes: 1024 * 1024,
    };
    expect(isHostAllowlisted('api.staging.internal', safety)).toBe(true);
    expect(isHostAllowlisted('evil.example.com', safety)).toBe(false);

    expect(() =>
      assertUrlSafetyPreFlight(
        'http://169.254.170.2/v2/credentials',
        {
          ...safety,
          allowedHosts: ['169.254.170.2'],
          allowPrivateNetworkHosts: true,
          allowHttpInsecure: true,
        },
        'local',
      ),
    ).toThrow(RaceGuardError);
  });

  it('rejects production environment and missing --allow-writes for mutations', () => {
    const prodYaml = `
version: 1
target:
  baseUrl: https://api.example.com
  environment: production
safety:
  allowedHosts: [api.example.com]
scenario:
  id: prod-check
  operation:
    method: POST
    path: /orders
  invariants:
    - name: max1
      type: max-successful-operations
      maximum: 1
`;
    expect(() => parseRacePolicyContent(prodYaml, 'prod.yaml')).toThrow();

    const stagingYaml = `
version: 1
target:
  baseUrl: https://staging.example.internal
  environment: staging
safety:
  allowedHosts: [staging.example.internal]
scenario:
  id: staging-write
  operation:
    method: POST
    path: /api/orders
  invariants:
    - name: max1
      type: max-successful-operations
      maximum: 1
`;
    const loaded = parseRacePolicyContent(stagingYaml, 'staging.yaml');
    expect(() => assertPolicySafetyPreFlight(loaded.policy, { allowWrites: false })).toThrow(
      /--allow-writes/,
    );

    expect(() => assertPolicySafetyPreFlight(loaded.policy, { allowWrites: true })).not.toThrow();
  });

  it('redacts secret values, JWTs ending in hyphen, and escapes GitHub Actions annotations', () => {
    const raw =
      'Authorization: Bearer super-secret-jwt-value jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig-with-dash-';
    const masked = formatSafeSummary(raw, true, ['super-secret-jwt-value']);
    expect(masked).not.toContain('super-secret-jwt-value');
    expect(masked).not.toContain('sig-with-dash-');
    expect(masked).toContain('[REDACTED]');

    const annotations = formatRaceGitHubAnnotations({
      schemaVersion: '1.0.0',
      generatedAtIso: new Date().toISOString(),
      tool: { name: 'api-concurrency-invariant-tester', version: '0.1.0' },
      target: { baseUrl: 'http://127.0.0.1:3000', environment: 'local', writesEnabled: true },
      scenario: {
        id: 'scen:1,test',
        configuredTrials: 1,
        executedTrials: 1,
        workers: 1,
        iterationsPerWorker: 1,
        releaseMode: 'barrier',
        totalHttpRequests: 1,
        durationMs: 10,
      },
      correctness: {
        totalOperations: 1,
        completedOperations: 1,
        acceptedOperations: 1,
        expectedConflicts: 0,
        rejectedOperations: 0,
        serverErrors: 0,
        malformedResponses: 0,
        unknownOutcomes: 0,
        cancelledOperations: 0,
        duplicateEffects: 0,
        invariantViolations: 1,
        passedTrials: 0,
        failedTrials: 1,
        preconditionFailures: 0,
        inconclusiveTrials: 0,
        successfulTrialRatePercent: 0,
        reconciliationSuccessRatePercent: null,
      },
      timing: {
        meanStartSkewMs: 0,
        maxStartSkewMs: 0,
        operationLatencyMs: {
          sampleCount: 1,
          min: 10,
          mean: 10,
          p50: 10,
          p90: null,
          p95: null,
          max: 10,
          omittedPercentiles: [],
        },
        note: '',
      },
      trials: [
        {
          trialIndex: 0,
          trialId: 't1',
          startedAtIso: new Date().toISOString(),
          durationMs: 10,
          releaseMode: 'barrier',
          clientStartSkewMs: 0,
          preconditionStatus: 'not_configured',
          operations: [],
          invariantResults: [],
          cleanupStatus: 'not_configured',
          trialVerdict: 'invariant_violated',
          verdictReason: 'bad\n::add-mask::injected',
        },
      ],
      warnings: [],
      qualityGate: { configured: true, passed: false, checks: [] },
    });
    expect(annotations).toContain('%0A::add-mask::injected');
    expect(annotations).not.toContain('\n::add-mask::');
  });

  it('rejects CR/LF header injection in http1-last-byte', async () => {
    const { results } = await executeHttp1LastByteBatch(
      [
        {
          url: 'http://127.0.0.1:9999/api/test',
          method: 'POST',
          headers: { 'X-Custom': 'val\r\nX-Injected: evil' },
          timeoutMs: 200,
        },
      ],
      {
        safety: {
          allowedHosts: ['127.0.0.1'],
          allowPrivateNetworkHosts: true,
          allowHttpInsecure: true,
          followRedirects: 'never',
          maxWorkers: 5,
          maxTotalRequests: 10,
          maxResponseBytes: 1024 * 1024,
        },
        environment: 'local',
      },
    );
    expect(results[0]?.transportError).toContain('line breaks');
  });
});
