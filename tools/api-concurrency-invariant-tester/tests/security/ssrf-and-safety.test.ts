import { describe, expect, it } from 'vitest';
import { parseRacePolicyContent } from '../../src/config/policy-loader.js';
import { RaceGuardError } from '../../src/domain/errors.js';
import { formatSafeSummary } from '../../src/security/redaction.js';
import {
  assertPolicySafetyPreFlight,
  assertUrlSafetyPreFlight,
  isCloudMetadataIp,
  isHostAllowlisted,
  isPrivateOrLinkLocalIp,
} from '../../src/security/safety-guards.js';

describe('safety-guards and redaction', () => {
  it('blocks cloud metadata IPs and private IPs when disabled', () => {
    expect(isCloudMetadataIp('169.254.169.254')).toBe(true);
    expect(isCloudMetadataIp('fd00:ec2::254')).toBe(true);
    expect(isPrivateOrLinkLocalIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrLinkLocalIp('192.168.1.10')).toBe(true);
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
        'http://169.254.169.254/latest/meta-data/',
        {
          allowedHosts: ['169.254.169.254'],
          allowPrivateNetworkHosts: true,
          allowHttpInsecure: true,
          followRedirects: 'never',
          maxWorkers: 10,
          maxTotalRequests: 50,
          maxResponseBytes: 1024 * 1024,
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

  it('redacts secret values and sensitive headers in display text', () => {
    const raw = 'Authorization: Bearer super-secret-jwt-value failed on host';
    const masked = formatSafeSummary(raw, true, ['super-secret-jwt-value']);
    expect(masked).not.toContain('super-secret-jwt-value');
    expect(masked).toContain('[REDACTED]');
  });
});
