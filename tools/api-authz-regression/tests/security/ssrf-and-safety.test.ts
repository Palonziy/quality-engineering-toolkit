import { afterEach, describe, expect, it } from 'vitest';
import { resolveAllActorSecrets } from '../../src/auth/auth-provider.js';
import { parsePolicyContent } from '../../src/config/policy-loader.js';
import { buildAuthorizationMatrix } from '../../src/matrix/matrix-builder.js';
import { executeAuthorizationSuite } from '../../src/runner/http-executor.js';
import {
  assertTargetSafetyPreFlight,
  isCloudMetadataIp,
  isLoopbackAddress,
  isPrivateOrLinkLocalIp,
  verifyTargetAddressPreConnect,
} from '../../src/security/safety-guards.js';
import {
  startSyntheticApiServer,
  type SyntheticServerHandle,
} from '../fixtures/synthetic-api-server.js';

describe('SSRF, cloud metadata blocking, redirect defense, and bounded response reading', () => {
  let server: SyntheticServerHandle | null = null;

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
  });

  it('blocks cloud metadata and private IPv4/IPv6/IPv4-mapped addresses', async () => {
    expect(isCloudMetadataIp('169.254.169.254')).toBe(true);
    expect(isCloudMetadataIp('::ffff:169.254.169.254')).toBe(true);
    expect(isPrivateOrLinkLocalIp('10.20.30.40')).toBe(true);
    expect(isPrivateOrLinkLocalIp('fe80::1')).toBe(true);
    expect(isPrivateOrLinkLocalIp('8.8.8.8')).toBe(false);

    await expect(
      verifyTargetAddressPreConnect(
        'https://169.254.169.254/latest/meta-data',
        {
          allowedHosts: ['169.254.169.254'],
          allowPrivateNetworkHosts: true,
          allowHttpInsecure: false,
          allowMutations: false,
          followRedirects: 'never',
          maxRequests: 10,
          concurrency: 1,
          timeoutMs: 1000,
          maxResponseBytes: 1024,
        },
        'staging',
      ),
    ).rejects.toThrow(/metadata/i);
  });

  it('blocks redirects to unapproved metadata hosts and truncates oversized response streams safely', async () => {
    server = await startSyntheticApiServer();
    const { policy } = parsePolicyContent(
      `
version: 1
target:
  baseUrl: ${server.baseUrl}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
  followRedirects: same-origin-allowlisted
  maxResponseBytes: 2048
actors:
  userA:
    roles: [user]
    auth:
      type: bearer
      tokenEnv: USER_A_TOKEN
resources:
  redirectTrap:
    method: GET
    path: /api/v1/redirect-metadata
  hugeBody:
    method: GET
    path: /api/v1/huge-body
policies:
  - id: redirect-check
    actors: [userA]
    resources: [redirectTrap]
    action: read
    expected: deny
    expectedStatus: [403]
  - id: huge-body-check
    actors: [userA]
    resources: [hugeBody]
    action: read
    expected: allow
    expectedStatus: [200]
`,
      'ssrf.yaml',
      { USER_A_TOKEN: 'tok_t1_userA_syn999' },
    );

    const { cases } = buildAuthorizationMatrix(policy);
    const secrets = resolveAllActorSecrets(policy.actors, { USER_A_TOKEN: 'tok_t1_userA_syn999' });
    const results = await executeAuthorizationSuite(cases, secrets, policy, { redact: true });

    const redir = results.find((r) => r.resourceId === 'redirectTrap');
    const huge = results.find((r) => r.resourceId === 'hugeBody');

    expect(redir?.verdict).toBe('error');
    expect(redir?.failureType).toBe('ERROR_REDIRECT_BLOCKED');
    expect(huge?.verdict).toBe('pass');
    expect(huge?.responseTruncated).toBe(true);
  });

  it('blocks hex-normalized IPv4-mapped IPv6 metadata/loopback addresses and NAT64 prefixes', () => {
    expect(isCloudMetadataIp('::ffff:a9fe:a9fe')).toBe(true);
    expect(isCloudMetadataIp('0:0:0:0:0:ffff:a9fe:a9fe')).toBe(true);
    expect(isLoopbackAddress('::ffff:7f00:1')).toBe(true);
    expect(isPrivateOrLinkLocalIp('::ffff:a00:1')).toBe(true);
    expect(isPrivateOrLinkLocalIp('64:ff9b::1')).toBe(true);

    const { policy } = parsePolicyContent(
      `
version: 1
target:
  baseUrl: http://[::ffff:169.254.169.254]/latest/meta-data/
  environment: staging
safety:
  allowedHosts: ['[::ffff:a9fe:a9fe]', '::ffff:a9fe:a9fe']
  allowHttpInsecure: true
actors:
  anon:
    roles: [anon]
    auth: { type: none }
resources:
  meta:
    method: GET
    path: /
policies:
  - id: meta-check
    actors: [anon]
    resources: [meta]
    action: read
    expected: deny
    expectedStatus: [403]
`,
      'ipv6-ssrf.yaml',
    );
    const { cases } = buildAuthorizationMatrix(policy);
    expect(() => assertTargetSafetyPreFlight(policy, cases)).toThrow(/metadata IP/i);
  });
});
