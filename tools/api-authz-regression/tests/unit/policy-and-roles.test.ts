import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadPolicyFile, parsePolicyContent } from '../../src/config/policy-loader.js';
import { CliUsageError, InputFileError, OutputFileError } from '../../src/domain/errors.js';
import { readBoundedTextFile } from '../../src/input/file-reader.js';
import { writeOutputFile } from '../../src/input/file-writer.js';
import { buildAuthorizationMatrix } from '../../src/matrix/matrix-builder.js';
import { resolveRolesAndActors } from '../../src/matrix/role-resolver.js';
import { assertTargetSafetyPreFlight } from '../../src/security/safety-guards.js';

const BASE_ENV = {
  API_BASE_URL: 'https://staging-api.example.test',
  USER_A_TOKEN: 'tok_a_1234',
  USER_B_TOKEN: 'tok_b_1234',
  ADMIN_TOKEN: 'tok_admin_1234',
  INVOICE_ID: 'inv-101',
};

const VALID_YAML = `
version: 1
target:
  baseUrl: \${API_BASE_URL}
  environment: staging
safety:
  allowedHosts:
    - staging-api.example.test
roles:
  user: {}
  manager:
    inherits: [user]
  admin:
    inherits: [manager]
actors:
  anon:
    roles: [user]
    expectInvalidAuth: true
    auth:
      type: none
  userA:
    roles: [user]
    tenant: t1
    auth:
      type: bearer
      tokenEnv: USER_A_TOKEN
  userB:
    roles: [user]
    tenant: t1
    auth:
      type: bearer
      tokenEnv: USER_B_TOKEN
  adminUser:
    roles: [admin]
    tenant: t1
    auth:
      type: bearer
      tokenEnv: ADMIN_TOKEN
resources:
  invoiceA:
    method: GET
    path: /api/v1/invoices/{invoiceId}
    ownerActor: userA
    tenant: t1
    parameters:
      path:
        invoiceId: \${INVOICE_ID}
policies:
  - id: role-user-deny-other
    roles: [user]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403]
  - id: owner-allow
    actors: [userA, adminUser]
    resources: [invoiceA]
    action: read
    expected: allow
    expectedStatus: [200]
`;

describe('policy loader, role resolution, conflict checks, and file safety', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'authz-unit-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('parses valid YAML policy, expands inherited roles, and lets explicit actors override role rules', () => {
    const { policy } = parsePolicyContent(VALID_YAML, 'valid.yaml', BASE_ENV);
    const roles = resolveRolesAndActors(policy);
    expect(roles.actorEffectiveRoles.get('adminUser')?.has('user')).toBe(true);
    expect(roles.actorEffectiveRoles.get('adminUser')?.has('manager')).toBe(true);

    const { cases } = buildAuthorizationMatrix(policy);
    const userARule = cases.find((c) => c.actorId === 'userA');
    const userBRule = cases.find((c) => c.actorId === 'userB');
    const anonRule = cases.find((c) => c.actorId === 'anon');

    expect(userARule?.expectedDecision).toBe('allow');
    expect(userBRule?.expectedDecision).toBe('deny');
    // expectInvalidAuth identity must be skipped during broad roles: [user] expansion
    expect(anonRule).toBeUndefined();
  });

  it('rejects malformed YAML, literal JWT secrets, missing env vars, cyclic roles, and production targets', () => {
    expect(() => parsePolicyContent('version: 1\nbad: [', 'bad.yaml', BASE_ENV)).toThrow(
      InputFileError,
    );

    const withJwt = VALID_YAML.replace(
      'INVOICE_ID',
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig123456',
    );
    expect(() => parsePolicyContent(withJwt, 'jwt.yaml', BASE_ENV)).toThrow(CliUsageError);

    expect(() =>
      parsePolicyContent(VALID_YAML, 'missing.yaml', { API_BASE_URL: BASE_ENV.API_BASE_URL }),
    ).toThrow(CliUsageError);

    const prodPolicy = VALID_YAML.replace('environment: staging', 'environment: production');
    expect(() => parsePolicyContent(prodPolicy, 'prod.yaml', BASE_ENV)).toThrow(CliUsageError);

    const cyclicRoles = VALID_YAML.replace('  user: {}\n', '  user:\n    inherits: [admin]\n');
    const parsedCyclic = parsePolicyContent(cyclicRoles, 'cycle.yaml', BASE_ENV);
    expect(() => resolveRolesAndActors(parsedCyclic.policy)).toThrow(CliUsageError);
  });

  it('rejects conflicting policy rules, non-allowlisted hosts, and write mutations without double opt-in', () => {
    const conflicting = `${VALID_YAML}
  - id: role-manager-conflict
    actors: [userA]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403]
`;
    const { policy } = parsePolicyContent(conflicting, 'conflict.yaml', BASE_ENV);
    expect(() => buildAuthorizationMatrix(policy)).toThrow(CliUsageError);

    const badHost = VALID_YAML.replace('staging-api.example.test', 'other-api.example.test');
    const parsedBadHost = parsePolicyContent(badHost, 'badhost.yaml', BASE_ENV);
    const matrixBadHost = buildAuthorizationMatrix(parsedBadHost.policy);
    expect(() => assertTargetSafetyPreFlight(parsedBadHost.policy, matrixBadHost.cases)).toThrow(
      CliUsageError,
    );

    const mutationYaml = VALID_YAML.replace('action: read', 'action: delete').replace(
      'method: GET',
      'method: DELETE',
    );
    const parsedMutation = parsePolicyContent(mutationYaml, 'del.yaml', BASE_ENV);
    const mutMatrix = buildAuthorizationMatrix(parsedMutation.policy);
    expect(() =>
      assertTargetSafetyPreFlight(parsedMutation.policy, mutMatrix.cases, {
        allowMutations: false,
      }),
    ).toThrow(CliUsageError);
  });

  it('enforces bounded reads and atomic input-protected output writes', () => {
    const inFile = path.join(tempDir, 'policy.yaml');
    fs.writeFileSync(inFile, 'version: 1\n', 'utf8');
    expect(() => readBoundedTextFile(inFile, 'Policy', 4)).toThrow(InputFileError);
    expect(() =>
      writeOutputFile(inFile, 'overwrite attempt', {
        protectedInputPaths: [inFile],
        overwrite: true,
      }),
    ).toThrow(OutputFileError);

    const outFile = path.join(tempDir, 'out.json');
    writeOutputFile(outFile, '{"ok":true}');
    expect(() => writeOutputFile(outFile, '{"ok":false}')).toThrow(OutputFileError);
    writeOutputFile(outFile, '{"ok":true,"v":2}', { overwrite: true });
    expect(fs.readFileSync(outFile, 'utf8')).toContain('"v":2');
  });

  it('loads multi-file modular policies via includes and rejects duplicate keys or cycles', () => {
    const subFile = path.join(tempDir, 'orders.yaml');
    fs.writeFileSync(
      subFile,
      `
resources:
  orderA:
    method: GET
    path: /orders/ord-1
    ownerActor: userA
policies:
  - id: owner-read-order
    actors: [userA]
    resources: [orderA]
    action: read
    expected: allow
    expectedStatus: [200]
`,
      'utf8',
    );

    const rootFile = path.join(tempDir, 'root.yaml');
    fs.writeFileSync(
      rootFile,
      `
version: 1
includes:
  - ./orders.yaml
target:
  baseUrl: \${API_BASE_URL}
  environment: staging
safety:
  allowedHosts: [staging-api.example.test]
actors:
  userA:
    roles: [user]
    auth: { type: bearer, tokenEnv: USER_A_TOKEN }
`,
      'utf8',
    );

    const loaded = loadPolicyFile(rootFile, BASE_ENV);
    expect(loaded.policy.resources['orderA']).toBeDefined();
    expect(loaded.policy.policies).toHaveLength(1);

    const cyclicRoot = path.join(tempDir, 'cyclic.yaml');
    fs.writeFileSync(
      cyclicRoot,
      `
version: 1
includes:
  - ./orders.yaml
  - ./orders.yaml
target: { baseUrl: \${API_BASE_URL}, environment: staging }
safety: { allowedHosts: [staging-api.example.test] }
actors:
  userA: { roles: [user], auth: { type: bearer, tokenEnv: USER_A_TOKEN } }
`,
      'utf8',
    );
    expect(() => loadPolicyFile(cyclicRoot, BASE_ENV)).toThrow(InputFileError);
  });
});
