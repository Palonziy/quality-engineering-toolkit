import { afterEach, describe, expect, it } from 'vitest';
import { resolveAllActorSecrets } from '../../src/auth/auth-provider.js';
import { parsePolicyContent } from '../../src/config/policy-loader.js';
import { buildAuthorizationMatrix } from '../../src/matrix/matrix-builder.js';
import { renderHtmlReport } from '../../src/reporters/html-reporter.js';
import { renderJsonReport } from '../../src/reporters/json-reporter.js';
import { renderMarkdownReport } from '../../src/reporters/markdown-reporter.js';
import { renderTerminalReport } from '../../src/reporters/terminal-reporter.js';
import { executeAuthorizationSuite } from '../../src/runner/http-executor.js';
import { buildAuthzReport } from '../../src/runner/report-builder.js';
import { assertTargetSafetyPreFlight } from '../../src/security/safety-guards.js';
import {
  startSyntheticApiServer,
  type SyntheticServerHandle,
} from '../fixtures/synthetic-api-server.js';

const ENV_TOKENS = {
  USER_A_TOKEN: 'tok_t1_userA_syn999',
  USER_B_TOKEN: 'tok_t1_userB_syn999',
  T2_ADMIN_TOKEN: 'tok_t2_admin_syn999',
  EXPIRED_TOKEN: 'tok_expired_syn999',
  INVOICE_ID: 'inv-101',
};

function makeSuiteYaml(baseUrl: string, allowMutations = false): string {
  return `
version: 1
target:
  baseUrl: ${baseUrl}
  environment: test
safety:
  allowedHosts: ['127.0.0.1']
  allowMutations: ${allowMutations ? 'true' : 'false'}
roles:
  anonymous: {}
  user: {}
  admin:
    inherits: [user]
actors:
  anonymous:
    roles: [anonymous]
    auth: { type: none }
  expired:
    roles: [user]
    expectInvalidAuth: true
    auth: { type: bearer, tokenEnv: EXPIRED_TOKEN }
  userA:
    roles: [user]
    tenant: tenant-1
    auth: { type: bearer, tokenEnv: USER_A_TOKEN }
  userB:
    roles: [user]
    tenant: tenant-1
    auth: { type: bearer, tokenEnv: USER_B_TOKEN }
  tenant2Admin:
    roles: [admin]
    tenant: tenant-2
    auth: { type: bearer, tokenEnv: T2_ADMIN_TOKEN }
resources:
  invoiceA:
    method: GET
    path: /api/v1/invoices/{invoiceId}
    ownerActor: userA
    tenant: tenant-1
    parameters:
      path:
        invoiceId: \${INVOICE_ID}
  adminAudit:
    method: GET
    path: /api/v1/admin/audit-logs
    sensitivity: privileged
  ssoCheck:
    method: GET
    path: /api/v1/sso-soft-check
policies:
  - id: owner-read-allow
    actors: [userA]
    resources: [invoiceA]
    action: read
    expected: allow
    expectedStatus: [200]
    assertions:
      contentType: application/json
      forbiddenResponseFields: ['$.internalMargin']
      jsonEquals:
        - path: '$.tenantId'
          value: 'tenant-1'
  - id: bola-read-deny
    actors: [userB]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403, 404]
  - id: cross-tenant-admin-deny
    actors: [tenant2Admin]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403, 404]
  - id: bfla-user-admin-deny
    actors: [userA]
    resources: [adminAudit]
    action: read
    expected: deny
    expectedStatus: [403]
  - id: authn-anon-expired
    actors: [anonymous, expired]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [401]
  - id: sso-check
    actors: [userA]
    resources: [ssoCheck]
    action: read
    expected: allow
    expectedStatus: [200]
`;
}

describe('end-to-end execution against synthetic multi-tenant API application', () => {
  let server: SyntheticServerHandle | null = null;

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
  });

  it('passes cleanly when access controls hold and never leaks raw tokens in any output format', async () => {
    server = await startSyntheticApiServer();
    const { policy } = parsePolicyContent(makeSuiteYaml(server.baseUrl), 'suite.yaml', ENV_TOKENS);
    const { cases, warnings } = buildAuthorizationMatrix(policy);
    assertTargetSafetyPreFlight(policy, cases);
    const secrets = resolveAllActorSecrets(policy.actors, ENV_TOKENS);
    const results = await executeAuthorizationSuite(cases, secrets, policy, { redact: true });

    const report = buildAuthzReport({
      policy,
      plannedCases: cases,
      results,
      warnings,
      durationMs: 25,
      mutationsEnabled: false,
      qualityGate: { failOnRegression: true, failOnUncoveredOperations: false, failOnError: true },
    });

    expect(report.metrics.executedCases).toBe(7);
    expect(report.metrics.passedCases).toBe(7);
    expect(report.metrics.failedCases).toBe(0);
    expect(report.qualityGate.passed).toBe(true);

    for (const rendered of [
      renderTerminalReport(report),
      renderJsonReport(report),
      renderMarkdownReport(report),
      renderHtmlReport(report),
    ]) {
      for (const secretVal of Object.values(ENV_TOKENS).filter((v) => v.startsWith('tok_'))) {
        expect(rendered).not.toContain(secretVal);
      }
    }
  });

  it('accurately detects injected BOLA, BFLA, cross-tenant, BOPLA, and soft-200 HTML regressions', async () => {
    server = await startSyntheticApiServer({
      enableBolaBug: true,
      enableBflaBug: true,
      enableCrossTenantBug: true,
      enableBoplaBug: true,
      enableSoft200HtmlBug: true,
    });
    const { policy } = parsePolicyContent(makeSuiteYaml(server.baseUrl), 'suite.yaml', ENV_TOKENS);
    const { cases, warnings } = buildAuthorizationMatrix(policy);
    const secrets = resolveAllActorSecrets(policy.actors, ENV_TOKENS);
    const results = await executeAuthorizationSuite(cases, secrets, policy, { redact: true });

    const report = buildAuthzReport({
      policy,
      plannedCases: cases,
      results,
      warnings,
      durationMs: 30,
      mutationsEnabled: false,
      qualityGate: { failOnRegression: true, failOnUncoveredOperations: false, failOnError: true },
    });

    expect(report.qualityGate.passed).toBe(false);
    expect(report.metrics.bolaFailures).toBe(1);
    expect(report.metrics.bflaFailures).toBe(1);
    expect(report.metrics.crossTenantFailures).toBe(1);
    expect(report.metrics.assertionFailures).toBe(1); // BOPLA forbidden field
    expect(report.metrics.authnFailures).toBe(1); // Soft-200 HTML login trap
  });
});
