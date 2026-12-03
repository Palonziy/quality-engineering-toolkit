import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import {
  resolveAllActorAuthMaterial,
  resolveAllActorSecrets,
} from '../../src/auth/auth-provider.js';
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

  it('supports OAuth2 client_credentials, login+Set-Cookie auth, and stateful setup -> extract -> teardown lifecycle', async () => {
    const items = new Map<string, { id: string; owner: string }>();
    let teardownCalled = false;

    const dynamicServer = http.createServer((req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');

        if (req.method === 'POST' && reqUrl.pathname === '/oauth/token') {
          if (!body.includes('client_id=cid_a') || !body.includes('client_secret=csec_a')) {
            res.writeHead(401).end();
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ access_token: 'dyn_oauth_tok_userA' }));
          return;
        }

        if (req.method === 'POST' && reqUrl.pathname === '/auth/login') {
          if (!body.includes('userB_pass')) {
            res.writeHead(401).end();
            return;
          }
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Set-Cookie': 'sid=cookie_sess_userB; HttpOnly; Path=/',
          });
          res.end(JSON.stringify({ data: { jwt: 'dyn_login_jwt_userB' } }));
          return;
        }

        const auth = req.headers['authorization'] ?? '';
        const cookie = req.headers['cookie'] ?? '';
        let actor: 'userA' | 'userB' | null = null;
        if (auth === 'Bearer dyn_oauth_tok_userA') actor = 'userA';
        else if (
          auth === 'Bearer dyn_login_jwt_userB' &&
          cookie.includes('sid=cookie_sess_userB')
        ) {
          actor = 'userB';
        }
        if (!actor) {
          res.writeHead(401).end();
          return;
        }

        if (req.method === 'POST' && reqUrl.pathname === '/items') {
          const id = 'item-dyn-42';
          items.set(id, { id, owner: actor });
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id }));
          return;
        }

        const match = /^\/items\/([^/]+)$/.exec(reqUrl.pathname);
        if (match && match[1]) {
          const item = items.get(match[1]);
          if (!item) {
            res.writeHead(404).end();
            return;
          }
          if (req.method === 'GET') {
            if (item.owner !== actor) {
              res.writeHead(403, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'BOLA forbidden' }));
              return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(item));
            return;
          }
          if (req.method === 'DELETE' && item.owner === actor) {
            items.delete(item.id);
            teardownCalled = true;
            res.writeHead(204).end();
            return;
          }
        }
        res.writeHead(404).end();
      });
    });

    await new Promise<void>((resolve) => dynamicServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = dynamicServer.address();
    if (!addr || typeof addr === 'string') throw new Error('Failed to bind test server');
    const dynBase = `http://127.0.0.1:${String(addr.port)}`;

    try {
      const dynEnv = {
        API_URL: dynBase,
        CLIENT_ID_A: 'cid_a',
        CLIENT_SEC_A: 'csec_a',
        USER_B_PASS: 'userB_pass',
      };
      const { policy } = parsePolicyContent(
        `
version: 1
target:
  baseUrl: \${API_URL}
  environment: local
safety:
  allowedHosts: ['127.0.0.1']
  allowMutations: true
actors:
  userA:
    roles: [user]
    auth:
      type: oauth2ClientCredentials
      tokenUrl: \${API_URL}/oauth/token
      clientIdEnv: CLIENT_ID_A
      clientSecretEnv: CLIENT_SEC_A
  userB:
    roles: [user]
    auth:
      type: login
      url: \${API_URL}/auth/login
      body:
        username: bob
        password: \${USER_B_PASS}
      tokenJsonPath: $.data.jwt
      captureCookies: true
setup:
  - id: create-item
    actor: userA
    method: POST
    path: /items
    body: { label: dynamic }
    expectedStatus: [201]
    extract:
      CREATED_ITEM_ID: $.id
resources:
  dynItem:
    method: GET
    path: /items/{id}
    ownerActor: userA
    parameters:
      path:
        id: \${CREATED_ITEM_ID}
policies:
  - id: owner-read-dyn
    actors: [userA]
    resources: [dynItem]
    action: read
    expected: allow
    expectedStatus: [200]
  - id: other-deny-dyn-bola
    actors: [userB]
    resources: [dynItem]
    action: read
    expected: deny
    expectedStatus: [403]
teardown:
  - id: delete-item
    actor: userA
    method: DELETE
    path: /items/\${CREATED_ITEM_ID}
    expectedStatus: [204]
`,
        'dyn.yaml',
        dynEnv,
      );

      const { cases } = buildAuthorizationMatrix(policy);
      assertTargetSafetyPreFlight(policy, cases, { allowMutations: true });
      const resolvedAuth = await resolveAllActorAuthMaterial(policy.actors, policy, dynEnv);
      const results = await executeAuthorizationSuite(cases, resolvedAuth, policy, {
        redact: true,
      });

      expect(results).toHaveLength(2);
      expect(results.every((r) => r.verdict === 'pass')).toBe(true);
      expect(results.every((r) => r.resolvedPath === '/items/item-dyn-42')).toBe(true);
      expect(teardownCalled).toBe(true);

      const reportJson = renderJsonReport(
        buildAuthzReport({
          policy,
          plannedCases: cases,
          results,
          warnings: [],
          durationMs: 10,
          mutationsEnabled: true,
        }),
      );
      expect(reportJson).not.toContain('dyn_oauth_tok_userA');
      expect(reportJson).not.toContain('dyn_login_jwt_userB');
      expect(reportJson).not.toContain('cookie_sess_userB');
      expect(reportJson).not.toContain('csec_a');
    } finally {
      await new Promise<void>((resolve) => dynamicServer.close(() => resolve()));
    }
  });
});
