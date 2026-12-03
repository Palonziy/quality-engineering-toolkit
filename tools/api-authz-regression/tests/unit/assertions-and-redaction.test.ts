import { describe, expect, it } from 'vitest';
import type { ResolvedTestCase } from '../../src/domain/types.js';
import { renderHtmlReport } from '../../src/reporters/html-reporter.js';
import { renderMarkdownReport } from '../../src/reporters/markdown-reporter.js';
import { evaluateResponseAssertions } from '../../src/runner/assertions.js';
import { buildAuthzReport } from '../../src/runner/report-builder.js';
import { redactSensitiveText, sanitizeText } from '../../src/security/redaction.js';

function makeCase(overrides: Partial<ResolvedTestCase> = {}): ResolvedTestCase {
  return {
    caseId: 'userB::invoiceA::GET::/api/v1/invoices/101',
    policyId: 'p1',
    policyName: 'BOLA check',
    ruleOrigin: 'actor',
    actorId: 'userB',
    actorRoles: ['user'],
    actorTenant: 't1',
    actorScopes: [],
    expectInvalidAuth: false,
    authConfig: { type: 'bearer', tokenEnv: 'USER_B_TOKEN' },
    resourceId: 'invoiceA',
    resourceOwnerActor: 'userA',
    resourceTenant: 't1',
    action: 'read',
    method: 'GET',
    pathTemplate: '/api/v1/invoices/{id}',
    resolvedPath: '/api/v1/invoices/101',
    fullUrl: 'https://staging.example.test/api/v1/invoices/101',
    queryParams: {},
    extraHeaders: {},
    operationId: 'getInvoice',
    expectedDecision: 'deny',
    expectedStatus: [403, 404],
    inferredCategory: 'bola',
    assertions: {},
    ...overrides,
  };
}

describe('assertions, soft-200 HTML detection, redaction, and XSS-safe reporting', () => {
  it('flags BOLA on unexpected 200, soft-200 HTML on allow, and forbidden JSON field exposure (BOPLA)', () => {
    const bolaFail = evaluateResponseAssertions(
      makeCase(),
      {
        status: 200,
        contentType: 'application/json',
        bodyText: '{"id":"101"}',
        truncated: false,
        latencyMs: 12,
      },
      true,
      ['tok_secret_1234'],
    );
    expect(bolaFail.verdict).toBe('fail');
    expect(bolaFail.failureType).toBe('FAIL_BOLA');
    expect(bolaFail.owaspCategory).toBe('API1:2023');

    const softHtmlFail = evaluateResponseAssertions(
      makeCase({ expectedDecision: 'allow', expectedStatus: [200], actorId: 'userA' }),
      {
        status: 200,
        contentType: 'text/html; charset=utf-8',
        bodyText: '<!doctype html><html><body>Login</body></html>',
        truncated: false,
        latencyMs: 15,
      },
      true,
      [],
    );
    expect(softHtmlFail.verdict).toBe('fail');
    expect(softHtmlFail.failureType).toBe('FAIL_SOFT_200_HTML');

    const boplaFail = evaluateResponseAssertions(
      makeCase({
        expectedDecision: 'allow',
        expectedStatus: [200],
        actorId: 'userA',
        assertions: { forbiddenResponseFields: ['$.internalMargin'] },
      }),
      {
        status: 200,
        contentType: 'application/json',
        bodyText: '{"id":"101","internalMargin":95}',
        truncated: false,
        latencyMs: 9,
      },
      true,
      [],
    );
    expect(boplaFail.verdict).toBe('fail');
    expect(boplaFail.failureType).toBe('FAIL_FORBIDDEN_FIELD');
    expect(boplaFail.owaspCategory).toBe('API3:2023');
  });

  it('strips ANSI control codes, blocks ReDoS in redaction, and escapes HTML/Markdown tables', () => {
    expect(sanitizeText('\x1b[31mDenied\x1b[0m \x1b]0;title\x07ok')).toBe('Denied ok');

    const start = Date.now();
    const huge = `api_key="${'a'.repeat(40_000)}`;
    expect(redactSensitiveText(huge)).toBe(huge);
    expect(Date.now() - start).toBeLessThan(200);

    const report = buildAuthzReport({
      policy: {
        version: 1,
        target: { baseUrl: 'https://staging.example.test', environment: 'staging' },
        safety: {
          allowedHosts: ['staging.example.test'],
          allowPrivateNetworkHosts: false,
          allowHttpInsecure: false,
          allowMutations: false,
          followRedirects: 'never',
          maxRequests: 100,
          concurrency: 2,
          timeoutMs: 5000,
          maxResponseBytes: 1048576,
        },
        conflictStrategy: 'fail',
        roles: {},
        actors: {},
        resources: {},
        policies: [],
      },
      plannedCases: [makeCase()],
      results: [
        evaluateResponseAssertions(
          makeCase({ resolvedPath: '/api/a|b<script>alert(1)</script>' }),
          {
            status: 200,
            contentType: 'application/json',
            bodyText: '{"leak":"Authorization: Bearer secret_abc"}',
            truncated: false,
            latencyMs: 5,
          },
          true,
          ['secret_abc'],
        ),
      ],
      warnings: [],
      durationMs: 12,
      mutationsEnabled: false,
    });

    const md = renderMarkdownReport(report);
    const html = renderHtmlReport(report);
    expect(md).toContain('\\|');
    expect(md).not.toContain('secret_abc');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('enforces every() on jsonEquals arrays, skips JSON parse on empty deny, and supports numeric indices', () => {
    const partialTenantLeak = evaluateResponseAssertions(
      makeCase({
        expectedDecision: 'allow',
        expectedStatus: [200],
        inferredCategory: 'cross_tenant',
        assertions: { jsonEquals: [{ path: '$.items.tenantId', value: 'tenant-1' }] },
      }),
      {
        status: 200,
        contentType: 'application/json',
        bodyText: JSON.stringify({
          items: [
            { id: '1', tenantId: 'tenant-1' },
            { id: '2', tenantId: 'tenant-2' },
          ],
        }),
        truncated: false,
        latencyMs: 8,
      },
      true,
      [],
    );
    expect(partialTenantLeak.verdict).toBe('fail');
    expect(partialTenantLeak.failureType).toBe('FAIL_ASSERTION');
    expect(partialTenantLeak.owaspCategory).toBe('API1:2023');

    const numericIndexPass = evaluateResponseAssertions(
      makeCase({
        expectedDecision: 'allow',
        expectedStatus: [200],
        assertions: { jsonEquals: [{ path: '$.items.1.id', value: '2' }] },
      }),
      {
        status: 200,
        contentType: 'application/json',
        bodyText: JSON.stringify({ items: [{ id: '1' }, { id: '2' }] }),
        truncated: false,
        latencyMs: 5,
      },
      true,
      [],
    );
    expect(numericIndexPass.verdict).toBe('pass');

    const denyEmptyBodyPass = evaluateResponseAssertions(
      makeCase({
        expectedDecision: 'deny',
        expectedStatus: [403],
        assertions: { forbiddenResponseFields: ['$.secret'] },
      }),
      {
        status: 403,
        contentType: 'text/plain',
        bodyText: 'Forbidden',
        truncated: false,
        latencyMs: 4,
      },
      true,
      [],
    );
    expect(denyEmptyBodyPass.verdict).toBe('pass');

    const denyGot401 = evaluateResponseAssertions(
      makeCase({
        expectedDecision: 'deny',
        expectedStatus: [403],
        inferredCategory: 'bola',
      }),
      {
        status: 401,
        contentType: 'application/json',
        bodyText: '{"error":"unauthorized"}',
        truncated: false,
        latencyMs: 4,
      },
      true,
      [],
    );
    expect(denyGot401.verdict).toBe('fail');
    expect(denyGot401.failureType).toBe('FAIL_UNEXPECTED_STATUS');
  });
});
