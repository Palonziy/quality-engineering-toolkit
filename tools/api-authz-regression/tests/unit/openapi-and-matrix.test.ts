import { describe, expect, it } from 'vitest';
import { parsePolicyContent } from '../../src/config/policy-loader.js';
import { CliUsageError, InputFileError } from '../../src/domain/errors.js';
import { buildAuthorizationMatrix } from '../../src/matrix/matrix-builder.js';
import { computeOpenApiCoverage } from '../../src/openapi/coverage.js';
import { parseOpenApiContent } from '../../src/openapi/openapi-loader.js';

const OPENAPI_31_YAML = `
openapi: 3.1.0
info:
  title: Billing API
  version: 1.0.0
security:
  - BearerAuth: []
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
    OAuth:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.test/token
          scopes:
            invoices:read: Read invoices
paths:
  /api/v1/health:
    get:
      operationId: getHealth
      security: []
      responses:
        '200':
          description: OK
  /api/v1/invoices/{invoiceId}:
    parameters:
      - name: invoiceId
        in: path
        required: true
        schema:
          type: string
    get:
      operationId: getInvoice
      security:
        - BearerAuth: []
        - OAuth: [invoices:read]
      responses:
        '200':
          description: OK
  /api/v1/admin/export:
    post:
      operationId: exportAll
      responses:
        '202':
          description: Accepted
`;

describe('OpenAPI 3.0/3.1 parsing, coverage audit, and matrix mapping', () => {
  it('parses OpenAPI 3.1 operations, respects security: [] override, maps operationId, and reports uncovered routes', async () => {
    const index = await parseOpenApiContent(OPENAPI_31_YAML, 'billing.yaml');
    expect(index.specVersion).toBe('3.1.0');
    expect(index.operations).toHaveLength(3);
    expect(index.byOperationId.get('getHealth')?.allowsAnonymous).toBe(true);
    expect(index.byOperationId.get('getInvoice')?.allowsAnonymous).toBe(false);

    const { policy } = parsePolicyContent(
      `
version: 1
target:
  baseUrl: https://staging.example.test
  environment: staging
safety:
  allowedHosts: [staging.example.test]
actors:
  userA:
    roles: [user]
    scopes: []
    auth:
      type: bearer
      tokenEnv: USER_A_TOKEN
  userB:
    roles: [user]
    auth:
      type: bearer
      tokenEnv: USER_B_TOKEN
resources:
  invoiceA:
    operationId: getInvoice
    ownerActor: userA
    parameters:
      path:
        invoiceId: inv-101
policies:
  - id: bola-without-owner-allow
    actors: [userB]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403]
`,
      'pol.yaml',
      { USER_A_TOKEN: 'tok_a', USER_B_TOKEN: 'tok_b' },
    );

    const { cases, warnings } = buildAuthorizationMatrix(policy, index);
    expect(cases[0]?.resolvedPath).toBe('/api/v1/invoices/inv-101');
    // Flags orphaned BOLA negative check when owner userA has no allow test
    expect(warnings.some((w) => w.includes('Orphaned BOLA check'))).toBe(true);

    const coverage = computeOpenApiCoverage(index, cases);
    expect(coverage.totalOperations).toBe(3);
    expect(coverage.coveredOperations).toBe(1);
    expect(coverage.uncoveredOperations.map((u) => u.operationId)).toEqual([
      'getHealth',
      'exportAll',
    ]);
  });

  it('blocks external remote OpenAPI $refs, duplicate operationIds, and path traversal parameters', async () => {
    const externalRefSpec = `
openapi: 3.0.3
info: { title: Ext, version: '1.0' }
paths:
  /x:
    get:
      responses:
        '200':
          $ref: 'https://evil.test/schema.json#/Resp'
`;
    await expect(parseOpenApiContent(externalRefSpec, 'ext.yaml')).rejects.toThrow(InputFileError);

    const dupOpSpec = `
openapi: 3.0.3
info: { title: Dup, version: '1.0' }
paths:
  /a:
    get:
      operationId: sameId
      responses: { '200': { description: ok } }
  /b:
    get:
      operationId: sameId
      responses: { '200': { description: ok } }
`;
    await expect(parseOpenApiContent(dupOpSpec, 'dup.yaml')).rejects.toThrow(InputFileError);

    const traversalPolicy = parsePolicyContent(
      `
version: 1
target: { baseUrl: https://staging.example.test, environment: staging }
safety: { allowedHosts: [staging.example.test] }
actors:
  u1: { roles: [user], auth: { type: bearer, tokenEnv: TOK } }
resources:
  r1:
    method: GET
    path: /api/items/{id}
    parameters:
      path:
        id: '../admin'
policies:
  - id: p1
    actors: [u1]
    resources: [r1]
    action: read
    expected: allow
    expectedStatus: [200]
`,
      'trav.yaml',
      { TOK: 'secret_tok' },
    );
    expect(() => buildAuthorizationMatrix(traversalPolicy.policy)).toThrow(CliUsageError);
  });
});
