import yaml from 'yaml';
import type { OpenApiOperationIndex, OpenApiOperationInfo } from '../domain/types.js';

export interface PolicyGeneratorOptions {
  baseUrl?: string;
  environment?: string;
}

function makeResourceId(op: OpenApiOperationInfo, usedIds: Set<string>): string {
  const raw =
    op.operationId ??
    `${op.method.toLowerCase()}_${op.pathTemplate
      .replace(/^\/+/, '')
      .replace(/\{([^}]+)\}/g, 'by_$1')
      .replace(/[^a-zA-Z0-9_]+/g, '_')
      .replace(/^_+|_+$/g, '')}`;
  const base = raw || `op_${op.method.toLowerCase()}`;
  let candidate = base;
  let counter = 2;
  while (usedIds.has(candidate)) {
    candidate = `${base}_${String(counter)}`;
    counter += 1;
  }
  usedIds.add(candidate);
  return candidate;
}

function extractPathParams(pathTemplate: string): Record<string, string> {
  const params: Record<string, string> = {};
  const matches = pathTemplate.matchAll(/\{([^}]+)\}/g);
  for (const m of matches) {
    const name = m[1];
    if (name) {
      const envKey = `TEST_${name.replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase()}`;
      params[name] = `\${${envKey}}`;
    }
  }
  return params;
}

export function generateStarterPolicyYaml(
  openApiIndex?: OpenApiOperationIndex,
  options: PolicyGeneratorOptions = {},
): string {
  const baseUrl = options.baseUrl ?? '${API_BASE_URL}';
  const environment = options.environment ?? 'local';

  let resources: Record<string, Record<string, unknown>> = {};
  const policies: Array<Record<string, unknown>> = [];
  const headerNotes: string[] = [];

  const addExampleScaffold = (): void => {
    resources['invoice_a'] = {
      method: 'GET',
      path: '/invoices/{id}',
      ownerActor: 'user_a',
      tenant: 'tenant-1',
      parameters: {
        path: { id: '${INVOICE_A_ID}' },
      },
    };
    policies.push(
      {
        id: 'owner_read_invoice',
        actors: ['user_a'],
        resources: ['invoice_a'],
        action: 'read',
        expected: 'allow',
        expectedStatus: [200],
      },
      {
        id: 'other_user_deny_invoice_bola',
        actors: ['user_b'],
        resources: ['invoice_a'],
        action: 'read',
        expected: 'deny',
        expectedStatus: [403, 404],
        category: 'bola',
      },
      {
        id: 'anon_deny_invoice',
        roles: ['anonymous'],
        resources: ['invoice_a'],
        action: 'read',
        expected: 'deny',
        expectedStatus: [401, 403],
        category: 'authn',
      },
    );
  };

  if (!openApiIndex || openApiIndex.operations.length === 0) {
    addExampleScaffold();
  } else {
    const usedIds = new Set<string>();
    const securedResourceIds: string[] = [];
    const ownerScopedResourceIds: string[] = [];
    const publicResourceIds: string[] = [];
    const readResourceIds: string[] = [];
    const writeResourceIds: string[] = [];

    for (const op of openApiIndex.operations) {
      const resId = makeResourceId(op, usedIds);
      const pathParams = extractPathParams(op.pathTemplate);
      const queryParams: Record<string, string> = {};
      for (const q of op.requiredQueryParams) {
        queryParams[q] = `\${TEST_QUERY_${q.replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase()}}`;
      }

      const hasPathId = Object.keys(pathParams).length > 0;
      const isRead = op.method === 'GET' || op.method === 'HEAD' || op.method === 'OPTIONS';

      const resDef: Record<string, unknown> = op.operationId
        ? { operationId: op.operationId }
        : { method: op.method, path: op.pathTemplate };

      if (!op.allowsAnonymous && hasPathId) {
        resDef['ownerActor'] = 'user_a';
        resDef['tenant'] = 'tenant-1';
        if (isRead) {
          ownerScopedResourceIds.push(resId);
        }
      }
      if (Object.keys(pathParams).length > 0 || Object.keys(queryParams).length > 0) {
        resDef['parameters'] = {
          ...(Object.keys(pathParams).length > 0 ? { path: pathParams } : {}),
          ...(Object.keys(queryParams).length > 0 ? { query: queryParams } : {}),
        };
      }
      resources[resId] = resDef;

      // Generated rules only ever reference read operations: a starter policy must pass
      // `authz-check validate` and must never plan a mutation the author did not opt into.
      if (!isRead) {
        writeResourceIds.push(resId);
      } else if (op.allowsAnonymous) {
        publicResourceIds.push(resId);
      } else {
        securedResourceIds.push(resId);
        readResourceIds.push(resId);
      }
    }

    if (publicResourceIds.length > 0) {
      policies.push({
        id: 'public_endpoints_allow_anonymous',
        roles: ['anonymous'],
        resources: publicResourceIds,
        action: 'read',
        expected: 'allow',
        expectedStatus: [200],
      });
    }
    if (readResourceIds.length > 0) {
      policies.push({
        id: 'owner_allow_read_operations',
        actors: ['user_a'],
        resources: readResourceIds,
        action: 'read',
        expected: 'allow',
        expectedStatus: [200],
      });
    }
    if (writeResourceIds.length > 0) {
      headerNotes.push(
        `${String(writeResourceIds.length)} write operation(s) (POST/PUT/PATCH/DELETE) are declared under "resources" but`,
        'are not referenced by any rule: authz-check refuses to plan mutations unless',
        '"safety.allowMutations: true" is set here AND "--allow-mutations" is passed to "run".',
        'To test them, opt in and add rules, for example:',
        '  - id: admin_allow_write_operations',
        '    roles: [admin]',
        `    resources: [${writeResourceIds.slice(0, 3).join(', ')}${writeResourceIds.length > 3 ? ', ...' : ''}]`,
        '    action: create',
        '    expected: allow',
        '    expectedStatus: [200, 201, 204]',
      );
    }
    if (ownerScopedResourceIds.length > 0) {
      policies.push({
        id: 'other_user_deny_bola',
        actors: ['user_b'],
        resources: ownerScopedResourceIds,
        action: 'read',
        expected: 'deny',
        expectedStatus: [403, 404],
        category: 'bola',
      });
    }
    if (securedResourceIds.length > 0) {
      policies.push({
        id: 'anonymous_deny_secured_operations',
        roles: ['anonymous'],
        resources: securedResourceIds,
        action: 'read',
        expected: 'deny',
        expectedStatus: [401, 403],
        category: 'authn',
      });
    }
  }

  if (policies.length === 0) {
    // The specification exposes no read operation to scaffold rules from; fall back to the
    // generic example so the generated file is still a valid, runnable starting point.
    if (openApiIndex && openApiIndex.operations.length > 0) {
      headerNotes.unshift(
        'The OpenAPI document contains no read (GET/HEAD/OPTIONS) operations, so the generic',
        'example below was generated instead. Replace it with your own resources and rules.',
        '',
      );
      resources = {};
    }
    addExampleScaffold();
  }

  let allowedHosts = ['127.0.0.1', 'localhost'];
  try {
    const literalHost = new URL(baseUrl).hostname.replace(/^\[|\]$/g, '');
    if (literalHost) allowedHosts = [literalHost];
  } catch {
    // baseUrl is a ${PLACEHOLDER}; keep the loopback defaults
  }

  const doc = {
    version: 1,
    target: {
      baseUrl,
      environment,
    },
    safety: {
      allowedHosts,
      allowHttpInsecure: false,
      allowMutations: false,
      followRedirects: 'never',
      maxRequests: 1000,
    },
    roles: {
      anonymous: { description: 'Unauthenticated caller' },
      user: { description: 'Standard authenticated user' },
      admin: { description: 'Administrative user', inherits: ['user'] },
    },
    actors: {
      anonymous: {
        roles: ['anonymous'],
        auth: { type: 'none' },
      },
      user_a: {
        roles: ['user'],
        tenant: 'tenant-1',
        auth: { type: 'bearer', tokenEnv: 'USER_A_TOKEN' },
      },
      user_b: {
        roles: ['user'],
        tenant: 'tenant-1',
        auth: { type: 'bearer', tokenEnv: 'USER_B_TOKEN' },
      },
      admin: {
        roles: ['admin'],
        tenant: 'tenant-1',
        auth: { type: 'bearer', tokenEnv: 'ADMIN_TOKEN' },
      },
    },
    resources,
    policies,
  };

  const notes = headerNotes.map((line) => (line ? `# ${line}` : '#')).join('\n');
  return `# Generated by authz-check init\n${notes ? `#\n${notes}\n#\n` : ''}${yaml.stringify(doc)}`;
}
