import { z } from 'zod';
import { describeJsonPathProblem } from '../runner/json-path.js';
import { looksLikeLiteralSecret } from '../security/redaction.js';

const EnvVarNameSchema = z
  .string()
  .trim()
  .regex(
    /^[A-Za-z_][A-Za-z0-9_]*$/,
    'Expected an environment variable name (e.g., ADMIN_TOKEN), never a raw credential literal.',
  );

const NonSecretStringSchema = z
  .string()
  .min(1)
  .refine((val) => !looksLikeLiteralSecret(val), {
    error:
      'Detected a literal secret/JWT/token pattern inside policy YAML. Supply credentials exclusively via environment variables (tokenEnv / keyEnv).',
  });

/** JSONPath subset; unsupported syntax is rejected here instead of silently never matching. */
const JsonPathSchema = z
  .string()
  .min(1)
  .superRefine((val, ctx) => {
    const problem = describeJsonPathProblem(val);
    if (problem) {
      ctx.addIssue({ code: 'custom', message: problem });
    }
  });

export const AllowedEnvironmentSchema = z.enum([
  'local',
  'dev',
  'development',
  'test',
  'ci',
  'staging',
  'sandbox',
]);

const HttpVerbSchema = z.enum(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']);
const PolicyActionSchema = z.enum(['read', 'create', 'update', 'delete']);
const AuthorizationCategorySchema = z.enum([
  'bola',
  'bfla',
  'cross_tenant',
  'authn',
  'rbac',
  'bopla',
]);

const ActorAuthSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('none') }).strict(),
  z.object({ type: z.literal('bearer'), tokenEnv: EnvVarNameSchema }).strict(),
  z
    .object({
      type: z.literal('basic'),
      usernameEnv: EnvVarNameSchema,
      passwordEnv: EnvVarNameSchema,
    })
    .strict(),
  z
    .object({
      type: z.literal('apiKey'),
      keyEnv: EnvVarNameSchema,
      in: z.enum(['header', 'query']),
      name: z.string().min(1),
    })
    .strict(),
  z
    .object({
      type: z.literal('customHeaders'),
      headersEnv: z.record(z.string().min(1), EnvVarNameSchema),
    })
    .strict(),
  z
    .object({
      type: z.literal('oauth2ClientCredentials'),
      tokenUrl: NonSecretStringSchema,
      clientIdEnv: EnvVarNameSchema,
      clientSecretEnv: EnvVarNameSchema,
      scope: z.string().min(1).optional(),
      audience: z.string().min(1).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal('login'),
      url: NonSecretStringSchema,
      method: HttpVerbSchema.optional(),
      headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
      body: z.unknown().optional(),
      tokenJsonPath: JsonPathSchema.optional(),
      headerName: z.string().min(1).optional(),
      tokenPrefix: z.string().optional(),
      captureCookies: z.boolean().optional(),
    })
    .strict(),
]);

const RoleDefinitionSchema = z
  .object({
    description: z.string().optional(),
    inherits: z.array(z.string().min(1)).optional(),
  })
  .strict();

const ActorDefinitionSchema = z
  .object({
    roles: z.array(z.string().min(1)).min(1),
    tenant: z.string().min(1).optional(),
    scopes: z.array(z.string().min(1)).optional(),
    expectInvalidAuth: z.boolean().optional(),
    auth: ActorAuthSchema,
  })
  .strict();

const ResourceParametersSchema = z
  .object({
    path: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    body: z.unknown().optional(),
  })
  .strict();

const ResourceDefinitionSchema = z
  .object({
    operationId: z.string().min(1).optional(),
    method: HttpVerbSchema.optional(),
    path: z.string().min(1).optional(),
    ownerActor: z.string().min(1).optional(),
    tenant: z.string().min(1).optional(),
    sensitivity: z.enum(['public', 'private', 'privileged']).optional(),
    tags: z.array(z.string().min(1)).optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
    parameters: ResourceParametersSchema.optional(),
  })
  .strict()
  .superRefine((res, ctx) => {
    if (!res.operationId && (!res.method || !res.path)) {
      ctx.addIssue({
        code: 'custom',
        message: 'Resource must specify either "operationId" or both "method" and "path".',
      });
    }
  });

const PolicyAssertionsSchema = z
  .object({
    contentType: z.string().min(1).optional(),
    rejectHtmlOnAllow: z.boolean().optional(),
    forbiddenResponseFields: z.array(JsonPathSchema).optional(),
    jsonEquals: z
      .array(
        z
          .object({
            path: JsonPathSchema,
            value: z.unknown(),
          })
          .strict(),
      )
      .optional(),
  })
  .strict();

const PolicyRuleSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().min(1).optional(),
    actors: z.array(z.string().min(1)).min(1).optional(),
    roles: z.array(z.string().min(1)).min(1).optional(),
    resources: z.array(z.string().min(1)).min(1),
    action: PolicyActionSchema,
    method: HttpVerbSchema.optional(),
    expected: z.enum(['allow', 'deny']),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1),
    category: AuthorizationCategorySchema.optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
    assertions: PolicyAssertionsSchema.optional(),
  })
  .strict()
  .superRefine((rule, ctx) => {
    if (!rule.actors && !rule.roles) {
      ctx.addIssue({
        code: 'custom',
        message: `Policy rule "${rule.id}" must specify at least one of "actors" or "roles".`,
      });
    }
    // Cross-check: the expected statuses must be able to express the expected decision.
    if (rule.expected === 'deny') {
      const granting = rule.expectedStatus.filter((code) => code >= 200 && code < 300);
      if (granting.length > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['expectedStatus'],
          message: `Policy rule "${rule.id}" expects "deny" but lists success status(es) [${granting.join(', ')}] in expectedStatus; a 2xx answer is access, not a denial.`,
        });
      }
    } else {
      const denying = rule.expectedStatus.filter((code) => code === 401 || code === 403);
      if (denying.length > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['expectedStatus'],
          message: `Policy rule "${rule.id}" expects "allow" but lists denial status(es) [${denying.join(', ')}] in expectedStatus.`,
        });
      }
      if (!rule.expectedStatus.some((code) => code >= 200 && code < 400)) {
        ctx.addIssue({
          code: 'custom',
          path: ['expectedStatus'],
          message: `Policy rule "${rule.id}" expects "allow" but expectedStatus contains no 2xx/3xx status.`,
        });
      }
    }
  });

const TlsConfigSchema = z
  .object({
    caFile: z.string().min(1).optional(),
    certFile: z.string().min(1).optional(),
    keyFile: z.string().min(1).optional(),
    rejectUnauthorized: z.boolean().optional(),
  })
  .strict();

const LifecycleStepSchema = z
  .object({
    id: z.string().min(1),
    actor: z.string().min(1),
    operationId: z.string().min(1).optional(),
    method: HttpVerbSchema.optional(),
    path: z.string().min(1).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    body: z.unknown().optional(),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).optional(),
    extract: z.record(EnvVarNameSchema, JsonPathSchema).optional(),
  })
  .strict()
  .superRefine((step, ctx) => {
    if (!step.operationId && !step.path) {
      ctx.addIssue({
        code: 'custom',
        message: `Lifecycle step "${step.id}" must specify either "operationId" or "path".`,
      });
    }
  });

const SafetyConfigSchema = z
  .object({
    allowedHosts: z.array(z.string().min(1)).min(1, 'safety.allowedHosts must not be empty.'),
    allowPrivateNetworkHosts: z.boolean().default(false),
    allowHttpInsecure: z.boolean().default(false),
    allowMutations: z.boolean().default(false),
    followRedirects: z.enum(['never', 'same-origin-allowlisted']).default('never'),
    maxRequests: z.number().int().min(1).max(20000).default(1000),
    concurrency: z.number().int().min(1).max(16).default(4),
    timeoutMs: z.number().int().min(500).max(60000).default(10000),
    rateLimitRps: z.number().min(0.5).max(500).optional(),
    maxResponseBytes: z
      .number()
      .int()
      .min(1024)
      .max(20 * 1024 * 1024)
      .default(1048576),
    tls: TlsConfigSchema.optional(),
    nonProductionHostOverrides: z.array(z.string().min(1)).optional(),
  })
  .strict();

export const RawPolicyDocumentSchema = z
  .object({
    version: z.literal(1),
    includes: z.array(z.string().min(1)).optional(),
    target: z
      .object({
        baseUrl: NonSecretStringSchema,
        environment: z.string().min(1),
      })
      .strict(),
    safety: SafetyConfigSchema,
    conflictStrategy: z.enum(['fail', 'deny-overrides']).default('fail'),
    roles: z.record(z.string().min(1), RoleDefinitionSchema).default({}),
    actors: z.record(z.string().min(1), ActorDefinitionSchema),
    resources: z.record(z.string().min(1), ResourceDefinitionSchema).default({}),
    policies: z.array(PolicyRuleSchema).default([]),
    setup: z.array(LifecycleStepSchema).optional(),
    teardown: z.array(LifecycleStepSchema).optional(),
  })
  .strict();

/**
 * Schema for files pulled in through `includes`. Fragments may only contribute mergeable
 * collections; anything else (typos such as "polices", "safety", "target", nested "includes")
 * is rejected instead of being silently ignored.
 */
export const PolicyFragmentSchema = z
  .object({
    version: z.literal(1).optional(),
    roles: z.record(z.string().min(1), RoleDefinitionSchema).optional(),
    actors: z.record(z.string().min(1), ActorDefinitionSchema).optional(),
    resources: z.record(z.string().min(1), ResourceDefinitionSchema).optional(),
    policies: z.array(PolicyRuleSchema).optional(),
    setup: z.array(LifecycleStepSchema).optional(),
    teardown: z.array(LifecycleStepSchema).optional(),
  })
  .strict();
