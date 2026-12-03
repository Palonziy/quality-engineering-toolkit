import { z } from 'zod';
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
      tokenJsonPath: z.string().min(1).optional(),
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
    forbiddenResponseFields: z.array(z.string().min(1)).optional(),
    jsonEquals: z
      .array(
        z
          .object({
            path: z.string().min(1),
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
    extract: z.record(EnvVarNameSchema, z.string().min(1)).optional(),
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
