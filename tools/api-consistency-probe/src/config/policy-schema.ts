import { z } from 'zod';
import { looksLikeLiteralSecret } from '../security/redaction.js';
import { AllowedEnvironmentValues } from '../security/safety-guards.js';

const EnvVarNameSchema = z
  .string()
  .trim()
  .regex(
    /^[A-Za-z_][A-Za-z0-9_]*$/,
    'Expected an environment variable name (e.g., API_TOKEN), never a literal credential.',
  );

const NonSecretStringSchema = z
  .string()
  .min(1)
  .refine((val) => !looksLikeLiteralSecret(val), {
    error:
      'Detected a literal secret/JWT/token pattern in config. Supply credentials via environment variables under auth.',
  });

export const AllowedEnvironmentSchema = z.enum(AllowedEnvironmentValues);

const HttpVerbSchema = z.enum(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']);

const AuthSchema = z.discriminatedUnion('type', [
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

const TlsConfigSchema = z
  .object({
    caFile: z.string().min(1).optional(),
    certFile: z.string().min(1).optional(),
    keyFile: z.string().min(1).optional(),
    rejectUnauthorized: z.boolean().optional(),
  })
  .strict();

const SafetyConfigSchema = z
  .object({
    allowedHosts: z.array(z.string().min(1)).min(1, 'safety.allowedHosts must not be empty.'),
    allowPrivateNetworkHosts: z.boolean().default(false),
    allowHttpInsecure: z.boolean().default(false),
    followRedirects: z.enum(['never', 'same-origin-allowlisted']).default('never'),
    maxTotalRequests: z.number().int().min(1).max(100000).default(5000),
    maxResponseBytes: z
      .number()
      .int()
      .min(1024)
      .max(20 * 1024 * 1024)
      .default(1048576),
    requestConcurrency: z.number().int().min(1).max(16).default(4),
    tls: TlsConfigSchema.optional(),
  })
  .strict();

const WriteOperationSchema = z
  .object({
    enabled: z.boolean().default(false),
    method: HttpVerbSchema.default('POST'),
    path: NonSecretStringSchema,
    timeoutMs: z.number().int().min(100).max(60000).default(5000),
    auth: z.string().min(1).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    body: z.unknown().optional(),
    bodyFile: z.string().min(1).optional(),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).default([200, 201, 202]),
    extract: z.record(EnvVarNameSchema, z.string().min(1)).optional(),
  })
  .strict()
  .superRefine((w, ctx) => {
    if (w.body !== undefined && w.bodyFile !== undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'Specify either write.body or write.bodyFile, not both.',
      });
    }
  });

const SetupStepSchema = z
  .object({
    name: z.string().min(1).optional(),
    method: HttpVerbSchema.default('POST'),
    path: NonSecretStringSchema,
    timeoutMs: z.number().int().min(100).max(60000).default(5000),
    auth: z.string().min(1).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    body: z.unknown().optional(),
    bodyFile: z.string().min(1).optional(),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).default([200, 201, 202]),
    extract: z.record(EnvVarNameSchema, z.string().min(1)).optional(),
  })
  .strict()
  .superRefine((s, ctx) => {
    if (s.body !== undefined && s.bodyFile !== undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'Specify either setup[].body or setup[].bodyFile, not both.',
      });
    }
  });

const CleanupOperationSchema = z
  .object({
    enabled: z.boolean().default(false),
    method: HttpVerbSchema.default('DELETE'),
    path: NonSecretStringSchema,
    timeoutMs: z.number().int().min(100).max(60000).default(5000),
    auth: z.string().min(1).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    expectedStatus: z
      .array(z.number().int().min(100).max(599))
      .min(1)
      .default([200, 202, 204, 404]),
  })
  .strict();

const ProbeAssertionRuleSchema = z
  .object({
    path: z.string().min(1).optional(),
    header: z.string().min(1).optional(),
    equals: z.unknown().optional(),
    notEquals: z.unknown().optional(),
    in: z.array(z.unknown()).min(1).optional(),
    notIn: z.array(z.unknown()).min(1).optional(),
    exists: z.boolean().optional(),
    absent: z.boolean().optional(),
    gt: z.number().optional(),
    gte: z.number().optional(),
    lt: z.number().optional(),
    lte: z.number().optional(),
    arrayLengthMin: z.number().int().min(0).optional(),
    containsItem: z
      .object({
        path: z.string().min(1).optional(),
        equals: z.unknown().optional(),
        fields: z.record(z.string().min(1), z.unknown()).optional(),
      })
      .strict()
      .optional(),
    everyItem: z
      .object({
        path: z.string().min(1),
        equals: z.unknown(),
      })
      .strict()
      .optional(),
    timestampGte: z.string().min(1).optional(),
    monotonicIncrease: z.enum(['integer', 'isoTimestamp', 'semver']).optional(),
    etagChanged: z.boolean().optional(),
  })
  .strict()
  .superRefine((r, ctx) => {
    if (r.path !== undefined && r.header !== undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'Assertion rule cannot specify both "path" and "header"; split into two rules.',
      });
    }
    const hasOperator =
      r.equals !== undefined ||
      r.notEquals !== undefined ||
      r.in !== undefined ||
      r.notIn !== undefined ||
      r.exists !== undefined ||
      r.absent !== undefined ||
      r.gt !== undefined ||
      r.gte !== undefined ||
      r.lt !== undefined ||
      r.lte !== undefined ||
      r.arrayLengthMin !== undefined ||
      r.containsItem !== undefined ||
      r.everyItem !== undefined ||
      r.timestampGte !== undefined ||
      r.monotonicIncrease !== undefined ||
      r.etagChanged !== undefined;
    if (!hasOperator) {
      ctx.addIssue({
        code: 'custom',
        message:
          'Assertion rule must specify at least one condition (e.g., equals, exists, gt, containsItem, etagChanged).',
      });
    }
  });

export type RawProbeAssertionRule = z.infer<typeof ProbeAssertionRuleSchema>;

const ProbeConsistencySchema = z
  .object({
    maxStalenessMs: z.number().int().min(1).max(300_000),
    pollIntervalMs: z.number().int().min(5).max(60_000).default(100),
    backoffFactor: z.number().min(1).max(3).default(1.0),
    maxPollIntervalMs: z.number().int().min(10).max(60_000).optional(),
    requestTimeoutMs: z.number().int().min(50).max(60_000).default(1000),
    overallTimeoutMs: z.number().int().min(10).max(600_000),
    initialDelayMs: z.number().int().min(0).max(60_000).default(0),
    transientStatuses: z.array(z.number().int().min(100).max(599)).default([]),
    stopOn5xx: z.boolean().default(true),
    stopOnRequestTimeout: z.boolean().default(false),
    allowHtml: z.boolean().default(false),
    honorRetryAfter: z.boolean().default(true),
    useConditionalEtag: z.boolean().default(false),
    stabilityWindowChecks: z.number().int().min(0).max(20).default(0),
    stabilityCheckIntervalMs: z.number().int().min(10).max(10_000).default(100),
  })
  .strict()
  .superRefine((c, ctx) => {
    if (c.overallTimeoutMs < c.maxStalenessMs) {
      ctx.addIssue({
        code: 'custom',
        path: ['overallTimeoutMs'],
        message: `overallTimeoutMs (${String(c.overallTimeoutMs)}) must be >= maxStalenessMs (${String(c.maxStalenessMs)}).`,
      });
    }
    if (c.pollIntervalMs > c.overallTimeoutMs) {
      ctx.addIssue({
        code: 'custom',
        path: ['pollIntervalMs'],
        message: `pollIntervalMs (${String(c.pollIntervalMs)}) must be <= overallTimeoutMs (${String(c.overallTimeoutMs)}).`,
      });
    }
    if (c.maxPollIntervalMs !== undefined && c.maxPollIntervalMs < c.pollIntervalMs) {
      ctx.addIssue({
        code: 'custom',
        path: ['maxPollIntervalMs'],
        message: `maxPollIntervalMs (${String(c.maxPollIntervalMs)}) must be >= pollIntervalMs (${String(c.pollIntervalMs)}).`,
      });
    }
    if (c.initialDelayMs >= c.overallTimeoutMs) {
      ctx.addIssue({
        code: 'custom',
        path: ['initialDelayMs'],
        message: `initialDelayMs (${String(c.initialDelayMs)}) must be < overallTimeoutMs (${String(c.overallTimeoutMs)}).`,
      });
    }
  });

const ReadProbeSchema = z
  .object({
    name: z.string().min(1),
    method: HttpVerbSchema.default('GET'),
    path: NonSecretStringSchema,
    body: z.unknown().optional(),
    readOnly: z.boolean().optional(),
    auth: z.string().min(1).optional(),
    headers: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    dependsOn: z.array(z.string().min(1)).optional(),
    expectAbsent: z.boolean().optional(),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).optional(),
    extract: z.record(EnvVarNameSchema, z.string().min(1)).optional(),
    consistency: ProbeConsistencySchema,
    assertions: z.array(ProbeAssertionRuleSchema).default([]),
    terminalConditions: z.array(ProbeAssertionRuleSchema).optional(),
  })
  .strict();

const ScenarioSchema = z
  .object({
    id: z.string().min(1),
    samples: z.number().int().min(1).max(500).default(1),
    sampleDelayMs: z.number().int().min(0).max(60_000).default(0),
    sampleConcurrency: z.number().int().min(1).max(8).default(1),
    setup: z.array(SetupStepSchema).max(20).optional(),
    write: WriteOperationSchema.optional(),
    probes: z.array(ReadProbeSchema).min(1),
    cleanup: CleanupOperationSchema.optional(),
  })
  .strict();

const QualityGateSchema = z
  .object({
    maxTimeoutRatePercent: z.number().min(0).max(100).optional(),
    maxSloBreachRatePercent: z.number().min(0).max(100).optional(),
    maxP95MsByProbe: z.record(z.string().min(1), z.number().positive()).optional(),
    failOnWriteErrors: z.boolean().default(true),
    failOnMonotonicityRegression: z.boolean().default(true),
    failOnTerminalErrors: z.boolean().default(true),
  })
  .strict()
  .default({
    failOnWriteErrors: true,
    failOnMonotonicityRegression: true,
    failOnTerminalErrors: true,
  });

const DefaultsSchema = z
  .object({
    consistency: z
      .object({
        maxStalenessMs: z.number().int().min(1).max(300_000).optional(),
        pollIntervalMs: z.number().int().min(5).max(60_000).optional(),
        backoffFactor: z.number().min(1).max(3).optional(),
        maxPollIntervalMs: z.number().int().min(10).max(60_000).optional(),
        requestTimeoutMs: z.number().int().min(50).max(60_000).optional(),
        overallTimeoutMs: z.number().int().min(10).max(600_000).optional(),
        initialDelayMs: z.number().int().min(0).max(60_000).optional(),
        transientStatuses: z.array(z.number().int().min(100).max(599)).optional(),
        stopOn5xx: z.boolean().optional(),
        stopOnRequestTimeout: z.boolean().optional(),
        allowHtml: z.boolean().optional(),
        honorRetryAfter: z.boolean().optional(),
        useConditionalEtag: z.boolean().optional(),
        stabilityWindowChecks: z.number().int().min(0).max(20).optional(),
        stabilityCheckIntervalMs: z.number().int().min(10).max(10_000).optional(),
      })
      .strict()
      .optional(),
    qualityGate: QualityGateSchema.unwrap().partial().optional(),
  })
  .strict();

export const RawConsistencyPolicySchema = z
  .object({
    version: z.literal(1),
    extends: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]).optional(),
    defaults: DefaultsSchema.optional(),
    target: z
      .object({
        baseUrl: NonSecretStringSchema,
        environment: z.string().min(1),
      })
      .strict(),
    safety: SafetyConfigSchema,
    auth: z.record(z.string().min(1), AuthSchema).default({}),
    scenario: ScenarioSchema,
    qualityGate: QualityGateSchema,
  })
  .strict();
