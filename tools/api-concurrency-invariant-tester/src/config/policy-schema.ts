import { z } from 'zod';
import { looksLikeLiteralSecret } from '../security/redaction.js';
import { AllowedEnvironmentValues } from '../security/safety-guards.js';
import {
  describeUnsupportedJsonPath,
  describeUnsupportedSelector,
} from '../verifier/assertions.js';
import { parseDecimal } from '../verifier/decimal.js';
import { describeInvalidHeaderName, describeInvalidHeaderValue } from './header-rules.js';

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

/** Header name: RFC 9110 token, and not one of the framing headers raceguard owns. */
const HeaderNameSchema = z
  .string()
  .min(1)
  .superRefine((name, ctx) => {
    const problem = describeInvalidHeaderName(name);
    if (problem) {
      ctx.addIssue({ code: 'custom', message: problem });
    }
  });

const HeaderValueSchema = NonSecretStringSchema.superRefine((value, ctx) => {
  const problem = describeInvalidHeaderValue(value);
  if (problem) {
    ctx.addIssue({ code: 'custom', message: problem });
  }
});

const HeadersRecordSchema = z.record(HeaderNameSchema, HeaderValueSchema);

/** JSON path limited to the subset the evaluator implements. */
const JsonPathSchema = z
  .string()
  .min(1)
  .superRefine((value, ctx) => {
    const problem = describeUnsupportedJsonPath(value);
    if (problem) {
      ctx.addIssue({ code: 'custom', message: `Unsupported JSON path "${value}": ${problem}.` });
    }
  });

/** `extract` selector: $status, $header.<name> or a supported JSON path (first match wins). */
const ExtractSelectorSchema = z
  .string()
  .min(1)
  .superRefine((value, ctx) => {
    const problem = describeUnsupportedSelector(value);
    if (problem) {
      ctx.addIssue({ code: 'custom', message: `Unsupported selector "${value}": ${problem}.` });
    }
  });

const ExtractMapSchema = z.record(EnvVarNameSchema, ExtractSelectorSchema);

/** A number, or a numeric string when exact decimal precision is required. */
const NumericLiteralSchema = z
  .union([z.number(), z.string().min(1).max(80)])
  .superRefine((v, ctx) => {
    const parsed = parseDecimal(v);
    if (!parsed.ok) {
      ctx.addIssue({
        code: 'custom',
        message: `Expected a number or numeric string: ${parsed.reason}.`,
      });
    }
  });

export const AllowedEnvironmentSchema = z.enum(AllowedEnvironmentValues);
const HttpVerbSchema = z.enum(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']);
const ReleaseModeSchema = z.enum(['barrier', 'http2-single-packet', 'http1-last-byte']);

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
    .strict()
    .superRefine((a, ctx) => {
      if (a.in === 'header') {
        const problem = describeInvalidHeaderName(a.name);
        if (problem) {
          ctx.addIssue({ code: 'custom', path: ['name'], message: problem });
        }
      }
    }),
  z
    .object({
      type: z.literal('customHeaders'),
      headersEnv: z.record(HeaderNameSchema, EnvVarNameSchema),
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
      headers: HeadersRecordSchema.optional(),
      body: z.unknown().optional(),
      tokenJsonPath: JsonPathSchema.optional(),
      headerName: HeaderNameSchema.optional(),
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
    maxWorkers: z.number().int().min(1).max(100).default(25),
    maxTotalRequests: z.number().int().min(1).max(50000).default(2000),
    maxResponseBytes: z
      .number()
      .int()
      .min(1024)
      .max(20 * 1024 * 1024)
      .default(1048576),
    nonProductionHosts: z.array(z.string().min(1).max(253)).max(20).optional(),
    tls: TlsConfigSchema.optional(),
  })
  .strict();

export const AssertionRuleSchema = z
  .object({
    path: JsonPathSchema.optional(),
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
    arrayLengthMax: z.number().int().min(0).optional(),
    containsItem: z
      .object({
        path: JsonPathSchema.optional(),
        equals: z.unknown().optional(),
        fields: z.record(JsonPathSchema, z.unknown()).optional(),
      })
      .strict()
      .optional(),
    everyItem: z
      .object({
        path: JsonPathSchema,
        equals: z.unknown(),
      })
      .strict()
      .optional(),
  })
  .strict()
  .superRefine((r, ctx) => {
    if (r.path !== undefined && r.header !== undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'Assertion rule cannot specify both "path" and "header".',
      });
    }
    const hasOp =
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
      r.arrayLengthMax !== undefined ||
      r.containsItem !== undefined ||
      r.everyItem !== undefined;
    if (!hasOp) {
      ctx.addIssue({
        code: 'custom',
        message: 'Assertion rule must specify at least one condition.',
      });
    }
  });

export type RawAssertionRule = z.infer<typeof AssertionRuleSchema>;

const HttpRequestSpecShape = {
  method: HttpVerbSchema.default('GET'),
  path: NonSecretStringSchema,
  timeoutMs: z.number().int().min(50).max(60000).optional(),
  auth: z.string().min(1).optional(),
  headers: HeadersRecordSchema.optional(),
  query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
  body: z.unknown().optional(),
  bodyFile: z.string().min(1).optional(),
};

const PollSchema = z
  .object({
    intervalMs: z.number().int().min(10).max(10000).default(100),
    timeoutMs: z.number().int().min(50).max(60000).default(5000),
  })
  .strict();

const SetupStepSchema = z
  .object({
    name: z.string().min(1).optional(),
    ...HttpRequestSpecShape,
    method: HttpVerbSchema.default('POST'),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).default([200, 201, 202]),
    extract: ExtractMapSchema.optional(),
  })
  .strict()
  .superRefine((s, ctx) => {
    if (s.body !== undefined && s.bodyFile !== undefined) {
      ctx.addIssue({ code: 'custom', message: 'Specify either body or bodyFile, not both.' });
    }
  });

const StateCheckSchema = z
  .object({
    request: z
      .object(HttpRequestSpecShape)
      .strict()
      .superRefine((r, ctx) => {
        if (r.body !== undefined && r.bodyFile !== undefined) {
          ctx.addIssue({ code: 'custom', message: 'Specify either body or bodyFile, not both.' });
        }
      }),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).default([200]),
    settleDelayMs: z.number().int().min(0).max(30000).optional(),
    poll: PollSchema.optional(),
    extract: ExtractMapSchema.optional(),
    assertions: z.array(AssertionRuleSchema).default([]),
  })
  .strict();

const WorkerDataValueSchema = z.union([z.string(), z.number(), z.boolean()]);

const ConcurrentOperationSchema = z
  .object({
    ...HttpRequestSpecShape,
    method: HttpVerbSchema.default('POST'),
    readOnly: z.boolean().optional(),
    authPool: z.array(z.string().min(1)).min(1).max(100).optional(),
    workerData: z
      .array(z.record(EnvVarNameSchema, WorkerDataValueSchema))
      .min(1)
      .max(100)
      .optional(),
    expectedSuccessStatuses: z
      .array(z.number().int().min(100).max(599))
      .min(1)
      .default([200, 201, 202, 204]),
    expectedConflictStatuses: z
      .array(z.number().int().min(100).max(599))
      .default([409, 412, 422, 423]),
    idempotency: z
      .object({
        mode: z
          .enum(['none', 'same-key', 'unique-per-operation', 'same-key-different-payload'])
          .default('none'),
        headerName: HeaderNameSchema.default('Idempotency-Key'),
        bodyField: z.string().min(1).optional(),
        mutateField: z.string().min(1).optional(),
      })
      .strict()
      .optional(),
    extract: ExtractMapSchema.optional(),
  })
  .strict()
  .superRefine((o, ctx) => {
    if (o.body !== undefined && o.bodyFile !== undefined) {
      ctx.addIssue({ code: 'custom', message: 'Specify either body or bodyFile, not both.' });
    }
    const overlap = o.expectedSuccessStatuses.filter((s) => o.expectedConflictStatuses.includes(s));
    if (overlap.length > 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['expectedConflictStatuses'],
        message: `Status ${overlap.join(', ')} is listed in both expectedSuccessStatuses and expectedConflictStatuses; a response can only be classified one way.`,
      });
    }
    if (o.idempotency?.mode === 'same-key-different-payload' && !o.idempotency.mutateField) {
      ctx.addIssue({
        code: 'custom',
        path: ['idempotency', 'mutateField'],
        message: 'idempotency.mutateField is required when mode is "same-key-different-payload".',
      });
    }
  });

const ReconcileSchema = z
  .object({
    request: z.object(HttpRequestSpecShape).strict(),
    expectedStatus: z.array(z.number().int().min(100).max(599)).min(1).default([200]),
    settleDelayMs: z.number().int().min(0).max(30000).optional(),
    poll: PollSchema.optional(),
    effectCountPath: JsonPathSchema.optional(),
    expectSingleEffect: z.boolean().optional(),
  })
  .strict();

const CleanupOperationSchema = z
  .object({
    enabled: z.boolean().default(false),
    method: HttpVerbSchema.default('DELETE'),
    path: NonSecretStringSchema,
    timeoutMs: z.number().int().min(50).max(60000).default(5000),
    auth: z.string().min(1).optional(),
    headers: HeadersRecordSchema.optional(),
    query: z.record(z.string().min(1), NonSecretStringSchema).optional(),
    expectedStatus: z
      .array(z.number().int().min(100).max(599))
      .min(1)
      .default([200, 202, 204, 404]),
  })
  .strict();

const ConcurrencyControlBaseSchema = z
  .object({
    workers: z.number().int().min(1).max(100).default(5),
    iterationsPerWorker: z.number().int().min(1).max(50).default(1),
    releaseMode: ReleaseModeSchema.default('barrier'),
    synchronizedStart: z.boolean().default(true),
    trials: z.number().int().min(1).max(200).default(1),
    interTrialDelayMs: z.number().int().min(0).max(30000).default(0),
    requestTimeoutMs: z.number().int().min(50).max(60000).default(5000),
    trialTimeoutMs: z.number().int().min(100).max(300000).default(30000),
    // Deadline for every participant to be staged before the release. Defaults to
    // min(5000, requestTimeoutMs) when omitted.
    barrierTimeoutMs: z.number().int().min(50).max(60000).optional(),
  })
  .strict();

const ConcurrencyControlSchema = ConcurrencyControlBaseSchema.superRefine((c, ctx) => {
  if (c.trialTimeoutMs < c.requestTimeoutMs) {
    ctx.addIssue({
      code: 'custom',
      path: ['trialTimeoutMs'],
      message: `trialTimeoutMs (${String(c.trialTimeoutMs)}) must be >= requestTimeoutMs (${String(c.requestTimeoutMs)}).`,
    });
  }
});

const InvariantRuleSchema = z.discriminatedUnion('type', [
  z
    .object({
      name: z.string().min(1),
      type: z.literal('max-successful-operations'),
      maximum: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('min-successful-operations'),
      minimum: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('exact-successful-operations'),
      expected: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('numeric-minimum'),
      source: z.enum(['finalState', 'initialState']).optional(),
      path: JsonPathSchema,
      minimum: NumericLiteralSchema,
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('numeric-maximum'),
      source: z.enum(['finalState', 'initialState']).optional(),
      path: JsonPathSchema,
      maximum: NumericLiteralSchema,
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('numeric-equals'),
      source: z.enum(['finalState', 'initialState']).optional(),
      path: JsonPathSchema,
      expected: NumericLiteralSchema,
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('balance-conservation'),
      path: JsonPathSchema,
      deltaPerAcceptedOperation: NumericLiteralSchema,
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('unique-values'),
      source: z.enum(['acceptedResponses', 'finalState']),
      extractKey: z.string().min(1).optional(),
      path: JsonPathSchema.optional(),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('no-duplicate-logical-effect'),
      path: JsonPathSchema.optional(),
      maximumEffects: z.number().int().min(1).optional(),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('state-transition'),
      path: JsonPathSchema,
      allowedFrom: z.array(z.unknown()).optional(),
      allowedTo: z.array(z.unknown()).min(1),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('idempotency-consistency'),
      extractKey: z.string().min(1).optional(),
    })
    .strict(),
  z
    .object({
      name: z.string().min(1),
      type: z.literal('json-assertion'),
      source: z.enum(['finalState', 'initialState']).optional(),
      assertion: AssertionRuleSchema,
    })
    .strict(),
]);

const ScenarioSchema = z
  .object({
    id: z.string().min(1),
    description: z.string().min(1).optional(),
    concurrency: ConcurrencyControlSchema.default({
      workers: 5,
      iterationsPerWorker: 1,
      releaseMode: 'barrier',
      synchronizedStart: true,
      trials: 1,
      interTrialDelayMs: 0,
      requestTimeoutMs: 5000,
      trialTimeoutMs: 30000,
    }),
    setup: z.array(SetupStepSchema).max(20).optional(),
    initialState: StateCheckSchema.optional(),
    operation: ConcurrentOperationSchema,
    reconcile: ReconcileSchema.optional(),
    finalState: StateCheckSchema.optional(),
    invariants: z.array(InvariantRuleSchema).min(1, 'At least one invariant must be configured.'),
    cleanup: CleanupOperationSchema.optional(),
  })
  .strict()
  .superRefine((scenario, ctx) => {
    // Cross-checks: an invariant that references state the scenario never fetches can only
    // ever be inconclusive (or pass vacuously), so it is refused when the policy is loaded.
    const hasInitial = scenario.initialState !== undefined;
    const hasFinal = scenario.finalState !== undefined;
    const operationExtract = scenario.operation.extract ?? {};
    const seenNames = new Set<string>();
    scenario.invariants.forEach((inv, index) => {
      const fail = (message: string): void => {
        ctx.addIssue({
          code: 'custom',
          path: ['invariants', index],
          message: `Invariant "${inv.name}" (${inv.type}) ${message}`,
        });
      };
      if (seenNames.has(inv.name)) {
        fail('duplicates the name of another invariant; names must be unique.');
      }
      seenNames.add(inv.name);
      const needsState = (source: 'finalState' | 'initialState'): void => {
        if (source === 'finalState' && !hasFinal) {
          fail('reads scenario.finalState, which is not configured.');
        }
        if (source === 'initialState' && !hasInitial) {
          fail('reads scenario.initialState, which is not configured.');
        }
      };
      switch (inv.type) {
        case 'numeric-minimum':
        case 'numeric-maximum':
        case 'numeric-equals':
        case 'json-assertion':
          needsState(inv.source ?? 'finalState');
          break;
        case 'balance-conservation':
          needsState('initialState');
          needsState('finalState');
          break;
        case 'state-transition':
          needsState('finalState');
          if (inv.allowedFrom !== undefined) {
            needsState('initialState');
          }
          break;
        case 'no-duplicate-logical-effect':
          if (inv.path !== undefined) {
            needsState('finalState');
          }
          break;
        case 'unique-values':
          if (inv.source === 'finalState') {
            needsState('finalState');
            if (inv.path === undefined) {
              fail('requires "path" when source is finalState.');
            }
          } else if (!Object.hasOwn(operationExtract, inv.extractKey ?? 'id')) {
            fail(
              `compares the extracted value "${inv.extractKey ?? 'id'}", but scenario.operation.extract does not define it.`,
            );
          }
          break;
        case 'idempotency-consistency':
          if (!scenario.operation.idempotency || scenario.operation.idempotency.mode === 'none') {
            fail('requires scenario.operation.idempotency with a mode other than "none".');
          }
          if (!Object.hasOwn(operationExtract, inv.extractKey ?? 'resultId')) {
            fail(
              `compares the extracted value "${inv.extractKey ?? 'resultId'}", but scenario.operation.extract does not define it.`,
            );
          }
          break;
        default:
          break;
      }
    });
    if (
      scenario.reconcile?.expectSingleEffect &&
      scenario.reconcile.effectCountPath === undefined
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['reconcile', 'effectCountPath'],
        message: 'reconcile.expectSingleEffect requires reconcile.effectCountPath.',
      });
    }
  });

const QualityGateSchema = z
  .object({
    maxViolationTrials: z.number().int().min(0).default(0),
    maxServerErrors: z.number().int().min(0).default(0),
    failOnPreconditionFailure: z.boolean().default(true),
    failOnUnknownOutcomes: z.boolean().default(true),
    failOnIncompleteTrials: z.boolean().default(true),
  })
  .strict()
  .default({
    maxViolationTrials: 0,
    maxServerErrors: 0,
    failOnPreconditionFailure: true,
    failOnUnknownOutcomes: true,
    failOnIncompleteTrials: true,
  });

const DefaultsSchema = z
  .object({
    concurrency: ConcurrencyControlBaseSchema.partial().optional(),
    qualityGate: QualityGateSchema.unwrap().partial().optional(),
  })
  .strict();

export const RawRacePolicySchema = z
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
  .strict()
  .superRefine((policy, ctx) => {
    const mode = policy.scenario.concurrency.releaseMode;
    if (policy.safety.followRedirects !== 'never' && mode !== 'barrier') {
      // The raw-socket (last-byte) and single-connection HTTP/2 release paths never follow
      // redirects; accepting the option there would silently behave differently per mode.
      ctx.addIssue({
        code: 'custom',
        path: ['safety', 'followRedirects'],
        message: `followRedirects "${policy.safety.followRedirects}" is only supported with releaseMode "barrier" (got "${mode}"); set followRedirects: never.`,
      });
    }
  });
