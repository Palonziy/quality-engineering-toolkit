export const REPORT_SCHEMA_VERSION = '1.1.0';
export const TOOL_NAME = 'api-concurrency-invariant-tester';
export const TOOL_VERSION = '0.1.1';

export type AllowedEnvironment =
  'local' | 'dev' | 'development' | 'test' | 'ci' | 'staging' | 'sandbox';

export type RedirectPolicy = 'never' | 'same-origin-allowlisted';
export type HttpVerb = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type ReleaseMode = 'barrier' | 'http2-single-packet' | 'http1-last-byte';

export type AuthConfig =
  | { type: 'none' }
  | { type: 'bearer'; tokenEnv: string }
  | { type: 'basic'; usernameEnv: string; passwordEnv: string }
  | { type: 'apiKey'; keyEnv: string; in: 'header' | 'query'; name: string }
  | { type: 'customHeaders'; headersEnv: Record<string, string> }
  | {
      type: 'oauth2ClientCredentials';
      tokenUrl: string;
      clientIdEnv: string;
      clientSecretEnv: string;
      scope?: string;
      audience?: string;
    }
  | {
      type: 'login';
      url: string;
      method?: HttpVerb;
      headers?: Record<string, string>;
      body?: unknown;
      tokenJsonPath?: string;
      headerName?: string;
      tokenPrefix?: string;
      captureCookies?: boolean;
    };

export interface TlsConfig {
  caFile?: string;
  certFile?: string;
  keyFile?: string;
  rejectUnauthorized?: boolean;
}

export interface SafetyConfig {
  allowedHosts: string[];
  allowPrivateNetworkHosts: boolean;
  allowHttpInsecure: boolean;
  followRedirects: RedirectPolicy;
  maxWorkers: number;
  maxTotalRequests: number;
  maxResponseBytes: number;
  /** Exact hostnames the policy author asserts are NOT production despite matching the name heuristic. */
  nonProductionHosts?: string[];
  tls?: TlsConfig;
}

export interface TargetConfig {
  baseUrl: string;
  environment: AllowedEnvironment;
}

export interface HttpRequestSpec {
  method: HttpVerb;
  path: string;
  timeoutMs: number;
  auth?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: unknown;
  bodyFile?: string;
}

export interface SetupStepConfig extends HttpRequestSpec {
  name?: string;
  expectedStatus: number[];
  extract?: Record<string, string>;
}

export interface AssertionRule {
  path?: string;
  header?: string;
  equals?: unknown;
  notEquals?: unknown;
  in?: unknown[];
  notIn?: unknown[];
  exists?: boolean;
  absent?: boolean;
  gt?: number;
  gte?: number;
  lt?: number;
  lte?: number;
  arrayLengthMin?: number;
  arrayLengthMax?: number;
  containsItem?: {
    path?: string;
    equals?: unknown;
    fields?: Record<string, unknown>;
  };
  everyItem?: {
    path: string;
    equals: unknown;
  };
}

export interface PollConfig {
  intervalMs: number;
  timeoutMs: number;
}

export interface StateCheckConfig {
  request: HttpRequestSpec;
  expectedStatus: number[];
  settleDelayMs?: number;
  poll?: PollConfig;
  extract?: Record<string, string>;
  assertions: AssertionRule[];
}

export type IdempotencyMode =
  'none' | 'same-key' | 'unique-per-operation' | 'same-key-different-payload';

export interface IdempotencyConfig {
  mode: IdempotencyMode;
  headerName: string;
  bodyField?: string;
  mutateField?: string;
}

export interface ConcurrentOperationConfig extends HttpRequestSpec {
  readOnly?: boolean;
  authPool?: string[];
  workerData?: Array<Record<string, string | number | boolean>>;
  expectedSuccessStatuses: number[];
  expectedConflictStatuses: number[];
  idempotency?: IdempotencyConfig;
  extract?: Record<string, string>;
}

export interface ReconcileConfig {
  request: HttpRequestSpec;
  expectedStatus: number[];
  settleDelayMs?: number;
  poll?: PollConfig;
  effectCountPath?: string;
  expectSingleEffect?: boolean;
}

export interface CleanupOperationConfig {
  enabled: boolean;
  method: HttpVerb;
  path: string;
  timeoutMs: number;
  auth?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  expectedStatus: number[];
}

export interface ConcurrencyControlConfig {
  workers: number;
  iterationsPerWorker: number;
  releaseMode: ReleaseMode;
  synchronizedStart: boolean;
  trials: number;
  interTrialDelayMs: number;
  requestTimeoutMs: number;
  trialTimeoutMs: number;
  /** Deadline for every participant to be staged (connected / prefix sent) before release. */
  barrierTimeoutMs: number;
}

export type InvariantRuleConfig =
  | { name: string; type: 'max-successful-operations'; maximum: number }
  | { name: string; type: 'min-successful-operations'; minimum: number }
  | { name: string; type: 'exact-successful-operations'; expected: number }
  | {
      name: string;
      type: 'numeric-minimum';
      source?: 'finalState' | 'initialState';
      path: string;
      /** A number, or a numeric string for values that need exact decimal precision. */
      minimum: number | string;
    }
  | {
      name: string;
      type: 'numeric-maximum';
      source?: 'finalState' | 'initialState';
      path: string;
      maximum: number | string;
    }
  | {
      name: string;
      type: 'numeric-equals';
      source?: 'finalState' | 'initialState';
      path: string;
      expected: number | string;
    }
  | {
      name: string;
      type: 'balance-conservation';
      path: string;
      deltaPerAcceptedOperation: number | string;
    }
  | {
      name: string;
      type: 'unique-values';
      source: 'acceptedResponses' | 'finalState';
      extractKey?: string;
      path?: string;
    }
  | {
      name: string;
      type: 'no-duplicate-logical-effect';
      path?: string;
      maximumEffects?: number;
    }
  | {
      name: string;
      type: 'state-transition';
      path: string;
      allowedFrom?: unknown[];
      allowedTo: unknown[];
    }
  | {
      name: string;
      type: 'idempotency-consistency';
      extractKey?: string;
    }
  | {
      name: string;
      type: 'json-assertion';
      source?: 'finalState' | 'initialState';
      assertion: AssertionRule;
    };

export interface ScenarioConfig {
  id: string;
  description?: string;
  concurrency: ConcurrencyControlConfig;
  setup?: SetupStepConfig[];
  initialState?: StateCheckConfig;
  operation: ConcurrentOperationConfig;
  reconcile?: ReconcileConfig;
  finalState?: StateCheckConfig;
  invariants: InvariantRuleConfig[];
  cleanup?: CleanupOperationConfig;
}

export interface QualityGateConfig {
  maxViolationTrials: number;
  maxServerErrors: number;
  failOnPreconditionFailure: boolean;
  failOnUnknownOutcomes: boolean;
  failOnIncompleteTrials: boolean;
}

export interface RacePolicyDocument {
  version: 1;
  target: TargetConfig;
  safety: SafetyConfig;
  auth: Record<string, AuthConfig>;
  scenario: ScenarioConfig;
  qualityGate: QualityGateConfig;
}

export type OperationClassification =
  | 'ACCEPTED'
  | 'EXPECTED_CONFLICT'
  | 'REJECTED'
  | 'SERVER_ERROR'
  | 'TIMEOUT'
  | 'TRANSPORT_ERROR'
  | 'MALFORMED_RESPONSE'
  | 'CANCELLED';

export type ReconciledOutcome = 'applied' | 'not_applied' | 'unresolved';

export interface OperationRecord {
  opId: string;
  workerIndex: number;
  iterationIndex: number;
  invokedAtMs: number;
  completedAtMs: number;
  latencyMs: number;
  idempotencyKey?: string;
  httpStatus: number | null;
  classification: OperationClassification;
  extracted: Record<string, unknown>;
  reconciledOutcome?: ReconciledOutcome;
  errorSummary?: string;
  /** True when the request was never released to the server (release barrier did not form). */
  notSent?: boolean;
}

export interface StateSnapshotRecord {
  executed: boolean;
  passed: boolean;
  status: number | null;
  bodySummary: string | null;
  extracted: Record<string, unknown>;
  errorMessage: string | null;
}

export interface InvariantCheckResult {
  name: string;
  type: InvariantRuleConfig['type'];
  passed: boolean;
  inconclusive?: boolean;
  expected: string;
  actual: string;
  message: string;
  /** Set when the rule passed only because there was nothing to check (e.g. zero accepted operations). */
  vacuous?: boolean;
}

export type TrialVerdict =
  'passed' | 'invariant_violated' | 'precondition_failed' | 'inconclusive' | 'error' | 'cancelled';

export interface TrialRecord {
  trialIndex: number;
  trialId: string;
  startedAtIso: string;
  durationMs: number;
  releaseMode: ReleaseMode;
  clientStartSkewMs: number;
  /**
   * Measured spread (max - min) of the moments the final request bytes were handed to the
   * kernel, worst iteration of the trial. null when nothing was released.
   */
  clientReleaseSpreadMs?: number | null;
  /** Whether the release barrier formed for every iteration of this trial. */
  barrierStatus?: 'formed' | 'not_formed' | 'disabled';
  barrierNote?: string;
  warnings?: string[];
  preconditionStatus: 'passed' | 'failed' | 'not_configured';
  initialState?: StateSnapshotRecord;
  operations: OperationRecord[];
  finalState?: StateSnapshotRecord;
  reconciliationSummary?: {
    unknownCount: number;
    resolvedCount: number;
    observedEffectCount: number | null;
  };
  invariantResults: InvariantCheckResult[];
  cleanupStatus: 'not_configured' | 'skipped' | 'passed' | 'failed';
  trialVerdict: TrialVerdict;
  verdictReason: string | null;
}

export interface LatencyDistribution {
  sampleCount: number;
  min: number | null;
  mean: number | null;
  p50: number | null;
  p90: number | null;
  p95: number | null;
  max: number | null;
  omittedPercentiles: Array<{ percentile: 'p90' | 'p95'; reason: string }>;
}

export interface QualityGateCheck {
  rule: string;
  passed: boolean;
  actual: number | boolean;
  threshold: number | boolean;
  message: string;
}

export interface QualityGateResult {
  configured: boolean;
  passed: boolean;
  checks: QualityGateCheck[];
}

export interface RaceReport {
  schemaVersion: string;
  generatedAtIso: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  target: {
    baseUrl: string;
    environment: AllowedEnvironment;
    writesEnabled: boolean;
  };
  scenario: {
    id: string;
    description?: string;
    configuredTrials: number;
    executedTrials: number;
    workers: number;
    iterationsPerWorker: number;
    releaseMode: ReleaseMode;
    totalHttpRequests: number;
    durationMs: number;
  };
  correctness: {
    totalOperations: number;
    completedOperations: number;
    acceptedOperations: number;
    expectedConflicts: number;
    rejectedOperations: number;
    serverErrors: number;
    malformedResponses: number;
    unknownOutcomes: number;
    cancelledOperations: number;
    duplicateEffects: number;
    invariantViolations: number;
    passedTrials: number;
    failedTrials: number;
    preconditionFailures: number;
    inconclusiveTrials: number;
    barrierNotFormedTrials?: number;
    notSentOperations?: number;
    successfulTrialRatePercent: number;
    reconciliationSuccessRatePercent: number | null;
  };
  timing: {
    meanStartSkewMs: number | null;
    maxStartSkewMs: number | null;
    meanReleaseSpreadMs?: number | null;
    maxReleaseSpreadMs?: number | null;
    operationLatencyMs: LatencyDistribution;
    note: string;
  };
  trials: TrialRecord[];
  warnings: string[];
  qualityGate: QualityGateResult;
}

export interface ComparisonReport {
  schemaVersion: string;
  generatedAtIso: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  baseline: {
    scenarioId: string;
    environment: AllowedEnvironment;
    trials: number;
    violationRatePercent: number;
    serverErrorRatePercent: number;
    p95LatencyMs: number | null;
    schemaVersion?: string;
  };
  current: {
    scenarioId: string;
    environment: AllowedEnvironment;
    trials: number;
    violationRatePercent: number;
    serverErrorRatePercent: number;
    p95LatencyMs: number | null;
    schemaVersion?: string;
  };
  deltas: {
    violationRateDeltaPercent: number;
    serverErrorRateDeltaPercent: number;
    p95LatencyDeltaMs: number | null;
  };
  warnings: string[];
  qualityGate: QualityGateResult;
}

export interface SuiteScenarioReportEntry {
  configPath: string;
  scenarioId: string;
  passed: boolean;
  durationMs: number;
  totalHttpRequests: number;
  report: RaceReport;
  /** Set when the scenario could not be executed (e.g. auth failure); report is then empty. */
  error?: string;
}

export interface SuiteRaceReport {
  schemaVersion: string;
  generatedAtIso: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  summary: {
    totalScenarios: number;
    passedScenarios: number;
    failedScenarios: number;
    totalTrialsExecuted: number;
    totalInvariantViolations: number;
    totalHttpRequests: number;
    totalDurationMs: number;
  };
  scenarios: SuiteScenarioReportEntry[];
  warnings?: string[];
  qualityGate: QualityGateResult;
}
