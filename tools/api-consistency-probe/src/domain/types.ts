export const REPORT_SCHEMA_VERSION = '1.0.0';
export const TOOL_NAME = 'api-consistency-probe';
export const TOOL_VERSION = '0.1.0';

export type AllowedEnvironment =
  'local' | 'dev' | 'development' | 'test' | 'ci' | 'staging' | 'sandbox';

export type RedirectPolicy = 'never' | 'same-origin-allowlisted';
export type HttpVerb = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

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
  maxTotalRequests: number;
  maxResponseBytes: number;
  requestConcurrency: number;
  tls?: TlsConfig;
}

export interface TargetConfig {
  baseUrl: string;
  environment: AllowedEnvironment;
}

export interface WriteOperationConfig {
  enabled: boolean;
  method: HttpVerb;
  path: string;
  timeoutMs: number;
  auth?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: unknown;
  bodyFile?: string;
  expectedStatus: number[];
  extract?: Record<string, string>;
}

export interface SetupStepConfig {
  name?: string;
  method: HttpVerb;
  path: string;
  timeoutMs: number;
  auth?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: unknown;
  bodyFile?: string;
  expectedStatus: number[];
  extract?: Record<string, string>;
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

export interface ProbeAssertionRule {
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
  containsItem?: {
    path?: string;
    equals?: unknown;
    fields?: Record<string, unknown>;
  };
  everyItem?: {
    path: string;
    equals: unknown;
  };
  timestampGte?: string;
  monotonicIncrease?: 'integer' | 'isoTimestamp' | 'semver';
  etagChanged?: boolean;
}

export interface ProbeConsistencyConfig {
  maxStalenessMs: number;
  pollIntervalMs: number;
  backoffFactor: number;
  maxPollIntervalMs?: number;
  requestTimeoutMs: number;
  overallTimeoutMs: number;
  initialDelayMs: number;
  transientStatuses: number[];
  stopOn5xx: boolean;
  stopOnRequestTimeout: boolean;
  allowHtml: boolean;
  honorRetryAfter: boolean;
  useConditionalEtag?: boolean;
  stabilityWindowChecks: number;
  stabilityCheckIntervalMs: number;
}

export interface ReadProbeConfig {
  name: string;
  method: HttpVerb;
  path: string;
  body?: unknown;
  readOnly?: boolean;
  auth?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  dependsOn?: string[];
  expectAbsent?: boolean;
  expectedStatus: number[];
  extract?: Record<string, string>;
  consistency: ProbeConsistencyConfig;
  assertions: ProbeAssertionRule[];
  terminalConditions?: ProbeAssertionRule[];
}

export interface ScenarioConfig {
  id: string;
  samples: number;
  sampleDelayMs: number;
  sampleConcurrency: number;
  setup?: SetupStepConfig[];
  write?: WriteOperationConfig;
  probes: ReadProbeConfig[];
  cleanup?: CleanupOperationConfig;
}

export interface QualityGateConfig {
  maxTimeoutRatePercent?: number;
  maxSloBreachRatePercent?: number;
  maxP95MsByProbe?: Record<string, number>;
  failOnWriteErrors: boolean;
  failOnMonotonicityRegression: boolean;
  failOnTerminalErrors: boolean;
}

export interface ConsistencyPolicyDocument {
  version: 1;
  target: TargetConfig;
  safety: SafetyConfig;
  auth: Record<string, AuthConfig>;
  scenario: ScenarioConfig;
  qualityGate: QualityGateConfig;
}

export type ProbeOutcome =
  | 'converged_within_slo'
  | 'converged_slo_breached'
  | 'timed_out'
  | 'terminal_error'
  | 'version_regressed'
  | 'skipped_write_failed'
  | 'skipped_dependency_failed';

export type ObservationClassification =
  | 'CONVERGED'
  | 'TRANSIENT_STALE_DATA'
  | 'TRANSIENT_STATUS'
  | 'TRANSIENT_REQ_TIMEOUT'
  | 'TERMINAL_AUTH_ERROR'
  | 'TERMINAL_NOT_FOUND'
  | 'TERMINAL_SERVER_ERROR'
  | 'TERMINAL_RATE_LIMITED'
  | 'TERMINAL_CONDITION_MATCHED'
  | 'TERMINAL_SOFT_200_HTML'
  | 'TERMINAL_MALFORMED_BODY'
  | 'TERMINAL_SAFETY_BLOCKED'
  | 'TERMINAL_REDIRECT_BLOCKED'
  | 'TERMINAL_NETWORK_ERROR'
  | 'VERSION_REGRESSION';

export interface ProbeObservationSummary {
  attempt: number;
  elapsedMs: number;
  status: number | null;
  classification: ObservationClassification;
  etag: string | null;
  lastModified: string | null;
  detail: string;
}

export interface ExecutedProbeResult {
  probeName: string;
  outcome: ProbeOutcome;
  sloMet: boolean | null;
  convergenceMs: number | null;
  attempts: number;
  transientCount: number;
  pollStartedOffsetMs: number;
  lastObservedStatus: number | null;
  lastStaleSummary: string | null;
  failureReason: string | null;
  monotonicityEvent: string | null;
  milestones: ProbeObservationSummary[];
}

export interface ExecutedWriteResult {
  executed: boolean;
  outcome:
    'success' | 'skipped_readonly' | 'failed_status' | 'failed_extract' | 'timeout' | 'error';
  status: number | null;
  durationMs: number | null;
  extractedKeys: string[];
  errorMessage: string | null;
}

export interface ExecutedSampleResult {
  sampleIndex: number;
  sampleId: string;
  startedAtIso: string;
  write: ExecutedWriteResult;
  probes: Record<string, ExecutedProbeResult>;
  cleanupStatus: 'not_configured' | 'skipped' | 'passed' | 'failed';
}

export interface LatencyDistribution {
  sampleCount: number;
  min: number | null;
  mean: number | null;
  p50: number | null;
  p90: number | null;
  p95: number | null;
  p99: number | null;
  max: number | null;
  omittedPercentiles: Array<{ percentile: 'p90' | 'p95' | 'p99'; reason: string }>;
}

export interface CacheDiagnosticsSummary {
  cacheHitCount: number;
  cacheMissCount: number;
  conditional304Count: number;
  maxObservedAgeSec: number | null;
  distinctEtagsCount: number;
  headerSignals: Record<string, number>;
}

export interface ProbeMetricsSummary {
  probeName: string;
  consistencyConfig: {
    maxStalenessMs: number;
    overallTimeoutMs: number;
    pollIntervalMs: number;
    transientStatuses: number[];
    stabilityWindowChecks: number;
  };
  counts: {
    scheduled: number;
    executed: number;
    converged: number;
    withinSlo: number;
    sloBreached: number;
    timedOut: number;
    terminalErrors: number;
    versionRegressions: number;
    skipped: number;
  };
  rates: {
    convergenceSuccessRatePercent: number;
    sloComplianceRatePercent: number;
    sloBreachRatePercent: number;
    timeoutRatePercent: number;
  };
  latencyMs: LatencyDistribution;
  attempts: {
    min: number | null;
    mean: number | null;
    max: number | null;
    total: number;
  };
  cacheTelemetry?: CacheDiagnosticsSummary;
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

export interface ConsistencyReport {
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
    configuredSamples: number;
    executedSamples: number;
    completedSamples: number;
    failedWrites: number;
    incompleteSamples: number;
    totalHttpRequests: number;
    durationMs: number;
  };
  probes: Record<string, ProbeMetricsSummary>;
  samples: ExecutedSampleResult[];
  warnings: string[];
  qualityGate: QualityGateResult;
}

export interface ProbeComparisonDelta {
  probeName: string;
  status: 'matched' | 'only_in_baseline' | 'only_in_current';
  baselineP50Ms: number | null;
  currentP50Ms: number | null;
  deltaP50Ms: number | null;
  deltaP50Percent: number | null;
  baselineP95Ms: number | null;
  currentP95Ms: number | null;
  deltaP95Ms: number | null;
  deltaP95Percent: number | null;
  baselineTimeoutRatePercent: number | null;
  currentTimeoutRatePercent: number | null;
  deltaTimeoutRatePercent: number | null;
  baselineSloBreachRatePercent: number | null;
  currentSloBreachRatePercent: number | null;
  deltaSloBreachRatePercent: number | null;
  baselineConvergedCount: number | null;
  currentConvergedCount: number | null;
  sloChanged: boolean;
  regressed: boolean;
  regressionReasons: string[];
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
    samples: number;
    generatedAtIso: string;
  };
  current: {
    scenarioId: string;
    environment: AllowedEnvironment;
    samples: number;
    generatedAtIso: string;
  };
  probeDeltas: ProbeComparisonDelta[];
  warnings: string[];
  qualityGate: QualityGateResult;
}

export interface SuiteScenarioReportEntry {
  configPath: string;
  scenarioId: string;
  passed: boolean;
  durationMs: number;
  totalHttpRequests: number;
  report: ConsistencyReport;
}

export interface SuiteConsistencyReport {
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
    totalSamplesExecuted: number;
    totalHttpRequests: number;
    totalDurationMs: number;
  };
  scenarios: SuiteScenarioReportEntry[];
  qualityGate: QualityGateResult;
}
