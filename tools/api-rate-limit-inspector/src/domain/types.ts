export const REPORT_SCHEMA_VERSION = '1.0.0';
export const TOOL_NAME = 'api-rate-limit-inspector';
export const TOOL_VERSION = '0.1.0';

export type ReportAdapterId = 'newman-json' | 'postman-cli-json' | 'har-json' | 'bruno-json';
export type AdapterSelection = 'auto' | ReportAdapterId;

export type ProviderProfileId = 'auto' | 'github' | 'openai' | 'cloudflare' | 'shopify' | 'custom';

export type DiagnosticConfidence =
  | 'confirmed_observation'
  | 'strong_supporting_evidence'
  | 'possible_interpretation'
  | 'insufficient_evidence';

export type RecommendationBasis = 'evidence_based' | 'empirical' | 'insufficient_evidence';

export type TimingPrecision = 'run_bounded_only' | 'per_request_timestamps' | 'unavailable';

export type ExecutionOutcomeClass =
  | 'rate_limited_429'
  | 'auth_or_forbidden_403'
  | 'service_unavailable_503'
  | 'request_timeout_408'
  | 'client_error_4xx'
  | 'server_error_5xx'
  | 'success_2xx_3xx'
  | 'transport_error'
  | 'incomplete_record';

export interface CustomHeaderRule {
  header: string;
  role: 'limit' | 'remaining' | 'reset' | 'policy' | 'retry_after';
  resetUnit?: 'seconds' | 'ms' | 'epoch_seconds' | 'epoch_ms' | 'duration_string';
}

export interface RateLimitScopeRule {
  name: string;
  hostPattern?: string;
  method?: string;
  pathPattern?: string;
  bucketName: string;
  identityLabel?: string;
}

export interface ParsedRetryAfter {
  present: boolean;
  valid: boolean;
  raw?: string;
  kind?: 'delta_seconds' | 'delta_seconds_float' | 'http_date';
  waitSeconds: number | null;
  targetEpochMs?: number | null;
  pastHttpDate?: boolean;
  unreasonableWait?: boolean;
  warning?: string;
}

export interface ParsedRateLimitMetadata {
  family: 'ietf_structured' | 'ietf_legacy' | 'x_ratelimit' | 'provider_specific' | 'custom';
  providerHint?: Exclude<ProviderProfileId, 'auto'>;
  limit?: number;
  remaining?: number;
  used?: number;
  resetRaw?: string;
  resetKind?: 'delta_seconds' | 'epoch_seconds' | 'epoch_ms' | 'duration_string';
  resetSecondsEstimate?: number | null;
  resetReference?: 'response_date' | 'request_timestamp' | 'run_boundary' | 'none';
  windowSeconds?: number;
  policyName?: string;
  resource?: string;
  sourceHeaders: Record<string, string>;
}

export interface RateLimitQuotaSummaryEntry {
  family: ParsedRateLimitMetadata['family'];
  providerHint?: Exclude<ProviderProfileId, 'auto'>;
  resource?: string;
  policyName?: string;
  observationCount: number;
  exhaustedCount: number;
  minLimit?: number;
  maxLimit?: number;
  minRemaining?: number;
  windowSeconds?: number;
  maxResetSecondsEstimate?: number;
  sampleHeaders: Record<string, string>;
}

export interface NormalizedExecution {
  /** Dense 0-based position among the executions that were accepted by the adapter. */
  executionIndex: number;
  /** 0-based position of the entry in the source report array (may have gaps). */
  sourceIndex?: number;
  iteration: number;
  cursorPosition: number | null;
  itemId: string;
  reportedMissingItemId: boolean;
  requestName: string;
  folderPath: string[];
  folderLabel: string;
  method: string;
  host: string;
  unresolvedHostVariable: boolean;
  rawPathForAttribution: boolean;
  normalizedPath: string;
  queryParamNames: string[];
  endpointKey: string;
  statusCode: number | null;
  statusText?: string;
  responseTimeMs: number | null;
  timestampMs: number | null;
  headersPresent: boolean;
  normalizedHeaders: Record<string, string[]>;
  transportError?: string;
  failedAssertionCount: number;
}

export interface NormalizedExecutionReport {
  adapter: ReportAdapterId;
  collectionName: string | null;
  collectionId: string | null;
  environmentName: string | null;
  startedAtMs: number | null;
  completedAtMs: number | null;
  runDurationMs: number | null;
  reportedDelayRequestMs: number | null;
  hasFatalRunError: boolean;
  fatalRunError?: string;
  timingPrecision: TimingPrecision;
  incompleteRecordCount: number;
  adapterWarnings: string[];
  executions: NormalizedExecution[];
}

export interface AnalyzedExecution {
  executionIndex: number;
  iteration: number;
  itemId: string;
  requestName: string;
  folderPath: string[];
  folderLabel: string;
  method: string;
  host: string;
  normalizedPath: string;
  endpointKey: string;
  bucketKey: string;
  statusCode: number | null;
  responseTimeMs: number | null;
  timestampMs: number | null;
  outcomeClass: ExecutionOutcomeClass;
  suspectedThrottleNon429: boolean;
  rateLimitEvidenceConfidence: DiagnosticConfidence;
  retryAfter: ParsedRetryAfter;
  rateLimitMetadata: ParsedRateLimitMetadata[];
  headerConflict: boolean;
  conflictDetail?: string;
  transportError?: string;
}

export interface LatencyDistribution {
  timedCount: number;
  minMs: number | null;
  avgMs: number | null;
  p95Ms: number | null;
  maxMs: number | null;
}

export interface RateLimitTriggerInfo {
  executionIndex: number;
  iteration: number;
  itemId: string;
  requestName: string;
  folderLabel: string;
  host: string;
  endpointKey: string;
  requestsBeforeTrigger: number;
  retryAfterWaitSeconds: number | null;
}

export interface RateLimitIncidentCluster {
  incidentNumber: number;
  startIndex: number;
  endIndex: number;
  streakLength: number;
  iterationRange: string;
  hosts: string[];
  endpoints: string[];
  validRetryAfterSeconds: number[];
}

export interface HostBreakdownEntry {
  host: string;
  totalExecutions: number;
  executionsWithResponse: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
  retryAfterCount: number;
  metadataHeaderCount: number;
  distinctAffectedEndpoints: number;
  firstTriggerIndex: number | null;
}

export interface EndpointBreakdownEntry {
  endpointKey: string;
  bucketKey: string;
  method: string;
  host: string;
  normalizedPath: string;
  sampleFolder: string;
  totalExecutions: number;
  executionsWithResponse: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
  retryAfterValuesSeconds: number[];
  firstTriggerIndex: number | null;
  avgLatencyMs: number | null;
}

export interface FolderBreakdownEntry {
  folderLabel: string;
  totalExecutions: number;
  executionsWithResponse: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
  shareOfAll429Percent: number;
}

export interface IterationBreakdownEntry {
  iteration: number;
  displayIteration: number;
  totalExecutions: number;
  executionsWithResponse: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
}

export interface RetryAfterSummary {
  presentCount: number;
  validCount: number;
  invalidCount: number;
  pastHttpDateCount: number;
  coverageOn429Percent: number;
  minSeconds: number | null;
  medianSeconds: number | null;
  maxSeconds: number | null;
  distinctWaitSeconds: number[];
}

export interface DiagnosticFinding {
  category:
    | 'rate_limit_occurrence'
    | 'scope_concentration'
    | 'header_telemetry'
    | 'suspected_non_429'
    | 'timing_and_burst'
    | 'missing_evidence';
  confidence: DiagnosticConfidence;
  message: string;
}

export interface DiagnosticRecommendation {
  basis: RecommendationBasis;
  confidence: DiagnosticConfidence;
  summary: string;
  suggestedCommands: string[];
}

export interface ReliabilityMetrics {
  totalExecutions: number;
  executionsWithResponse: number;
  transportErrorCount: number;
  incompleteRecordCount: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
  forbidden403Count: number;
  serviceUnavailable503Count: number;
  timeout408Count: number;
  other4xxCount: number;
  other5xxCount: number;
  successCount: number;
  affectedEndpointCount: number;
  affectedFolderCount: number;
  affectedHostCount: number;
  firstRateLimitIndex: number | null;
  runDurationMs: number | null;
  timedExecutionCount: number;
  timingCoveragePercent: number;
  headerConflictCount: number;
  retryAfterCoveragePercent: number;
}

export interface QualityGateConfig {
  max429Count?: number;
  max429Rate?: number;
  failOnSuspectedThrottle?: boolean;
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

export interface AnalysisOptions {
  adapter?: AdapterSelection;
  provider?: ProviderProfileId;
  redact?: boolean;
  customHeaderRules?: CustomHeaderRule[];
  scopeRules?: RateLimitScopeRule[];
  qualityGate?: QualityGateConfig;
  inputFileName?: string;
}

export interface RateLimitAnalysisReport {
  schemaVersion: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  input: {
    fileName: string;
    adapter: ReportAdapterId;
    collectionName: string | null;
    environmentName: string | null;
    startedAtIso: string | null;
    completedAtIso: string | null;
    headersOmittedSuspected: boolean;
    timingPrecision: TimingPrecision;
    redactionApplied: boolean;
    providerProfile: ProviderProfileId;
  };
  metrics: ReliabilityMetrics;
  statusDistribution: Record<ExecutionOutcomeClass, number>;
  firstRateLimitTrigger: RateLimitTriggerInfo | null;
  incidents: RateLimitIncidentCluster[];
  affectedHosts: HostBreakdownEntry[];
  affectedEndpoints: EndpointBreakdownEntry[];
  affectedFolders: FolderBreakdownEntry[];
  iterationBreakdown: IterationBreakdownEntry[];
  retryAfterSummary: RetryAfterSummary;
  quotaTelemetry: RateLimitQuotaSummaryEntry[];
  latencySummary: {
    allResponses: LatencyDistribution;
    rateLimited429: LatencyDistribution;
  };
  findings: DiagnosticFinding[];
  recommendations: DiagnosticRecommendation[];
  warnings: string[];
  qualityGate: QualityGateResult;
}

export interface PacingProfileInput {
  label: string;
  fileName: string;
  delayRequestMs?: number | null;
  concurrency?: number | null;
  environmentName?: string | null;
  identityLabel?: string | null;
  runnerType?: 'newman' | 'postman-cli' | 'bruno' | 'har' | 'unknown';
  rawData: unknown;
}

export interface ComparisonProfileSummary {
  profileIndex: number;
  label: string;
  fileName: string;
  adapter: ReportAdapterId;
  collectionName: string | null;
  environmentName: string | null;
  identityLabel: string | null;
  runnerType: 'newman' | 'postman-cli' | 'bruno' | 'har' | 'unknown';
  delayRequestMs: number | null;
  concurrency: number | null;
  totalExecutions: number;
  executionsWithResponse: number;
  transportErrorCount: number;
  rateLimitedCount: number;
  rateLimitedPercent: number;
  suspectedThrottleCount: number;
  runDurationMs: number | null;
  incompleteOrAborted: boolean;
  delta429FromBaseline: number | null;
  deltaDurationMsFromBaseline: number | null;
}

export interface PacingComparisonReport {
  schemaVersion: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  comparable: boolean;
  comparabilityWarnings: string[];
  profiles: ComparisonProfileSummary[];
  findings: DiagnosticFinding[];
  recommendations: DiagnosticRecommendation[];
}
