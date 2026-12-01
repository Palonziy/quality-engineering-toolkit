export const REPORT_SCHEMA_VERSION = '1.1.0';

export type LogicalTestOutcome =
  'passed' | 'flaky' | 'failed' | 'expected_failure' | 'skipped' | 'interrupted' | 'inconclusive';

export type LogicalTestSubStatus =
  | 'first_attempt_passed'
  | 'passed_after_retry'
  | 'expected_failure_matched'
  | 'persistent_failure'
  | 'unexpected_pass'
  | 'explicit_skip'
  | 'cascade_skip'
  | 'execution_interrupted'
  | 'not_executed'
  | 'incomplete_or_unknown';

export type AttemptStatus =
  'passed' | 'failed' | 'timedOut' | 'skipped' | 'interrupted' | 'unknown';

export interface SourceLocation {
  file: string;
  line: number;
  column: number;
}

export interface TestAnnotationInfo {
  type: string;
  description?: string;
}

export interface NormalizedAttempt {
  attemptNumber: number;
  retry: number;
  status: AttemptStatus;
  rawStatus?: string;
  durationMs: number;
  startTime?: string;
  workerIndex?: number;
  errorSummary?: string;
  errorLocation?: SourceLocation;
}

export interface NormalizedTestCase {
  testKey: string;
  specId: string;
  title: string;
  fullTitle: string;
  suitePath: string[];
  file: string;
  line: number;
  column: number;
  projectId: string;
  projectName: string;
  repeatIndex: number;
  tags: string[];
  expectedStatus: string;
  reportedStatus?: string;
  attempts: NormalizedAttempt[];
  annotations: TestAnnotationInfo[];
}

export interface NormalizedReport {
  startTime: string | null;
  reportDurationMs: number | null;
  projects: string[];
  globalErrorSummaries: string[];
  tests: NormalizedTestCase[];
  adapterWarnings: string[];
}

export interface AnalyzedTestCase {
  testKey: string;
  specId: string;
  title: string;
  fullTitle: string;
  suitePath: string[];
  file: string;
  line: number;
  column: number;
  projectId: string;
  projectName: string;
  repeatIndex: number;
  tags: string[];
  annotations: TestAnnotationInfo[];
  expectedStatus: string;
  reportedStatus?: string;
  outcome: LogicalTestOutcome;
  subStatus: LogicalTestSubStatus;
  classificationBasis: 'attempts' | 'native_fallback' | 'inconclusive';
  diagnosticNote?: string;
  attemptCount: number;
  recordedResultCount: number;
  retryCount: number;
  totalDurationMs: number;
  averageAttemptDurationMs: number;
  firstAttemptDurationMs: number | null;
  attempts: NormalizedAttempt[];
  primaryErrorSummary?: string;
}

export interface SlowTestEntry {
  testKey: string;
  title: string;
  fullTitle: string;
  file: string;
  line: number;
  projectName: string;
  outcome: LogicalTestOutcome;
  attemptCount: number;
  totalDurationMs: number;
  averageAttemptDurationMs: number;
  exceedsSlowThreshold: boolean;
}

export interface ErrorGroupSummary {
  signature: string;
  sampleMessage: string;
  count: number;
  flakyCount: number;
  failedCount: number;
  projects: string[];
  testKeys: string[];
}

export interface BaselineComparison {
  baselineSource: string;
  newFlakyCount: number;
  knownFlakyCount: number;
  resolvedFlakyCount: number;
  newFailedCount: number;
  newFlakyTestKeys: string[];
  knownFlakyTestKeys: string[];
  resolvedFlakyTestKeys: string[];
  newFailedTestKeys: string[];
}

export interface ChronicFlakyTestTrend {
  fingerprint: string;
  fullTitle: string;
  file: string;
  projectName: string;
  runs: number;
  flakyRuns: number;
  failedRuns: number;
  flakyRateAcrossRunsPercent: number;
  lastOutcome: LogicalTestOutcome;
}

export interface HistoryRunSummary {
  recordedAt: string;
  flakyRatePercent: number;
  failureRatePercent: number;
  executedLogicalTests: number;
  flakyTests: number;
  failedTests: number;
  wastedRetryDurationMs: number;
}

export interface HistoryTrendSummary {
  historySource: string;
  totalRunsRecorded: number;
  topChronicFlakyTests: ChronicFlakyTestTrend[];
  recentRuns: HistoryRunSummary[];
}

export interface ReliabilityMetrics {
  totalLogicalTests: number;
  executedLogicalTests: number;
  passedTests: number;
  flakyTests: number;
  failedTests: number;
  expectedFailureTests: number;
  skippedTests: number;
  interruptedTests: number;
  inconclusiveTests: number;
  totalAttempts: number;
  totalRetries: number;
  flakyRatePercent: number;
  failureRatePercent: number;
  passRatePercent: number;
  totalDurationMs: number;
  executedDurationMs: number;
  wastedRetryDurationMs: number;
  averageTestDurationMs: number;
  reportDurationMs: number | null;
}

export interface QualityGateConfig {
  maxFlakyRate?: number;
  maxFlakyCount?: number;
  maxNewFlakyCount?: number;
  maxNewFlakyRate?: number;
  maxFailureRate?: number;
  maxFailedCount?: number;
  failOnInterrupted?: boolean;
  failOnInconclusive?: boolean;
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
  slowLimit?: number;
  slowThresholdMs?: number;
  redact?: boolean;
  qualityGate?: QualityGateConfig;
  toolVersion?: string;
  inputFileName?: string;
  projectFilter?: string[];
  tagFilter?: string[];
  baselineData?: unknown;
  baselineSource?: string;
}

export interface AnalysisReport {
  schemaVersion: string;
  tool: {
    name: 'playwright-flake-analyzer';
    version: string;
  };
  input: {
    fileName: string;
    startTime: string | null;
    playwrightProjects: string[];
    globalErrorCount: number;
    globalErrors: string[];
    redactionApplied: boolean;
    filtersApplied: {
      projects: string[];
      tags: string[];
    };
  };
  metrics: ReliabilityMetrics;
  flakyTests: AnalyzedTestCase[];
  failedTests: AnalyzedTestCase[];
  interruptedTests: AnalyzedTestCase[];
  inconclusiveTests: AnalyzedTestCase[];
  slowestTests: SlowTestEntry[];
  errorGroups: ErrorGroupSummary[];
  baseline?: BaselineComparison;
  history?: HistoryTrendSummary;
  tests: AnalyzedTestCase[];
  warnings: string[];
  qualityGate: QualityGateResult;
}
