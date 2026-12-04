export { collectAuthEnvVars, resolveAllAuthMaterial } from './auth/auth-provider.js';
export type { ResolvedAuthMaterial } from './auth/auth-provider.js';
export { loadCliRcConfig, DEFAULT_CONFIG_FILENAMES } from './cli/config-loader.js';
export type { ConsistencyCliRcConfig, LoadedCliRc } from './cli/config-loader.js';
export { EXIT_CODES } from './cli/exit-codes.js';
export type { ExitCode } from './cli/exit-codes.js';
export { runCli } from './cli/program.js';
export {
  compareConsistencyReports,
  loadConsistencyReportFile,
} from './compare/baseline-comparator.js';
export type { CompareThresholds } from './compare/baseline-comparator.js';
export {
  collectEnvRefsFromString,
  requireEnvVarValue,
  resolveEnvPlaceholders,
} from './config/env-resolver.js';
export { generatePolicyYamlFromOpenApi } from './config/openapi-generator.js';
export type { OpenApiGenerationOptions } from './config/openapi-generator.js';
export {
  loadConsistencyPolicyFile,
  parseConsistencyPolicyContent,
} from './config/policy-loader.js';
export type { LoadedPolicyResult } from './config/policy-loader.js';
export {
  BUILTIN_TEMPLATE_VARS,
  createSampleTemplateContext,
  interpolateTemplateString,
  interpolateTemplateValue,
} from './config/template-vars.js';
export { CliUsageError, InputFileError, OutputFileError, ProbeError } from './domain/errors.js';
export { REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION } from './domain/types.js';
export type {
  AllowedEnvironment,
  AuthConfig,
  CacheDiagnosticsSummary,
  CleanupOperationConfig,
  ComparisonReport,
  ConsistencyPolicyDocument,
  ConsistencyReport,
  ExecutedProbeResult,
  ExecutedSampleResult,
  ExecutedWriteResult,
  HttpVerb,
  LatencyDistribution,
  ObservationClassification,
  ProbeAssertionRule,
  ProbeComparisonDelta,
  ProbeConsistencyConfig,
  ProbeMetricsSummary,
  ProbeObservationSummary,
  ProbeOutcome,
  QualityGateCheck,
  QualityGateConfig,
  QualityGateResult,
  ReadProbeConfig,
  RedirectPolicy,
  SafetyConfig,
  ScenarioConfig,
  SetupStepConfig,
  SuiteConsistencyReport,
  SuiteScenarioReportEntry,
  TargetConfig,
  TlsConfig,
  WriteOperationConfig,
} from './domain/types.js';
export {
  DEFAULT_BASELINE_MAX_BYTES,
  DEFAULT_BODY_MAX_BYTES,
  DEFAULT_CONFIG_MAX_BYTES,
  readBoundedTextFile,
} from './input/file-reader.js';
export { validateOutputPath, writeOutputFile } from './input/file-writer.js';
export { buildLatencyDistribution, computeQuantileR7, round2 } from './metrics/percentile.js';
export { buildConsistencyReport, evaluateRunQualityGate } from './metrics/stats-aggregator.js';
export {
  extractPullRequestNumber,
  renderGithubAnnotations,
  STICKY_COMMENT_MARKER,
  upsertPullRequestComment,
} from './reporters/github-reporter.js';
export { renderConsistencyHtmlReport, renderSuiteHtmlReport } from './reporters/html-reporter.js';
export {
  renderComparisonJsonReport,
  renderConsistencyJsonReport,
  renderSuiteJsonReport,
} from './reporters/json-reporter.js';
export {
  renderComparisonMarkdownReport,
  renderConsistencyMarkdownReport,
  renderSuiteMarkdownReport,
} from './reporters/markdown-reporter.js';
export {
  renderComparisonTerminalReport,
  renderConsistencyTerminalReport,
  renderSuiteTerminalReport,
} from './reporters/terminal-reporter.js';
export {
  evaluateProbeAssertionRules,
  extractJsonPathValues,
  extractSelectorValue,
} from './runner/assertions.js';
export { classifyProbeResponse } from './runner/classifier.js';
export { dispatchPinnedHttpRequest, loadTlsRequestOptions } from './runner/http-client.js';
export { checkMonotonicityRules, createMonotonicityState } from './runner/monotonicity.js';
export { executeReadProbeWithDeadline } from './runner/probe-poller.js';
export { executeConsistencySuite } from './runner/sample-executor.js';
export { resolveSuiteConfigPaths, runConsistencySuiteFiles } from './runner/suite-runner.js';
export {
  buildUrlWithParams,
  executeSetupSteps,
  executeWriteTrigger,
} from './runner/write-executor.js';
export {
  formatSafeSummary,
  looksLikeLiteralSecret,
  maskSecretValues,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeText,
} from './security/redaction.js';
export {
  assertPolicySafetyPreFlight,
  assertUrlSafetyPreFlight,
  estimateWorstCaseRequests,
  isCloudMetadataIp,
  isHostAllowlisted,
  isLoopbackAddress,
  isPrivateOrLinkLocalIp,
  verifyTargetAddressPreConnect,
} from './security/safety-guards.js';
