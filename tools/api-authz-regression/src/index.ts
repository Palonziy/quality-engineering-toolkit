export {
  buildSafeReproductionHint,
  resolveAllActorAuthMaterial,
  resolveAllActorSecrets,
} from './auth/auth-provider.js';
export type { ResolvedActorMaterial } from './auth/auth-provider.js';
export { loadCliConfig, DEFAULT_CONFIG_FILENAMES } from './cli/config-loader.js';
export type { AuthzCheckConfig, LoadedCliConfig } from './cli/config-loader.js';
export { EXIT_CODES } from './cli/exit-codes.js';
export type { ExitCode } from './cli/exit-codes.js';
export { runCli } from './cli/program.js';
export {
  collectEnvRefsFromString,
  requireEnvVarValue,
  resolveEnvPlaceholders,
} from './config/env-resolver.js';
export { loadPolicyFile, parsePolicyContent } from './config/policy-loader.js';
export type { LoadedPolicyResult } from './config/policy-loader.js';
export { AuthzError, CliUsageError, InputFileError, OutputFileError } from './domain/errors.js';
export { REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION } from './domain/types.js';
export type {
  ActorAuthConfig,
  ActorDefinition,
  AllowedEnvironment,
  AuthorizationCategory,
  AuthzMetrics,
  AuthzPolicyDocument,
  AuthzRegressionReport,
  ConflictStrategy,
  ExecutedTestResult,
  ExpectedDecision,
  FailureType,
  HttpVerb,
  LifecycleStep,
  OpenApiOperationIndex,
  OpenApiOperationInfo,
  PolicyAction,
  PolicyAssertions,
  PolicyRuleDefinition,
  QualityGateCheck,
  QualityGateConfig,
  QualityGateResult,
  RedirectPolicy,
  ResolvedTestCase,
  ResourceDefinition,
  SafetyConfig,
  TlsConfig,
  UncoveredOperationEntry,
} from './domain/types.js';
export {
  DEFAULT_OPENAPI_MAX_BYTES,
  DEFAULT_POLICY_MAX_BYTES,
  readBoundedTextFile,
} from './input/file-reader.js';
export { validateOutputPath, writeOutputFile } from './input/file-writer.js';
export {
  inferAuthorizationCategory,
  mapCategoryToOwasp,
  mapFailureTypeForUnexpectedAccess,
} from './matrix/classifier.js';
export { buildAuthorizationMatrix } from './matrix/matrix-builder.js';
export type { MatrixBuildResult } from './matrix/matrix-builder.js';
export { resolveRolesAndActors } from './matrix/role-resolver.js';
export type { ResolvedRolesState } from './matrix/role-resolver.js';
export { computeOpenApiCoverage } from './openapi/coverage.js';
export type { OpenApiCoverageSummary } from './openapi/coverage.js';
export { loadOpenApiFile, parseOpenApiContent } from './openapi/openapi-loader.js';
export { generateStarterPolicyYaml } from './openapi/policy-generator.js';
export type { PolicyGeneratorOptions } from './openapi/policy-generator.js';
export {
  extractPullRequestNumber,
  renderGithubAnnotations,
  STICKY_COMMENT_MARKER,
  upsertPullRequestComment,
} from './reporters/github-reporter.js';
export { renderHtmlReport } from './reporters/html-reporter.js';
export { renderJsonReport } from './reporters/json-reporter.js';
export { renderMarkdownReport, renderPlanMarkdown } from './reporters/markdown-reporter.js';
export { renderPlanTerminal, renderTerminalReport } from './reporters/terminal-reporter.js';
export { evaluateResponseAssertions } from './runner/assertions.js';
export type { HttpResponseCapture } from './runner/assertions.js';
export { dispatchPinnedHttpRequest, loadTlsRequestOptions } from './runner/http-client.js';
export type { RawHttpResponse, TlsRequestOptions } from './runner/http-client.js';
export { executeAuthorizationSuite } from './runner/http-executor.js';
export { RateLimiter } from './runner/rate-limiter.js';
export { buildAuthzReport, evaluateQualityGate } from './runner/report-builder.js';
export {
  formatSafeErrorSummary,
  looksLikeLiteralSecret,
  maskSecretValues,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeText,
} from './security/redaction.js';
export {
  assertTargetSafetyPreFlight,
  isCloudMetadataIp,
  isHostAllowlisted,
  isLoopbackAddress,
  isPrivateOrLinkLocalIp,
  verifyTargetAddressPreConnect,
} from './security/safety-guards.js';
