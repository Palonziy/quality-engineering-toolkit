export {
  DEFAULT_HISTORY_LIMIT,
  applyAndPersistHistory,
  loadHistoryFile,
  previewHistoryTrend,
  updateHistoryWithReport,
} from './analyzer/history.js';
export type {
  FlakeHistoryFile,
  FlakeHistoryTestRecord,
  HistoryUpdateResult,
  PersistHistoryOptions,
} from './analyzer/history.js';
export {
  MAX_PR_COMMENT_BODY_BYTES,
  PR_COMMENT_MARKER,
  extractPullRequestNumber,
  fitMarkdownToLimit,
  renderPullRequestCommentBody,
  upsertPullRequestComment,
} from './github/pr-comment.js';
export type {
  PrCommentBodyOptions,
  PrCommentParams,
  PrCommentResult,
} from './github/pr-comment.js';
export { applyPathPrefix, derivePathPrefix, normalizePathPrefix } from './analyzer/path-prefix.js';
export {
  TOOL_VERSION,
  analyzeNormalizedReport,
  analyzePlaywrightReport,
} from './analyzer/analyze.js';
export { compareAgainstBaseline } from './analyzer/baseline.js';
export { classifyTestCase } from './analyzer/classifier.js';
export { groupErrorsBySignature, normalizeErrorSignature } from './analyzer/error-grouping.js';
export { DEFAULT_SLOW_LIMIT, calculateMetrics, identifySlowestTests } from './analyzer/metrics.js';
export { evaluateQualityGate } from './analyzer/quality-gate.js';
export type { QualityGateContext } from './analyzer/quality-gate.js';
export { adaptPlaywrightReport } from './adapter/playwright-adapter.js';
export {
  MAX_SUITE_NESTING_DEPTH,
  validatePlaywrightJsonReport,
} from './adapter/playwright-schema.js';
export { AnalyzerError, CliUsageError, InputFileError, OutputFileError } from './domain/errors.js';
export {
  formatDescriptiveText,
  formatErrorSummary,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeText,
} from './domain/redaction.js';
export { REPORT_SCHEMA_VERSION } from './domain/types.js';
export type {
  AnalysisOptions,
  AnalysisReport,
  AnalyzedTestCase,
  AttemptStatus,
  BaselineComparison,
  ChronicFlakyTestTrend,
  ErrorGroupSummary,
  HistoryRunSummary,
  HistoryTrendSummary,
  LogicalTestOutcome,
  LogicalTestSubStatus,
  NormalizedAttempt,
  NormalizedReport,
  NormalizedTestCase,
  QualityGateCheck,
  QualityGateConfig,
  QualityGateResult,
  ReliabilityMetrics,
  SlowTestEntry,
  SourceLocation,
  TestAnnotationInfo,
} from './domain/types.js';
export { DEFAULT_CONFIG_FILENAMES, loadCliConfig } from './cli/config-loader.js';
export type { LoadedConfigResult, PwFlakeFileConfig } from './cli/config-loader.js';
export { EXIT_CODES } from './cli/exit-codes.js';
export type { ExitCode } from './cli/exit-codes.js';
export { runCli } from './cli/program.js';
export { decodeJsonBuffer, readJsonFromStdin, readJsonReportFile } from './input/file-reader.js';
export { validateOutputPath, writeOutputFile } from './input/file-writer.js';
export type { ProtectedPath, WriteOutputOptions } from './input/file-writer.js';
export { renderGithubAnnotations } from './reporters/github-annotations-reporter.js';
export type { GithubAnnotationsOptions } from './reporters/github-annotations-reporter.js';
export { renderHtmlReport, serializeReportForHtmlScript } from './reporters/html-reporter.js';
export { renderJsonReport } from './reporters/json-reporter.js';
export { renderMarkdownReport } from './reporters/markdown-reporter.js';
export { renderTerminalReport } from './reporters/terminal-reporter.js';
export { startLiveReportServer } from './server/live-server.js';
export type { LiveServerHandle, LiveServerOptions } from './server/live-server.js';
