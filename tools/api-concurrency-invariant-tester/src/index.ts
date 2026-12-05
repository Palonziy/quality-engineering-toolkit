export { EXIT_CODES, type ExitCode } from './cli/exit-codes.js';
export { runCli, type CliIo } from './cli/program.js';
export { compareRaceReports } from './compare/baseline-comparator.js';
export { generateRacePolicyYamlFromOpenApi } from './config/openapi-generator.js';
export {
  loadRacePolicyFile,
  parseRacePolicyContent,
  type LoadedPolicyResult,
} from './config/policy-loader.js';
export * from './domain/errors.js';
export * from './domain/types.js';
export { computeLatencyDistribution } from './metrics/percentile.js';
export { buildRaceReport, evaluateQualityGate } from './metrics/stats-aggregator.js';
export {
  formatRaceGitHubAnnotations,
  formatSuiteGitHubAnnotations,
} from './reporters/github-reporter.js';
export { formatRaceHtmlReport } from './reporters/html-reporter.js';
export {
  formatComparisonJsonReport,
  formatRaceJsonReport,
  formatSuiteJsonReport,
} from './reporters/json-reporter.js';
export {
  formatComparisonMarkdownReport,
  formatRaceMarkdownReport,
  formatSuiteMarkdownReport,
} from './reporters/markdown-reporter.js';
export {
  formatComparisonTerminalReport,
  formatRaceTerminalReport,
  formatSuiteTerminalReport,
} from './reporters/terminal-reporter.js';
export { executeRacePolicySuite } from './scheduler/suite-runner.js';
export { executeRaceSuite, type RunRaceOptions } from './scheduler/trial-runner.js';
export {
  assertPolicySafetyPreFlight,
  assertUrlSafetyPreFlight,
  isHostAllowlisted,
} from './security/safety-guards.js';
export { evaluateInvariants } from './verifier/invariant-engine.js';
