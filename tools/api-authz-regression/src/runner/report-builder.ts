import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type AuthzMetrics,
  type AuthzPolicyDocument,
  type AuthzRegressionReport,
  type ExecutedTestResult,
  type OpenApiOperationIndex,
  type QualityGateCheck,
  type QualityGateConfig,
  type QualityGateResult,
  type ResolvedTestCase,
} from '../domain/types.js';
import { stripUrlCredentials } from '../security/redaction.js';
import { computeOpenApiCoverage } from '../openapi/coverage.js';

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function evaluateQualityGate(
  metrics: AuthzMetrics,
  uncoveredCount: number,
  gate?: QualityGateConfig,
): QualityGateResult {
  if (!gate) {
    return { configured: false, passed: true, checks: [] };
  }

  const checks: QualityGateCheck[] = [];

  if (gate.failOnRegression) {
    const passed = metrics.failedCases === 0;
    checks.push({
      rule: 'failOnRegression',
      passed,
      actual: metrics.failedCases,
      threshold: 0,
      message: passed
        ? 'Zero authorization policy regressions detected.'
        : `Detected ${String(metrics.failedCases)} authorization policy failure(s) (BOLA: ${String(metrics.bolaFailures)}, BFLA: ${String(metrics.bflaFailures)}, Cross-Tenant: ${String(metrics.crossTenantFailures)}, AuthN: ${String(metrics.authnFailures)}).`,
    });
  }

  if (gate.failOnError) {
    const passed = metrics.errorCases === 0;
    checks.push({
      rule: 'failOnError',
      passed,
      actual: metrics.errorCases,
      threshold: 0,
      message: passed
        ? 'Zero execution/network/safety errors occurred.'
        : `${String(metrics.errorCases)} test case(s) encountered network, timeout, rate-limit, or safety errors.`,
    });
  }

  if (gate.failOnUncoveredOperations && metrics.openApiOperationsTotal !== null) {
    const passed = uncoveredCount === 0;
    checks.push({
      rule: 'failOnUncoveredOperations',
      passed,
      actual: uncoveredCount,
      threshold: 0,
      message: passed
        ? 'All OpenAPI operations have mapped authorization policy coverage.'
        : `${String(uncoveredCount)} OpenAPI operation(s) lack authorization policy test coverage.`,
    });
  }

  return {
    configured: checks.length > 0,
    passed: checks.every((c) => c.passed),
    checks,
  };
}

export function buildAuthzReport(context: {
  policy: AuthzPolicyDocument;
  plannedCases: ResolvedTestCase[];
  results: ExecutedTestResult[];
  warnings: string[];
  durationMs: number;
  openApiIndex?: OpenApiOperationIndex;
  mutationsEnabled: boolean;
  qualityGate?: QualityGateConfig;
}): AuthzRegressionReport {
  const { results, plannedCases, policy, openApiIndex } = context;

  let passedCases = 0;
  let failedCases = 0;
  let errorCases = 0;
  let bolaFailures = 0;
  let bflaFailures = 0;
  let crossTenantFailures = 0;
  let authnFailures = 0;
  let assertionFailures = 0;
  const failuresByCategory: Record<string, number> = {};

  for (const r of results) {
    if (r.verdict === 'pass') {
      passedCases += 1;
    } else if (r.verdict === 'fail') {
      failedCases += 1;
      if (r.failureType === 'FAIL_BOLA') bolaFailures += 1;
      else if (r.failureType === 'FAIL_BFLA') bflaFailures += 1;
      else if (r.failureType === 'FAIL_CROSS_TENANT') crossTenantFailures += 1;
      else if (r.failureType === 'FAIL_AUTHN' || r.failureType === 'FAIL_SOFT_200_HTML') {
        authnFailures += 1;
      } else {
        assertionFailures += 1;
      }
      const key = r.failureType ?? 'FAIL_UNKNOWN';
      failuresByCategory[key] = (failuresByCategory[key] ?? 0) + 1;
    } else {
      errorCases += 1;
      const key = r.failureType ?? 'ERROR_UNKNOWN';
      failuresByCategory[key] = (failuresByCategory[key] ?? 0) + 1;
    }
  }

  const coverage = openApiIndex ? computeOpenApiCoverage(openApiIndex, plannedCases) : null;

  const metrics: AuthzMetrics = {
    plannedCases: plannedCases.length,
    executedCases: results.length,
    passedCases,
    failedCases,
    errorCases,
    passRatePercent: results.length > 0 ? round2((passedCases / results.length) * 100) : 0,
    bolaFailures,
    bflaFailures,
    crossTenantFailures,
    authnFailures,
    assertionFailures,
    openApiOperationsTotal: coverage ? coverage.totalOperations : null,
    openApiOperationsCovered: coverage ? coverage.coveredOperations : null,
    openApiCoveragePercent: coverage ? coverage.coveragePercent : null,
    openApiDepthCoveredOperations: coverage ? coverage.depthCoveredOperations : null,
    openApiDepthCoveragePercent: coverage ? coverage.depthCoveragePercent : null,
    openApiShallowOperations: coverage ? coverage.shallowOperations : null,
    durationMs: Math.max(0, Math.round(context.durationMs)),
  };

  const uncoveredOperations = coverage ? coverage.uncoveredOperations : [];
  const qualityGate = evaluateQualityGate(metrics, uncoveredOperations.length, context.qualityGate);

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    target: {
      baseUrl: stripUrlCredentials(policy.target.baseUrl),
      environment: policy.target.environment,
      openApiSpecVersion: openApiIndex ? openApiIndex.specVersion : null,
      mutationsEnabled: context.mutationsEnabled,
    },
    metrics,
    failuresByCategory,
    results,
    uncoveredOperations,
    warnings: Array.from(new Set(context.warnings)),
    qualityGate,
  };
}
