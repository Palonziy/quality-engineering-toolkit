import { adaptExecutionReport } from '../adapter/detect.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type AnalysisOptions,
  type ExecutionOutcomeClass,
  type NormalizedExecutionReport,
  type RateLimitAnalysisReport,
} from '../domain/types.js';
import { classifyExecution } from './classifier.js';
import { buildIncidentClusters, extractFirstRateLimitTrigger } from './incidents.js';
import {
  buildEndpointBreakdown,
  buildFolderBreakdown,
  buildHostBreakdown,
  buildIterationBreakdown,
  buildQuotaTelemetrySummary,
  buildRetryAfterSummary,
  buildStatusDistribution,
  computeLatencyDistribution,
  computeMetrics,
} from './metrics.js';
import { evaluateQualityGate } from './quality-gate.js';
import { buildSingleRunDiagnostics } from './recommendations.js';

export function analyzeNormalizedReport(
  normalized: NormalizedExecutionReport,
  options: AnalysisOptions = {},
): RateLimitAnalysisReport {
  const provider = options.provider ?? 'auto';
  const redact = options.redact ?? true;
  // Prefer run start boundary when per-request timestamps are absent so long runs
  // do not spuriously treat future HTTP-date Retry-After headers as past dates.
  const referenceEpochMs = normalized.startedAtMs ?? normalized.completedAtMs;

  const analyzedExecutions = normalized.executions.map((exec) =>
    classifyExecution(exec, {
      referenceEpochMs,
      provider,
      ...(options.customHeaderRules !== undefined
        ? { customHeaderRules: options.customHeaderRules }
        : {}),
      ...(options.scopeRules !== undefined ? { scopeRules: options.scopeRules } : {}),
    }),
  );

  const statusDistribution: Record<ExecutionOutcomeClass, number> =
    buildStatusDistribution(analyzedExecutions);
  const firstRateLimitTrigger = extractFirstRateLimitTrigger(analyzedExecutions);
  const incidents = buildIncidentClusters(analyzedExecutions);
  const retryAfterSummary = buildRetryAfterSummary(analyzedExecutions);
  const quotaTelemetry = buildQuotaTelemetrySummary(analyzedExecutions);
  const affectedHosts = buildHostBreakdown(analyzedExecutions);
  const affectedEndpoints = buildEndpointBreakdown(analyzedExecutions);
  const affectedFolders = buildFolderBreakdown(
    analyzedExecutions,
    statusDistribution.rate_limited_429,
  );
  const iterationBreakdown = buildIterationBreakdown(analyzedExecutions);

  const metrics = computeMetrics(analyzedExecutions, statusDistribution, retryAfterSummary, {
    runDurationMs: normalized.runDurationMs,
    incompleteAdapterCount: normalized.incompleteRecordCount,
    affectedEndpointCount: affectedEndpoints.length,
    affectedFolderCount: affectedFolders.length,
    affectedHostCount: affectedHosts.filter(
      (h) => h.rateLimitedCount > 0 || h.suspectedThrottleCount > 0,
    ).length,
    firstRateLimitIndex: firstRateLimitTrigger ? firstRateLimitTrigger.executionIndex : null,
  });

  const allLatencies = analyzedExecutions
    .filter((e) => e.statusCode !== null && e.responseTimeMs !== null)
    .map((e) => e.responseTimeMs as number);
  const rateLimitedLatencies = analyzedExecutions
    .filter((e) => e.outcomeClass === 'rate_limited_429' && e.responseTimeMs !== null)
    .map((e) => e.responseTimeMs as number);

  const allResponsesLatency = computeLatencyDistribution(allLatencies);
  const rateLimitedLatency = computeLatencyDistribution(rateLimitedLatencies);

  const headersOmittedSuspected =
    metrics.executionsWithResponse > 0 &&
    normalized.executions.every((e) => e.statusCode === null || !e.headersPresent);

  const diagnostics = buildSingleRunDiagnostics({
    metrics,
    trigger: firstRateLimitTrigger,
    incidents,
    hosts: affectedHosts,
    endpoints: affectedEndpoints,
    folders: affectedFolders,
    retryAfter: retryAfterSummary,
    quotaTelemetry,
    rateLimitedLatency,
    timingPrecision: normalized.timingPrecision,
    headersOmittedSuspected,
    analyzedExecutions,
    adapter: normalized.adapter,
    inputFileName: options.inputFileName ?? 'report.json',
  });

  const warnings = [...normalized.adapterWarnings];
  if (normalized.hasFatalRunError) {
    warnings.push(
      `Execution aborted or reported fatal runner error: ${normalized.fatalRunError ?? 'unknown error'}.`,
    );
  }
  if (metrics.incompleteRecordCount > 0) {
    warnings.push(
      `${String(metrics.incompleteRecordCount)} execution record(s) lacked valid HTTP status or transport error data.`,
    );
  }
  const unresolvedVarCount = normalized.executions.filter((e) => e.unresolvedHostVariable).length;
  if (unresolvedVarCount > 0) {
    warnings.push(
      `${String(unresolvedVarCount)} execution(s) retained unresolved collection host variables ({{...}}).`,
    );
  }
  if (metrics.headerConflictCount > 0) {
    warnings.push(
      `${String(metrics.headerConflictCount)} response(s) had conflicting Retry-After / reset headers.`,
    );
  }

  const qualityGate = evaluateQualityGate(metrics, options.qualityGate);

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    input: {
      fileName: options.inputFileName ?? 'report.json',
      adapter: normalized.adapter,
      collectionName: normalized.collectionName,
      environmentName: normalized.environmentName,
      startedAtIso:
        normalized.startedAtMs !== null ? new Date(normalized.startedAtMs).toISOString() : null,
      completedAtIso:
        normalized.completedAtMs !== null ? new Date(normalized.completedAtMs).toISOString() : null,
      headersOmittedSuspected,
      timingPrecision: normalized.timingPrecision,
      redactionApplied: redact,
      providerProfile: provider,
    },
    metrics,
    statusDistribution,
    firstRateLimitTrigger,
    incidents,
    affectedHosts,
    affectedEndpoints,
    affectedFolders,
    iterationBreakdown,
    retryAfterSummary,
    quotaTelemetry,
    latencySummary: {
      allResponses: allResponsesLatency,
      rateLimited429: rateLimitedLatency,
    },
    findings: diagnostics.findings,
    recommendations: diagnostics.recommendations,
    warnings,
    qualityGate,
  };
}

export function analyzeExecutionReport(
  rawData: unknown,
  options: AnalysisOptions = {},
): RateLimitAnalysisReport {
  const redact = options.redact ?? true;
  const normalized = adaptExecutionReport(rawData, {
    ...(options.adapter !== undefined ? { adapter: options.adapter } : {}),
    redact,
  });
  return analyzeNormalizedReport(normalized, { ...options, redact });
}
