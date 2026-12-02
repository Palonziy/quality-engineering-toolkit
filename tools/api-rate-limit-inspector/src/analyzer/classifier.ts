import type {
  AnalyzedExecution,
  CustomHeaderRule,
  DiagnosticConfidence,
  ExecutionOutcomeClass,
  NormalizedExecution,
  ProviderProfileId,
  RateLimitScopeRule,
} from '../domain/types.js';
import { resolveRateLimitBucket } from './endpoint-normalizer.js';
import { extractRateLimitMetadata, resolveRetryAfter } from './header-parser.js';

export function classifyStatusCode(
  statusCode: number | null,
  hasTransportError: boolean,
): ExecutionOutcomeClass {
  if (statusCode === null) {
    return hasTransportError ? 'transport_error' : 'incomplete_record';
  }
  if (statusCode === 429) return 'rate_limited_429';
  if (statusCode === 403) return 'auth_or_forbidden_403';
  if (statusCode === 503) return 'service_unavailable_503';
  if (statusCode === 408) return 'request_timeout_408';
  if (statusCode >= 400 && statusCode < 500) return 'client_error_4xx';
  if (statusCode >= 500 && statusCode < 600) return 'server_error_5xx';
  if (statusCode >= 100 && statusCode < 400) return 'success_2xx_3xx';
  return 'incomplete_record';
}

export function classifyExecution(
  exec: NormalizedExecution,
  options: {
    referenceEpochMs: number | null;
    provider?: ProviderProfileId;
    customHeaderRules?: CustomHeaderRule[];
    scopeRules?: RateLimitScopeRule[];
  },
): AnalyzedExecution {
  const outcomeClass = classifyStatusCode(exec.statusCode, exec.transportError !== undefined);
  const bucketKey = resolveRateLimitBucket(exec, options.scopeRules);
  const refEpochMs = exec.timestampMs ?? options.referenceEpochMs;

  const retryParsed = resolveRetryAfter(
    exec.normalizedHeaders,
    refEpochMs,
    options.customHeaderRules,
  );
  const metaExtracted = extractRateLimitMetadata(exec.normalizedHeaders, {
    referenceEpochMs: refEpochMs,
    ...(options.provider !== undefined ? { provider: options.provider } : {}),
    ...(options.customHeaderRules !== undefined
      ? { customHeaderRules: options.customHeaderRules }
      : {}),
    retryAfter: retryParsed.retryAfter,
  });

  const hasExhaustedQuota = metaExtracted.metadata.some((m) => m.remaining === 0);
  const suspectedThrottleNon429 =
    (outcomeClass === 'auth_or_forbidden_403' || outcomeClass === 'service_unavailable_503') &&
    (retryParsed.retryAfter.present || hasExhaustedQuota);

  let rateLimitEvidenceConfidence: DiagnosticConfidence = 'insufficient_evidence';
  if (outcomeClass === 'rate_limited_429') {
    rateLimitEvidenceConfidence = 'confirmed_observation';
  } else if (suspectedThrottleNon429) {
    rateLimitEvidenceConfidence = 'strong_supporting_evidence';
  } else if (metaExtracted.metadata.length > 0 && outcomeClass === 'success_2xx_3xx') {
    rateLimitEvidenceConfidence = 'confirmed_observation';
  }

  const headerConflict = retryParsed.duplicateConflict || metaExtracted.hasConflict;
  const conflictDetail = retryParsed.conflictDetail ?? metaExtracted.conflictDetail;

  const analyzed: AnalyzedExecution = {
    executionIndex: exec.executionIndex,
    iteration: exec.iteration,
    itemId: exec.itemId,
    requestName: exec.requestName,
    folderPath: exec.folderPath,
    folderLabel: exec.folderLabel,
    method: exec.method,
    host: exec.host,
    normalizedPath: exec.normalizedPath,
    endpointKey: exec.endpointKey,
    bucketKey,
    statusCode: exec.statusCode,
    responseTimeMs: exec.responseTimeMs,
    timestampMs: exec.timestampMs,
    outcomeClass,
    suspectedThrottleNon429,
    rateLimitEvidenceConfidence,
    retryAfter: retryParsed.retryAfter,
    rateLimitMetadata: metaExtracted.metadata,
    headerConflict,
  };

  if (conflictDetail !== undefined) {
    analyzed.conflictDetail = conflictDetail;
  }
  if (exec.transportError !== undefined) {
    analyzed.transportError = exec.transportError;
  }

  return analyzed;
}
