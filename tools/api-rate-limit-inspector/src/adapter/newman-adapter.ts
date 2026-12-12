import { formatSafeErrorSummary, sanitizeLabel } from '../domain/redaction.js';
import type {
  NormalizedExecution,
  NormalizedExecutionReport,
  TimingPrecision,
} from '../domain/types.js';
import { checkRecognisedEntries, createEntryWarningCollector } from './adapter-diagnostics.js';
import {
  buildCollectionFolderLookup,
  buildEndpointKey,
  normalizeMethod,
  normalizeResponseHeaders,
  normalizeUrlInput,
} from './normalize-helpers.js';
import { NewmanExecutionSchema, validateNewmanJsonReport } from './newman-schema.js';

function parseOptionalEpochMs(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return raw;
  }
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const ms = Date.parse(raw);
    if (Number.isFinite(ms) && ms > 0) {
      return ms;
    }
  }
  return null;
}

export function adaptNewmanJsonReport(
  rawData: unknown,
  options: { redact?: boolean } = {},
): NormalizedExecutionReport {
  const redact = options.redact ?? true;
  const validated = validateNewmanJsonReport(rawData);
  const warnings: string[] = [];

  const collectionInfo = validated.collection?.info;
  const collectionName =
    typeof collectionInfo?.name === 'string' && collectionInfo.name.trim()
      ? sanitizeLabel(collectionInfo.name, redact)
      : null;
  const collectionId =
    typeof collectionInfo?._postman_id === 'string' && collectionInfo._postman_id.trim()
      ? sanitizeLabel(collectionInfo._postman_id, redact)
      : typeof collectionInfo?.id === 'string' && collectionInfo.id.trim()
        ? sanitizeLabel(collectionInfo.id, redact)
        : null;
  const environmentName =
    typeof validated.environment?.name === 'string' && validated.environment.name.trim()
      ? sanitizeLabel(validated.environment.name, redact)
      : null;

  const startedAtMs = parseOptionalEpochMs(validated.run.timings?.started);
  const completedAtMs = parseOptionalEpochMs(validated.run.timings?.completed);
  const runDurationMs =
    startedAtMs !== null && completedAtMs !== null && completedAtMs >= startedAtMs
      ? completedAtMs - startedAtMs
      : null;

  const fatalErrObj = validated.error ?? validated.run.error;
  const fatalRunError =
    fatalErrObj && (fatalErrObj.message || fatalErrObj.name)
      ? formatSafeErrorSummary(
          `${fatalErrObj.name ?? 'RunError'}: ${fatalErrObj.message ?? 'Unknown fatal run error'}`,
          redact,
        )
      : undefined;

  const folderLookup = buildCollectionFolderLookup(validated.collection, redact);
  const entryWarnings = createEntryWarningCollector();
  let unrecognisedCount = 0;
  const executions: NormalizedExecution[] = [];
  let incompleteRecordCount = 0;
  let perRequestTimestampsCount = 0;
  let missingItemIdCount = 0;

  for (let i = 0; i < validated.run.executions.length; i += 1) {
    const rawExec = validated.run.executions[i];
    const parsedExec = NewmanExecutionSchema.safeParse(rawExec);
    if (!parsedExec.success) {
      incompleteRecordCount += 1;
      unrecognisedCount += 1;
      entryWarnings.add(
        `Execution entry #${String(i)} had invalid structure and was skipped (${parsedExec.error.issues[0]?.message ?? 'schema mismatch'}).`,
      );
      continue;
    }

    const exec = parsedExec.data;
    const rawReq = exec.request ?? exec.item?.request;
    const rawUrl = rawReq?.url;
    const parsedUrl = normalizeUrlInput(rawUrl, { redact });
    const method = normalizeMethod(rawReq?.method);

    const rawItemName = exec.item?.name;
    const requestName =
      typeof rawItemName === 'string' && rawItemName.trim()
        ? sanitizeLabel(rawItemName, redact)
        : '<unnamed request>';

    const rawItemId = exec.item?.id ?? exec.id;
    const reportedMissingItemId = !(typeof rawItemId === 'string' && rawItemId.trim().length > 0);
    if (reportedMissingItemId) {
      missingItemIdCount += 1;
    }

    const folderPath =
      (!reportedMissingItemId && rawItemId
        ? folderLookup.byItemId.get(sanitizeLabel(rawItemId, redact))
        : undefined) ??
      (rawItemName ? folderLookup.byItemName.get(requestName) : undefined) ??
      [];
    const folderLabel = folderPath.length > 0 ? folderPath.join(' > ') : '<collection-root>';

    const endpointKey = buildEndpointKey(method, parsedUrl.host, parsedUrl.normalizedPath);
    const itemId =
      !reportedMissingItemId && rawItemId
        ? sanitizeLabel(rawItemId, redact)
        : `synthetic::${folderLabel}::${requestName}::${endpointKey}`;

    const iteration = exec.cursor?.iteration ?? 0;
    const cursorPosition = exec.cursor?.position ?? null;

    const statusCode =
      typeof exec.response?.code === 'number' && Number.isFinite(exec.response.code)
        ? exec.response.code
        : null;
    const statusText =
      typeof exec.response?.status === 'string' && exec.response.status.trim()
        ? sanitizeLabel(exec.response.status, redact)
        : undefined;

    const responseTimeMs =
      typeof exec.response?.responseTime === 'number' &&
      Number.isFinite(exec.response.responseTime) &&
      exec.response.responseTime >= 0
        ? exec.response.responseTime
        : null;

    const timestampMs =
      parseOptionalEpochMs(exec.timestamp) ?? parseOptionalEpochMs(exec.startTime);
    if (timestampMs !== null) {
      perRequestTimestampsCount += 1;
    }

    const { headersPresent, normalizedHeaders } = normalizeResponseHeaders(
      exec.response?.header,
      redact,
    );

    const transportError = exec.requestError
      ? formatSafeErrorSummary(
          [exec.requestError.code, exec.requestError.name, exec.requestError.message]
            .filter((part): part is string => typeof part === 'string' && part.trim().length > 0)
            .join(': ') || 'Transport error',
          redact,
        )
      : undefined;

    if (statusCode === null && !transportError) {
      incompleteRecordCount += 1;
      if (!parsedUrl.rawPathForAttribution && !exec.response) {
        unrecognisedCount += 1;
      }
    }

    const failedAssertionCount = (exec.assertions ?? []).filter(
      (a) => a.error !== undefined && a.error !== null,
    ).length;

    const normalized: NormalizedExecution = {
      executionIndex: executions.length,
      sourceIndex: i,
      iteration,
      cursorPosition,
      itemId,
      reportedMissingItemId,
      requestName,
      folderPath,
      folderLabel,
      method,
      host: parsedUrl.host,
      unresolvedHostVariable: parsedUrl.unresolvedHostVariable,
      rawPathForAttribution: parsedUrl.rawPathForAttribution,
      normalizedPath: parsedUrl.normalizedPath,
      queryParamNames: parsedUrl.queryParamNames,
      endpointKey,
      statusCode,
      responseTimeMs,
      timestampMs,
      headersPresent,
      normalizedHeaders,
      failedAssertionCount,
    };

    if (statusText !== undefined) {
      normalized.statusText = statusText;
    }
    if (transportError !== undefined) {
      normalized.transportError = transportError;
    }

    executions.push(normalized);
  }

  warnings.push(...entryWarnings.toWarnings());
  checkRecognisedEntries({
    formatLabel: 'Newman JSON',
    entryLabel: 'run.executions entries',
    totalEntries: validated.run.executions.length,
    unrecognisedEntries: unrecognisedCount,
    hint: 'Ensure the report was generated using "newman run -r json" or "postman collection run -r json --reporter-json-structure newman".',
    warnings,
  });

  if (missingItemIdCount > 0) {
    warnings.push(
      `${String(missingItemIdCount)} execution(s) lacked item.id; synthetic fallback identifiers were assigned.`,
    );
  }

  const timingPrecision: TimingPrecision =
    executions.length > 0 && perRequestTimestampsCount === executions.length
      ? 'per_request_timestamps'
      : runDurationMs !== null || executions.some((e) => e.responseTimeMs !== null)
        ? 'run_bounded_only'
        : 'unavailable';

  const result: NormalizedExecutionReport = {
    adapter: 'newman-json',
    collectionName,
    collectionId,
    environmentName,
    startedAtMs,
    completedAtMs,
    runDurationMs,
    reportedDelayRequestMs: null,
    hasFatalRunError: fatalRunError !== undefined,
    timingPrecision,
    incompleteRecordCount,
    adapterWarnings: warnings,
    executions,
  };

  if (fatalRunError !== undefined) {
    result.fatalRunError = fatalRunError;
  }

  return result;
}
