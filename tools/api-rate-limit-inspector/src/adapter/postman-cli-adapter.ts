import { formatSafeErrorSummary, sanitizeDisplayText } from '../domain/redaction.js';
import type {
  NormalizedExecution,
  NormalizedExecutionReport,
  TimingPrecision,
} from '../domain/types.js';
import {
  buildCollectionFolderLookup,
  buildEndpointKey,
  normalizeMethod,
  normalizeResponseHeaders,
  normalizeUrlInput,
} from './normalize-helpers.js';
import { PostmanCliExecutionSchema, validatePostmanCliJsonReport } from './postman-cli-schema.js';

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

export function adaptPostmanCliJsonReport(
  rawData: unknown,
  options: { redact?: boolean } = {},
): NormalizedExecutionReport {
  const redact = options.redact ?? true;
  const validated = validatePostmanCliJsonReport(rawData);
  const warnings: string[] = [];

  const col = validated.collection;
  const collectionName =
    typeof col?.name === 'string' && col.name.trim()
      ? sanitizeDisplayText(col.name)
      : typeof col?.info?.name === 'string' && col.info.name.trim()
        ? sanitizeDisplayText(col.info.name)
        : null;
  const collectionId =
    typeof col?.id === 'string' && col.id.trim()
      ? sanitizeDisplayText(col.id)
      : typeof col?.info?._postman_id === 'string' && col.info._postman_id.trim()
        ? sanitizeDisplayText(col.info._postman_id)
        : null;
  const environmentName =
    typeof validated.environment?.name === 'string' && validated.environment.name.trim()
      ? sanitizeDisplayText(validated.environment.name)
      : null;

  const startedAtMs = parseOptionalEpochMs(validated.run.timings?.started);
  const completedAtMs = parseOptionalEpochMs(validated.run.timings?.completed);
  const runDurationMs =
    startedAtMs !== null && completedAtMs !== null && completedAtMs >= startedAtMs
      ? completedAtMs - startedAtMs
      : null;

  const rawFatalErr = validated.error ?? validated.run.error;
  let fatalRunError: string | undefined;
  if (typeof rawFatalErr === 'string' && rawFatalErr.trim()) {
    fatalRunError = formatSafeErrorSummary(rawFatalErr, redact);
  } else if (rawFatalErr && typeof rawFatalErr === 'object') {
    const errObj = rawFatalErr as { message?: unknown; name?: unknown };
    const msgText =
      typeof errObj.message === 'string' && errObj.message.trim()
        ? errObj.message
        : typeof errObj.name === 'string' && errObj.name.trim()
          ? errObj.name
          : 'Fatal run error';
    fatalRunError = formatSafeErrorSummary(msgText, redact);
  }

  const folderLookup = buildCollectionFolderLookup(validated.collection);
  const executions: NormalizedExecution[] = [];
  let incompleteRecordCount = 0;
  let perRequestTimestampsCount = 0;
  let missingItemIdCount = 0;

  for (let i = 0; i < validated.run.executions.length; i += 1) {
    const parsedExec = PostmanCliExecutionSchema.safeParse(validated.run.executions[i]);
    if (!parsedExec.success) {
      incompleteRecordCount += 1;
      warnings.push(
        `Execution entry #${String(i)} had invalid structure and was skipped (${parsedExec.error.issues[0]?.message ?? 'schema mismatch'}).`,
      );
      continue;
    }

    const exec = parsedExec.data;
    const rawReq = exec.request ?? exec.item?.request;
    const parsedUrl = normalizeUrlInput(rawReq?.url);
    const method = normalizeMethod(rawReq?.method);

    const rawItemName = exec.item?.name;
    const requestName =
      typeof rawItemName === 'string' && rawItemName.trim()
        ? sanitizeDisplayText(rawItemName)
        : '<unnamed request>';

    const rawItemId = exec.item?.id ?? exec.id;
    const reportedMissingItemId = !(typeof rawItemId === 'string' && rawItemId.trim().length > 0);
    if (reportedMissingItemId) {
      missingItemIdCount += 1;
    }

    const inlineFolders = Array.isArray(exec.item?.folders)
      ? exec.item.folders.map((f) => sanitizeDisplayText(f)).filter(Boolean)
      : typeof exec.item?.folder === 'string' && exec.item.folder.trim()
        ? exec.item.folder
            .split('/')
            .map((f) => sanitizeDisplayText(f))
            .filter(Boolean)
        : undefined;

    const folderPath =
      inlineFolders ??
      (!reportedMissingItemId && rawItemId
        ? folderLookup.byItemId.get(sanitizeDisplayText(rawItemId))
        : undefined) ??
      (rawItemName ? folderLookup.byItemName.get(requestName) : undefined) ??
      [];
    const folderLabel = folderPath.length > 0 ? folderPath.join(' > ') : '<collection-root>';

    const endpointKey = buildEndpointKey(method, parsedUrl.host, parsedUrl.normalizedPath);
    const itemId =
      !reportedMissingItemId && rawItemId
        ? sanitizeDisplayText(rawItemId)
        : `synthetic::${folderLabel}::${requestName}::${endpointKey}`;

    const iteration = exec.iteration ?? exec.cursor?.iteration ?? 0;
    const cursorPosition = exec.cursor?.position ?? null;

    const statusCode =
      typeof exec.response?.code === 'number' && Number.isFinite(exec.response.code)
        ? exec.response.code
        : null;
    const statusText =
      typeof exec.response?.status === 'string' && exec.response.status.trim()
        ? sanitizeDisplayText(exec.response.status)
        : undefined;

    const rawTime = exec.response?.time ?? exec.response?.responseTime ?? exec.timings?.response;
    const responseTimeMs =
      typeof rawTime === 'number' && Number.isFinite(rawTime) && rawTime >= 0 ? rawTime : null;

    const timestampMs =
      parseOptionalEpochMs(exec.timestamp) ??
      parseOptionalEpochMs(exec.startTime) ??
      parseOptionalEpochMs(exec.timings?.started);
    if (timestampMs !== null) {
      perRequestTimestampsCount += 1;
    }

    const rawHeadersField = exec.response?.headers ?? exec.response?.header;
    const { headersPresent, normalizedHeaders } = normalizeResponseHeaders(rawHeadersField, redact);

    let transportError: string | undefined;
    const errSource = exec.requestError ?? exec.error;
    if (typeof errSource === 'string' && errSource.trim()) {
      transportError = formatSafeErrorSummary(errSource, redact);
    } else if (errSource && typeof errSource === 'object') {
      const eObj = errSource as { code?: unknown; name?: unknown; message?: unknown };
      const text = [eObj.code, eObj.name, eObj.message]
        .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
        .join(': ');
      transportError = formatSafeErrorSummary(text || 'Transport error', redact);
    }

    if (statusCode === null && !transportError) {
      incompleteRecordCount += 1;
    }

    const failedAssertionCount = (exec.assertions ?? []).filter(
      (a) => a.error !== undefined && a.error !== null,
    ).length;

    const normalized: NormalizedExecution = {
      executionIndex: i,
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
    adapter: 'postman-cli-json',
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
