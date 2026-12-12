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
import {
  PostmanCliErrorObjectSchema,
  PostmanCliExecutionSchema,
  validatePostmanCliJsonReport,
} from './postman-cli-schema.js';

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

function nonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function describeErrorObject(raw: unknown): string | null {
  if (typeof raw === 'string') {
    return nonEmptyString(raw);
  }
  const parsed = PostmanCliErrorObjectSchema.safeParse(raw);
  if (!parsed.success) {
    return null;
  }
  const { code, name, message } = parsed.data;
  const text = [typeof code === 'number' ? String(code) : code, name, message]
    .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
    .join(': ');
  return text || null;
}

/**
 * Native reports list request-level and script-level errors in one "errors" array. Only errors
 * raised while sending the request (source "request", or any error when no response exists)
 * are transport failures.
 */
function pickNativeRequestError(rawErrors: unknown[] | null | undefined, hasResponse: boolean) {
  if (!Array.isArray(rawErrors) || rawErrors.length === 0) {
    return null;
  }
  const requestLevel = rawErrors.find(
    (e) => e !== null && typeof e === 'object' && (e as { source?: unknown }).source === 'request',
  );
  const candidate: unknown = requestLevel ?? (hasResponse ? undefined : rawErrors[0]);
  if (candidate === undefined) {
    return null;
  }
  return describeErrorObject(candidate) ?? 'Transport error';
}

export function adaptPostmanCliJsonReport(
  rawData: unknown,
  options: { redact?: boolean } = {},
): NormalizedExecutionReport {
  const redact = options.redact ?? true;
  const validated = validatePostmanCliJsonReport(rawData);
  const warnings: string[] = [];

  const col = validated.collection;
  const meta = validated.run.meta;
  const rawCollectionName =
    nonEmptyString(col?.name) ??
    nonEmptyString(col?.info?.name) ??
    nonEmptyString(meta?.collectionName);
  const collectionName = rawCollectionName ? sanitizeLabel(rawCollectionName, redact) : null;
  const rawCollectionId =
    nonEmptyString(col?.id) ??
    nonEmptyString(col?.info?._postman_id) ??
    nonEmptyString(meta?.collectionId);
  const collectionId = rawCollectionId ? sanitizeLabel(rawCollectionId, redact) : null;
  const rawEnvironmentName =
    nonEmptyString(validated.environment?.name) ?? nonEmptyString(meta?.environmentName);
  const environmentName = rawEnvironmentName ? sanitizeLabel(rawEnvironmentName, redact) : null;

  const startedAtMs =
    parseOptionalEpochMs(validated.run.timings?.started) ?? parseOptionalEpochMs(meta?.started);
  const completedAtMs =
    parseOptionalEpochMs(validated.run.timings?.completed) ?? parseOptionalEpochMs(meta?.completed);
  const runDurationMs =
    startedAtMs !== null && completedAtMs !== null && completedAtMs >= startedAtMs
      ? completedAtMs - startedAtMs
      : typeof meta?.duration === 'number' && Number.isFinite(meta.duration) && meta.duration >= 0
        ? meta.duration
        : null;

  const rawFatalErr = validated.error ?? validated.run.error ?? validated.run.runError;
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

  const folderLookup = buildCollectionFolderLookup(validated.collection, redact);
  const entryWarnings = createEntryWarningCollector();
  let unrecognisedCount = 0;
  let nativeStructureCount = 0;
  const executions: NormalizedExecution[] = [];
  let incompleteRecordCount = 0;
  let perRequestTimestampsCount = 0;
  let missingItemIdCount = 0;

  for (let i = 0; i < validated.run.executions.length; i += 1) {
    const parsedExec = PostmanCliExecutionSchema.safeParse(validated.run.executions[i]);
    if (!parsedExec.success) {
      incompleteRecordCount += 1;
      unrecognisedCount += 1;
      entryWarnings.add(
        `Execution entry #${String(i)} had invalid structure and was skipped (${parsedExec.error.issues[0]?.message ?? 'schema mismatch'}).`,
      );
      continue;
    }

    const exec = parsedExec.data;
    if (exec.requestExecuted) {
      nativeStructureCount += 1;
    }
    const rawReq = exec.requestExecuted ?? exec.request ?? exec.item?.request;
    const parsedUrl = normalizeUrlInput(rawReq?.url, { redact });
    const method = normalizeMethod(rawReq?.method);

    const rawItemName = exec.item?.name ?? exec.requestExecuted?.name;
    const requestName =
      typeof rawItemName === 'string' && rawItemName.trim()
        ? sanitizeLabel(rawItemName, redact)
        : '<unnamed request>';

    const rawItemId = exec.item?.id ?? exec.requestExecuted?.id ?? exec.id;
    const reportedMissingItemId = !(typeof rawItemId === 'string' && rawItemId.trim().length > 0);
    if (reportedMissingItemId) {
      missingItemIdCount += 1;
    }

    const inlineFolders = Array.isArray(exec.item?.folders)
      ? exec.item.folders.map((f) => sanitizeLabel(f, redact)).filter(Boolean)
      : typeof exec.item?.folder === 'string' && exec.item.folder.trim()
        ? exec.item.folder
            .split('/')
            .map((f) => sanitizeLabel(f, redact))
            .filter(Boolean)
        : undefined;

    const folderPath =
      inlineFolders ??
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

    const iteration = exec.iteration ?? exec.iterationCount ?? exec.cursor?.iteration ?? 0;
    const cursorPosition = exec.cursor?.position ?? null;

    const statusCode =
      typeof exec.response?.code === 'number' && Number.isFinite(exec.response.code)
        ? exec.response.code
        : null;
    const statusText =
      typeof exec.response?.status === 'string' && exec.response.status.trim()
        ? sanitizeLabel(exec.response.status, redact)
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
    } else {
      const nativeError = pickNativeRequestError(exec.errors, Boolean(exec.response));
      if (nativeError !== null) {
        transportError = formatSafeErrorSummary(nativeError, redact);
      }
    }

    if (statusCode === null && !transportError) {
      incompleteRecordCount += 1;
      if (!parsedUrl.rawPathForAttribution && !exec.response) {
        unrecognisedCount += 1;
      }
    }

    const failedAssertionCount =
      (exec.assertions ?? []).filter((a) => a.error !== undefined && a.error !== null).length +
      (exec.tests ?? []).filter(
        (t) => t.status === 'failed' || (t.error !== undefined && t.error !== null),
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
    formatLabel: 'Postman CLI JSON',
    entryLabel: 'run.executions entries',
    totalEntries: validated.run.executions.length,
    unrecognisedEntries: unrecognisedCount,
    hint: 'Ensure the report was generated with "postman collection run -r json".',
    warnings,
  });
  if (nativeStructureCount > 0 && executions.every((e) => e.folderPath.length === 0)) {
    warnings.push(
      'Postman CLI native JSON reports do not include the collection folder tree, so folder attribution is unavailable. Re-run with "--reporter-json-structure newman" to keep folders.',
    );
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
