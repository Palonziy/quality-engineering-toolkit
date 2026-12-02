import { formatSafeErrorSummary, sanitizeDisplayText } from '../domain/redaction.js';
import type {
  NormalizedExecution,
  NormalizedExecutionReport,
  TimingPrecision,
} from '../domain/types.js';
import { HarEntrySchema, validateHarJsonReport } from './har-schema.js';
import {
  buildEndpointKey,
  normalizeMethod,
  normalizeResponseHeaders,
  normalizeUrlInput,
} from './normalize-helpers.js';

export function adaptHarJsonReport(
  rawData: unknown,
  options: { redact?: boolean } = {},
): NormalizedExecutionReport {
  const redact = options.redact ?? true;
  const validated = validateHarJsonReport(rawData);
  const warnings: string[] = [];

  const pageTitles = new Map<string, string>();
  for (const page of validated.log.pages ?? []) {
    const title = typeof page.title === 'string' && page.title.trim() ? page.title : page.id;
    pageTitles.set(sanitizeDisplayText(page.id), sanitizeDisplayText(title));
  }

  const creatorName = validated.log.creator?.name?.trim();
  const collectionName = creatorName ? `HAR: ${sanitizeDisplayText(creatorName)}` : 'HAR Archive';

  const executions: NormalizedExecution[] = [];
  let incompleteRecordCount = 0;
  let perRequestTimestampsCount = 0;
  let minStartMs = Number.POSITIVE_INFINITY;
  let maxEndMs = Number.NEGATIVE_INFINITY;

  for (let i = 0; i < validated.log.entries.length; i += 1) {
    const parsedEntry = HarEntrySchema.safeParse(validated.log.entries[i]);
    if (!parsedEntry.success) {
      incompleteRecordCount += 1;
      warnings.push(
        `HAR entry #${String(i)} had invalid structure and was skipped (${parsedEntry.error.issues[0]?.message ?? 'schema mismatch'}).`,
      );
      continue;
    }

    const entry = parsedEntry.data;
    const parsedUrl = normalizeUrlInput(entry.request?.url);
    const method = normalizeMethod(entry.request?.method);

    const pageref = typeof entry.pageref === 'string' ? sanitizeDisplayText(entry.pageref) : '';
    const pageTitle = pageref ? (pageTitles.get(pageref) ?? pageref) : '';
    const folderPath = pageTitle ? [pageTitle] : [];
    const folderLabel = folderPath.length > 0 ? folderPath.join(' > ') : '<collection-root>';

    const rawStatus = entry.response?.status ?? null;
    const statusCode =
      typeof rawStatus === 'number' && rawStatus >= 100 && rawStatus <= 599 ? rawStatus : null;
    const statusText =
      typeof entry.response?.statusText === 'string' && entry.response.statusText.trim()
        ? sanitizeDisplayText(entry.response.statusText)
        : undefined;

    const responseTimeMs =
      typeof entry.time === 'number' && Number.isFinite(entry.time) && entry.time >= 0
        ? Math.round(entry.time * 100) / 100
        : null;

    let timestampMs: number | null = null;
    if (typeof entry.startedDateTime === 'string' && entry.startedDateTime.trim()) {
      const ms = Date.parse(entry.startedDateTime);
      if (Number.isFinite(ms) && ms > 0) {
        timestampMs = ms;
        perRequestTimestampsCount += 1;
        if (ms < minStartMs) minStartMs = ms;
        const endMs = responseTimeMs !== null ? ms + responseTimeMs : ms;
        if (endMs > maxEndMs) maxEndMs = endMs;
      }
    }

    let transportError: string | undefined;
    if (entry.response?._error && entry.response._error.trim()) {
      transportError = formatSafeErrorSummary(entry.response._error, redact);
    } else if (statusCode === null && rawStatus === 0) {
      transportError = 'HAR status 0 (network error or aborted request)';
    }

    const { headersPresent, normalizedHeaders } = normalizeResponseHeaders(
      entry.response?.headers,
      redact,
    );

    const endpointKey = buildEndpointKey(method, parsedUrl.host, parsedUrl.normalizedPath);
    const requestName = parsedUrl.normalizedPath || '/';
    const itemId = `har::${folderLabel}::${endpointKey}`;

    const normExec: NormalizedExecution = {
      executionIndex: executions.length,
      iteration: 0,
      cursorPosition: i,
      itemId,
      reportedMissingItemId: false,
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
      failedAssertionCount: 0,
    };

    if (statusText !== undefined) {
      normExec.statusText = statusText;
    }
    if (transportError !== undefined) {
      normExec.transportError = transportError;
    }

    executions.push(normExec);
  }

  const timingPrecision: TimingPrecision =
    executions.length === 0
      ? 'unavailable'
      : perRequestTimestampsCount === executions.length || perRequestTimestampsCount > 0
        ? 'per_request_timestamps'
        : 'unavailable';

  const startedAtMs = Number.isFinite(minStartMs) ? minStartMs : null;
  const completedAtMs = Number.isFinite(maxEndMs) ? Math.round(maxEndMs) : null;
  const runDurationMs =
    startedAtMs !== null && completedAtMs !== null && completedAtMs >= startedAtMs
      ? completedAtMs - startedAtMs
      : null;

  return {
    adapter: 'har-json',
    collectionName,
    collectionId: null,
    environmentName: null,
    startedAtMs,
    completedAtMs,
    runDurationMs,
    reportedDelayRequestMs: null,
    hasFatalRunError: false,
    timingPrecision,
    incompleteRecordCount,
    adapterWarnings: warnings,
    executions,
  };
}
