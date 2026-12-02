import { formatSafeErrorSummary, sanitizeDisplayText } from '../domain/redaction.js';
import type {
  NormalizedExecution,
  NormalizedExecutionReport,
  TimingPrecision,
} from '../domain/types.js';
import { BrunoResultEntrySchema, validateBrunoJsonReport } from './bruno-schema.js';
import {
  buildEndpointKey,
  normalizeMethod,
  normalizeResponseHeaders,
  normalizeUrlInput,
} from './normalize-helpers.js';

function extractBrunoErrorText(rawErr: unknown, redact: boolean): string | undefined {
  if (typeof rawErr === 'string' && rawErr.trim()) {
    return formatSafeErrorSummary(rawErr, redact);
  }
  if (rawErr && typeof rawErr === 'object') {
    const rec = rawErr as { message?: unknown; code?: unknown };
    const text =
      typeof rec.message === 'string' && rec.message.trim()
        ? rec.message
        : typeof rec.code === 'string' && rec.code.trim()
          ? rec.code
          : 'Bruno runtime error';
    return formatSafeErrorSummary(text, redact);
  }
  return undefined;
}

export function adaptBrunoJsonReport(
  rawData: unknown,
  options: { redact?: boolean } = {},
): NormalizedExecutionReport {
  const redact = options.redact ?? true;
  const blocks = validateBrunoJsonReport(rawData);
  const warnings: string[] = [];
  const executions: NormalizedExecution[] = [];

  let incompleteRecordCount = 0;
  let totalDurationMs = 0;
  let hasDurationSummary = false;

  for (let blockIdx = 0; blockIdx < blocks.length; blockIdx += 1) {
    const block = blocks[blockIdx];
    if (!block) continue;

    const iteration = block.iterationIndex ?? blockIdx;
    if (
      typeof block.summary?.runDurationMs === 'number' &&
      Number.isFinite(block.summary.runDurationMs) &&
      block.summary.runDurationMs >= 0
    ) {
      totalDurationMs += block.summary.runDurationMs;
      hasDurationSummary = true;
    }

    for (let i = 0; i < block.results.length; i += 1) {
      const parsedEntry = BrunoResultEntrySchema.safeParse(block.results[i]);
      if (!parsedEntry.success) {
        incompleteRecordCount += 1;
        warnings.push(
          `Bruno result entry [${String(blockIdx)}][${String(i)}] had invalid structure and was skipped (${parsedEntry.error.issues[0]?.message ?? 'schema mismatch'}).`,
        );
        continue;
      }

      const entry = parsedEntry.data;
      const rawUrl = entry.url ?? entry.request?.url;
      const parsedUrl = normalizeUrlInput(rawUrl);
      const method = normalizeMethod(entry.method ?? entry.request?.method);

      const pathname = typeof entry.pathname === 'string' ? entry.pathname : '';
      const pathParts = pathname
        .split(/[\\/]/)
        .map((s) => sanitizeDisplayText(s))
        .filter(Boolean);

      const folderPath = pathParts.length > 1 ? pathParts.slice(0, -1) : [];
      const folderLabel = folderPath.length > 0 ? folderPath.join(' > ') : '<collection-root>';
      const fallbackName = pathParts[pathParts.length - 1] ?? entry.filename;
      const requestName =
        typeof entry.name === 'string' && entry.name.trim()
          ? sanitizeDisplayText(entry.name)
          : fallbackName
            ? sanitizeDisplayText(fallbackName)
            : '<unnamed request>';

      const rawStatus = entry.status ?? entry.response?.status ?? null;
      const statusCode =
        typeof rawStatus === 'number' && rawStatus >= 100 && rawStatus <= 599 ? rawStatus : null;
      const rawStatusText = entry.statusText ?? entry.response?.statusText;
      const statusText =
        typeof rawStatusText === 'string' && rawStatusText.trim()
          ? sanitizeDisplayText(rawStatusText)
          : undefined;

      const rawTime = entry.responseTime ?? entry.response?.responseTime;
      const responseTimeMs =
        typeof rawTime === 'number' && Number.isFinite(rawTime) && rawTime >= 0
          ? Math.round(rawTime * 100) / 100
          : null;

      const transportError =
        extractBrunoErrorText(entry.runtimeError ?? entry.error, redact) ??
        (statusCode === null && rawStatus === 0 ? 'HTTP status 0 (transport failure)' : undefined);

      const { headersPresent, normalizedHeaders } = normalizeResponseHeaders(
        entry.response?.headers,
        redact,
      );

      const failedAssertions =
        (entry.assertionResults ?? []).filter((a) => a.status !== 'pass').length +
        (entry.testResults ?? []).filter((t) => t.status !== 'pass').length;

      const endpointKey = buildEndpointKey(method, parsedUrl.host, parsedUrl.normalizedPath);
      const itemId = `bruno::${folderLabel}::${requestName}::${endpointKey}`;

      const normExec: NormalizedExecution = {
        executionIndex: executions.length,
        iteration,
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
        timestampMs: null,
        headersPresent,
        normalizedHeaders,
        failedAssertionCount: failedAssertions,
      };

      if (statusText !== undefined) {
        normExec.statusText = statusText;
      }
      if (transportError !== undefined) {
        normExec.transportError = transportError;
      }

      executions.push(normExec);
    }
  }

  const timingPrecision: TimingPrecision =
    executions.length === 0
      ? 'unavailable'
      : hasDurationSummary
        ? 'run_bounded_only'
        : 'unavailable';

  return {
    adapter: 'bruno-json',
    collectionName: 'Bruno Collection',
    collectionId: null,
    environmentName: null,
    startedAtMs: null,
    completedAtMs: null,
    runDurationMs: hasDurationSummary ? Math.round(totalDurationMs) : null,
    reportedDelayRequestMs: null,
    hasFatalRunError: false,
    timingPrecision,
    incompleteRecordCount,
    adapterWarnings: warnings,
    executions,
  };
}
