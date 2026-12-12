import { formatSafeErrorSummary, sanitizeLabel } from '../domain/redaction.js';
import type {
  NormalizedExecution,
  NormalizedExecutionReport,
  TimingPrecision,
} from '../domain/types.js';
import { checkRecognisedEntries, createEntryWarningCollector } from './adapter-diagnostics.js';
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

  const entryWarnings = createEntryWarningCollector();
  let incompleteRecordCount = 0;
  let unrecognisedCount = 0;
  let skippedCount = 0;
  let totalEntries = 0;
  let totalDurationMs = 0;
  let hasDurationSummary = false;
  let runtimeSumMs = 0;
  let hasRuntime = false;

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
      totalEntries += 1;
      const parsedEntry = BrunoResultEntrySchema.safeParse(block.results[i]);
      if (!parsedEntry.success) {
        incompleteRecordCount += 1;
        unrecognisedCount += 1;
        entryWarnings.add(
          `Bruno result entry [${String(blockIdx)}][${String(i)}] had invalid structure and was skipped (${parsedEntry.error.issues[0]?.message ?? 'schema mismatch'}).`,
        );
        continue;
      }

      const entry = parsedEntry.data;
      const rawStatus = entry.response?.status ?? entry.status ?? null;
      const statusKeyword = typeof rawStatus === 'string' ? rawStatus.trim().toLowerCase() : '';
      if (statusKeyword === 'skipped') {
        // The request was never sent: it is neither a response nor a failure.
        skippedCount += 1;
        continue;
      }

      const rawUrl = entry.request?.url ?? entry.url;
      const parsedUrl = normalizeUrlInput(rawUrl, { redact });
      const method = normalizeMethod(entry.request?.method ?? entry.method);

      // Location of the request file inside the collection: the documented shape carries it in
      // "test.filename" / "suitename"; "pathname" / "path" are accepted as alternatives.
      const rawLocation =
        [entry.pathname, entry.path, entry.test?.filename, entry.suitename, entry.filename].find(
          (v): v is string => typeof v === 'string' && v.trim().length > 0,
        ) ?? '';
      const pathParts = rawLocation
        .split(/[\\/]/)
        .map((s) => sanitizeLabel(s, redact))
        .filter((s) => s.length > 0 && s !== '.' && s !== '..');

      const folderPath = pathParts.length > 1 ? pathParts.slice(0, -1) : [];
      const folderLabel = folderPath.length > 0 ? folderPath.join(' > ') : '<collection-root>';
      const fallbackName = pathParts[pathParts.length - 1]?.replace(/\.bru$/i, '');
      const requestName =
        typeof entry.name === 'string' && entry.name.trim()
          ? sanitizeLabel(entry.name, redact)
          : fallbackName
            ? fallbackName
            : '<unnamed request>';

      const numericStatus =
        typeof rawStatus === 'number'
          ? rawStatus
          : /^\d{3}$/.test(statusKeyword)
            ? Number(statusKeyword)
            : null;
      const statusCode =
        numericStatus !== null &&
        Number.isInteger(numericStatus) &&
        numericStatus >= 100 &&
        numericStatus <= 599
          ? numericStatus
          : null;
      const rawStatusText = entry.response?.statusText ?? entry.statusText;
      const statusText =
        typeof rawStatusText === 'string' && rawStatusText.trim()
          ? sanitizeLabel(rawStatusText, redact)
          : undefined;

      if (
        typeof entry.runtime === 'number' &&
        Number.isFinite(entry.runtime) &&
        entry.runtime >= 0
      ) {
        runtimeSumMs += entry.runtime * 1000;
        hasRuntime = true;
      }

      const rawTime = entry.response?.responseTime ?? entry.responseTime;
      const responseTimeMs =
        typeof rawTime === 'number' && Number.isFinite(rawTime) && rawTime >= 0
          ? Math.round(rawTime * 100) / 100
          : null;

      const transportError =
        statusCode !== null
          ? undefined
          : (extractBrunoErrorText(entry.runtimeError ?? entry.error, redact) ??
            (rawStatus === 0
              ? 'HTTP status 0 (transport failure)'
              : statusKeyword === 'error'
                ? 'Bruno reported status "error" (request failed before a response was received)'
                : undefined));

      if (statusCode === null && !transportError) {
        incompleteRecordCount += 1;
        if (!parsedUrl.rawPathForAttribution) {
          unrecognisedCount += 1;
        }
      }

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
        sourceIndex: totalEntries - 1,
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

  warnings.push(...entryWarnings.toWarnings());
  checkRecognisedEntries({
    formatLabel: 'Bruno CLI JSON',
    entryLabel: 'results entries',
    totalEntries,
    unrecognisedEntries: unrecognisedCount,
    hint: 'Ensure the report was generated with "bru run --reporter-json <file>".',
    warnings,
  });
  if (skippedCount > 0) {
    warnings.push(
      `${String(skippedCount)} Bruno request(s) with status "skipped" were never sent and are excluded from all counts.`,
    );
  }
  if (!hasDurationSummary && hasRuntime) {
    // No run-level duration in the report: the sum of per-request runtimes is the best
    // available lower bound for a sequential run.
    totalDurationMs = runtimeSumMs;
    hasDurationSummary = true;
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
