import { adaptExecutionReport } from '../adapter/detect.js';
import { CliUsageError } from '../domain/errors.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type AnalysisOptions,
  type ComparisonProfileSummary,
  type DiagnosticFinding,
  type DiagnosticRecommendation,
  type PacingComparisonReport,
  type PacingProfileInput,
} from '../domain/types.js';
import { analyzeNormalizedReport } from './analyze.js';

export function compareExecutionReports(
  profiles: PacingProfileInput[],
  options: AnalysisOptions & { strictCompare?: boolean } = {},
): PacingComparisonReport {
  if (profiles.length < 2) {
    throw new CliUsageError(
      'Comparing pacing profiles requires at least 2 execution report files.',
    );
  }

  const analyzedEntries = profiles.map((p, idx) => {
    const normalized = adaptExecutionReport(p.rawData, {
      ...(options.adapter !== undefined ? { adapter: options.adapter } : {}),
      redact: options.redact ?? true,
    });
    const report = analyzeNormalizedReport(normalized, {
      ...options,
      inputFileName: p.fileName,
    });
    return { input: p, normalized, report, idx };
  });

  const baseline = analyzedEntries[0];
  if (!baseline) {
    throw new CliUsageError('No profiles available for comparison.');
  }

  const comparabilityWarnings: string[] = [];
  const collectionNames = new Set(
    analyzedEntries
      .map((e) => e.report.input.collectionName)
      .filter((n): n is string => typeof n === 'string' && n.length > 0),
  );
  const collectionIds = new Set(
    analyzedEntries
      .map((e) => e.normalized.collectionId)
      .filter((id): id is string => typeof id === 'string' && id.length > 0),
  );
  const missingCollectionMetadataCount = analyzedEntries.filter(
    (e) => !e.report.input.collectionName && !e.normalized.collectionId,
  ).length;

  const hasCollectionMismatch =
    collectionNames.size > 1 ||
    collectionIds.size > 1 ||
    (missingCollectionMetadataCount > 0 && missingCollectionMetadataCount < analyzedEntries.length);

  if (hasCollectionMismatch) {
    const labelList = analyzedEntries.map(
      (e) => e.report.input.collectionName ?? e.normalized.collectionId ?? '<unspecified>',
    );
    const msg = `Profiles executed different collections: ${Array.from(new Set(labelList)).join(' vs ')}.`;
    if (options.strictCompare) {
      throw new CliUsageError(`Strict compare aborted: ${msg}`);
    }
    comparabilityWarnings.push(msg);
  } else if (missingCollectionMetadataCount === analyzedEntries.length) {
    comparabilityWarnings.push(
      'Collection name/ID metadata is absent across all profiles; collection identity could not be independently verified.',
    );
  }

  const maxExec = Math.max(...analyzedEntries.map((e) => e.report.metrics.totalExecutions));
  const minExec = Math.min(...analyzedEntries.map((e) => e.report.metrics.totalExecutions));
  const maxWithResp = Math.max(
    ...analyzedEntries.map((e) => e.report.metrics.executionsWithResponse),
  );
  if (maxExec > 0 && (maxExec - minExec) / maxExec > 0.05) {
    comparabilityWarnings.push(
      `Total execution count differs across profiles (${String(minExec)} to ${String(maxExec)}). Lower 429 counts on shorter/aborted runs must not be interpreted as pacing improvement.`,
    );
  }

  const zeroResponseProfiles = analyzedEntries.filter(
    (e) => e.report.metrics.totalExecutions > 0 && e.report.metrics.executionsWithResponse === 0,
  );
  if (zeroResponseProfiles.length > 0) {
    comparabilityWarnings.push(
      `Profile(s) ${zeroResponseProfiles.map((e) => `"${e.input.label}"`).join(', ')} received zero HTTP responses (all requests failed at transport layer); 0 HTTP 429 counts do not indicate safe pacing.`,
    );
  }

  const abortedProfiles = analyzedEntries.filter((e) => e.normalized.hasFatalRunError);
  if (abortedProfiles.length > 0) {
    comparabilityWarnings.push(
      `Profile(s) ${abortedProfiles.map((e) => `"${e.input.label}"`).join(', ')} reported fatal run errors / incomplete execution.`,
    );
  }

  const environments = new Set(
    analyzedEntries
      .map((e) => e.input.environmentName ?? e.report.input.environmentName)
      .filter((n): n is string => typeof n === 'string' && n.length > 0),
  );
  if (environments.size > 1) {
    comparabilityWarnings.push(
      `Profiles span multiple environment labels (${Array.from(environments).join(' vs ')}); quotas may differ across environments.`,
    );
  }

  const missingDelayCount = analyzedEntries.filter(
    (e) => e.input.delayRequestMs === undefined || e.input.delayRequestMs === null,
  ).length;
  if (missingDelayCount > 0) {
    comparabilityWarnings.push(
      `${String(missingDelayCount)} profile(s) lack explicit delay metadata (use --profile to label known --delay-request values).`,
    );
  }

  const summaries: ComparisonProfileSummary[] = analyzedEntries.map(
    ({ input, normalized, report, idx }) => {
      const isBaseline = idx === 0;
      const baseCount = baseline.report.metrics.rateLimitedCount;
      const baseDur = baseline.report.metrics.runDurationMs;
      const currDur = report.metrics.runDurationMs;
      return {
        profileIndex: idx,
        label: input.label,
        fileName: input.fileName,
        adapter: report.input.adapter,
        collectionName: report.input.collectionName,
        environmentName: input.environmentName ?? report.input.environmentName,
        identityLabel: input.identityLabel ?? null,
        runnerType:
          input.runnerType ??
          (report.input.adapter === 'postman-cli-json'
            ? 'postman-cli'
            : report.input.adapter === 'bruno-json'
              ? 'bruno'
              : report.input.adapter === 'har-json'
                ? 'har'
                : 'newman'),
        delayRequestMs: input.delayRequestMs ?? null,
        concurrency: input.concurrency ?? null,
        totalExecutions: report.metrics.totalExecutions,
        executionsWithResponse: report.metrics.executionsWithResponse,
        transportErrorCount: report.metrics.transportErrorCount,
        rateLimitedCount: report.metrics.rateLimitedCount,
        rateLimitedPercent: report.metrics.rateLimitedPercent,
        suspectedThrottleCount: report.metrics.suspectedThrottleCount,
        runDurationMs: currDur,
        incompleteOrAborted:
          normalized.hasFatalRunError ||
          (maxExec > 0 && report.metrics.totalExecutions < maxExec * 0.95) ||
          (report.metrics.totalExecutions > 0 && report.metrics.executionsWithResponse === 0) ||
          (maxWithResp > 0 && report.metrics.executionsWithResponse < maxWithResp * 0.5),
        delta429FromBaseline: isBaseline ? null : report.metrics.rateLimitedCount - baseCount,
        deltaDurationMsFromBaseline:
          isBaseline || baseDur === null || currDur === null ? null : currDur - baseDur,
      };
    },
  );

  const findings: DiagnosticFinding[] = [];
  const recommendations: DiagnosticRecommendation[] = [];

  const comparable = comparabilityWarnings.every(
    (w) =>
      !w.includes('different collections') &&
      !w.includes('Total execution count differs') &&
      !w.includes('zero HTTP responses'),
  );

  const nonBase = summaries.slice(1);
  const improved = nonBase.filter(
    (s) => (s.delta429FromBaseline ?? 0) < 0 && !s.incompleteOrAborted,
  );
  const regressed = nonBase.filter(
    (s) =>
      (s.delta429FromBaseline ?? 0) > 0 &&
      baseline.report.metrics.rateLimitedCount === 0 &&
      !s.incompleteOrAborted,
  );
  const stagnant = nonBase.filter(
    (s) =>
      (s.delta429FromBaseline ?? 0) >= 0 &&
      baseline.report.metrics.rateLimitedCount > 0 &&
      !s.incompleteOrAborted,
  );
  const anyThrottleObserved = summaries.some(
    (s) => s.rateLimitedCount > 0 || s.suspectedThrottleCount > 0,
  );
  const anyIncomplete = summaries.some((s) => s.incompleteOrAborted);

  // Check conflicting variance between profiles sharing identical known delay
  const delayBuckets = new Map<number, number[]>();
  for (const s of summaries) {
    if (s.delayRequestMs !== null && !s.incompleteOrAborted) {
      const list = delayBuckets.get(s.delayRequestMs) ?? [];
      list.push(s.rateLimitedCount);
      delayBuckets.set(s.delayRequestMs, list);
    }
  }
  for (const [delayVal, counts] of delayBuckets.entries()) {
    if (counts.length > 1 && Math.max(...counts) !== Math.min(...counts)) {
      findings.push({
        category: 'timing_and_burst',
        confidence: 'possible_interpretation',
        message: `Repeated runs at identical ${String(delayVal)} ms delay produced divergent 429 counts (${counts.join(', ')}), indicating external quota noise, shared identity contention, or time-of-day variance.`,
      });
    }
  }

  if (improved.length > 0) {
    const best = [...improved].sort((a, b) => {
      if (a.rateLimitedCount !== b.rateLimitedCount) {
        return a.rateLimitedCount - b.rateLimitedCount;
      }
      return (
        (a.runDurationMs ?? Number.MAX_SAFE_INTEGER) - (b.runDurationMs ?? Number.MAX_SAFE_INTEGER)
      );
    })[0];

    if (best) {
      const durDeltaText =
        best.deltaDurationMsFromBaseline !== null
          ? `, changing run duration by ${(best.deltaDurationMsFromBaseline / 1000).toFixed(1)}s`
          : '';
      findings.push({
        category: 'rate_limit_occurrence',
        confidence: comparable ? 'strong_supporting_evidence' : 'possible_interpretation',
        message: `Profile "${best.label}" (${best.delayRequestMs !== null ? `${String(best.delayRequestMs)} ms delay` : 'delay unspecified'}) reduced HTTP 429 count from ${String(summaries[0]?.rateLimitedCount ?? 0)} to ${String(best.rateLimitedCount)}${durDeltaText}.`,
      });
      recommendations.push({
        basis: comparable ? 'empirical' : 'insufficient_evidence',
        confidence: comparable ? 'strong_supporting_evidence' : 'insufficient_evidence',
        summary: comparable
          ? `Empirical comparison indicates "${best.label}" reduced throttling without truncating coverage; verify whether host/folder-scoped delays or retry backoff yield the same 429 reduction at lower total CI duration.`
          : 'Profiles were not fully comparable (collection or execution count differed); standardize collection & iteration count before selecting CI pacing settings.',
        suggestedCommands: [],
      });
    }
  } else if (stagnant.length > 0) {
    findings.push({
      category: 'rate_limit_occurrence',
      confidence: 'confirmed_observation',
      message: `Adding delay across compared profiles did not reduce HTTP 429 occurrences compared to "${baseline.input.label}".`,
    });
    recommendations.push({
      basis: 'empirical',
      confidence: 'possible_interpretation',
      summary:
        'Flat 429 counts despite increased delay suggest limits may depend on daily/monthly quotas, shared CI runner IP, token concurrency, or endpoint cost rather than simple inter-request pacing.',
      suggestedCommands: [],
    });
  } else if (regressed.length > 0) {
    const worst = [...regressed].sort((a, b) => b.rateLimitedCount - a.rateLimitedCount)[0];
    findings.push({
      category: 'rate_limit_occurrence',
      confidence: comparable ? 'strong_supporting_evidence' : 'possible_interpretation',
      message: `HTTP 429 throttling regressed compared to "${baseline.input.label}" (0 -> ${String(worst?.rateLimitedCount ?? 0)} 429 response(s) in "${worst?.label ?? 'comparison profile'}").`,
    });
    recommendations.push({
      basis: comparable ? 'empirical' : 'insufficient_evidence',
      confidence: comparable ? 'strong_supporting_evidence' : 'insufficient_evidence',
      summary:
        'Comparison run(s) triggered HTTP 429 throttling that was absent in the baseline; verify whether reduced delay, higher concurrency, or shared quota exhaustion caused the regression.',
      suggestedCommands: [],
    });
  } else if (!anyThrottleObserved && !anyIncomplete) {
    recommendations.push({
      basis: 'empirical',
      confidence: 'confirmed_observation',
      summary: 'No HTTP 429 throttling observed in baseline or comparison runs.',
      suggestedCommands: [],
    });
  } else {
    recommendations.push({
      basis: 'insufficient_evidence',
      confidence: 'insufficient_evidence',
      summary:
        'Comparison lacks complete, comparable runs with valid HTTP responses to isolate an empirical pacing conclusion.',
      suggestedCommands: [],
    });
  }

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    comparable,
    comparabilityWarnings,
    profiles: summaries,
    findings,
    recommendations,
  };
}
