import type {
  AnalyzedExecution,
  DiagnosticFinding,
  DiagnosticRecommendation,
  EndpointBreakdownEntry,
  FolderBreakdownEntry,
  HostBreakdownEntry,
  LatencyDistribution,
  RateLimitIncidentCluster,
  RateLimitQuotaSummaryEntry,
  RateLimitTriggerInfo,
  ReliabilityMetrics,
  ReportAdapterId,
  RetryAfterSummary,
  TimingPrecision,
} from '../domain/types.js';

export function buildSingleRunDiagnostics(context: {
  metrics: ReliabilityMetrics;
  trigger: RateLimitTriggerInfo | null;
  incidents: RateLimitIncidentCluster[];
  hosts: HostBreakdownEntry[];
  endpoints: EndpointBreakdownEntry[];
  folders: FolderBreakdownEntry[];
  retryAfter: RetryAfterSummary;
  quotaTelemetry?: RateLimitQuotaSummaryEntry[];
  rateLimitedLatency: LatencyDistribution;
  timingPrecision: TimingPrecision;
  headersOmittedSuspected: boolean;
  analyzedExecutions: AnalyzedExecution[];
  adapter?: ReportAdapterId;
  inputFileName?: string;
}): { findings: DiagnosticFinding[]; recommendations: DiagnosticRecommendation[] } {
  const findings: DiagnosticFinding[] = [];
  const recommendations: DiagnosticRecommendation[] = [];
  const { metrics, trigger, incidents, hosts, endpoints, retryAfter } = context;

  if (metrics.totalExecutions === 0) {
    findings.push({
      category: 'missing_evidence',
      confidence: 'insufficient_evidence',
      message: 'The execution report contains zero recorded request executions.',
    });
    recommendations.push({
      basis: 'insufficient_evidence',
      confidence: 'insufficient_evidence',
      summary:
        'Verify the Postman CLI or Newman run actually executed requests before re-running inspection.',
      suggestedCommands: [],
    });
    return { findings, recommendations };
  }

  if (metrics.rateLimitedCount === 0 && metrics.suspectedThrottleCount === 0) {
    findings.push({
      category: 'rate_limit_occurrence',
      confidence: 'confirmed_observation',
      message: `No HTTP 429 or throttle-annotated responses were observed across ${String(metrics.executionsWithResponse)} HTTP responses.`,
    });
  }

  if (metrics.rateLimitedCount > 0 && trigger) {
    findings.push({
      category: 'rate_limit_occurrence',
      confidence: 'confirmed_observation',
      message: `Observed ${String(metrics.rateLimitedCount)} HTTP 429 response(s) (${metrics.rateLimitedPercent.toFixed(2)}% of HTTP responses). First 429 occurred at execution #${String(trigger.executionIndex)} (iteration ${String(trigger.iteration + 1)}) on ${trigger.endpointKey}.`,
    });

    const throttledHosts = hosts.filter((h) => h.rateLimitedCount > 0);
    if (throttledHosts.length === 1 && throttledHosts[0]) {
      const hostCountMsg =
        hosts.length > 1
          ? `All HTTP 429 responses were concentrated on a single host (${throttledHosts[0].host}); the remaining ${String(hosts.length - 1)} host(s) in the report experienced 0 429 responses.`
          : `All HTTP 429 responses occurred on the sole observed host (${throttledHosts[0].host}).`;
      findings.push({
        category: 'scope_concentration',
        confidence: 'confirmed_observation',
        message: hostCountMsg,
      });
    } else if (throttledHosts.length > 1) {
      const topHosts = throttledHosts
        .slice(0, 3)
        .map((h) => `${h.host} (${String(h.rateLimitedCount)})`)
        .join(', ');
      findings.push({
        category: 'scope_concentration',
        confidence: 'confirmed_observation',
        message: `HTTP 429 responses were distributed across ${String(metrics.affectedHostCount)} hosts: ${topHosts}.`,
      });
    }

    const longestStreak = incidents.reduce((max, c) => Math.max(max, c.streakLength), 0);
    if (incidents.length > 0) {
      findings.push({
        category: 'timing_and_burst',
        confidence: 'confirmed_observation',
        message: `Grouped 429 occurrences into ${String(incidents.length)} sequential incident cluster(s) (longest contiguous 429 streak: ${String(longestStreak)}).`,
      });
    }

    if (context.rateLimitedLatency.avgMs !== null && context.rateLimitedLatency.avgMs < 50) {
      findings.push({
        category: 'timing_and_burst',
        confidence: 'possible_interpretation',
        message: `Average HTTP 429 response latency is fast (${String(context.rateLimitedLatency.avgMs)} ms), which is consistent with edge gateway / WAF throttling prior to heavy backend processing (verify gateway rules to confirm).`,
      });
    }
  }

  if (metrics.suspectedThrottleCount > 0) {
    findings.push({
      category: 'suspected_non_429',
      confidence: 'strong_supporting_evidence',
      message: `Detected ${String(metrics.suspectedThrottleCount)} HTTP 403/503 response(s) carrying Retry-After or zero-remaining quota headers (reported separately from HTTP 429 counts).`,
    });
  }

  const hasMetaHeaders = context.analyzedExecutions.some((e) => e.rateLimitMetadata.length > 0);

  if (context.headersOmittedSuspected) {
    findings.push({
      category: 'missing_evidence',
      confidence: 'insufficient_evidence',
      message:
        'All HTTP responses lacked headers; report may have been generated with "--reporter-json-omitHeaders". Rate-limit header policy cannot be inspected from this file.',
    });
  } else if (metrics.rateLimitedCount > 0 && retryAfter.validCount === 0 && !hasMetaHeaders) {
    findings.push({
      category: 'header_telemetry',
      confidence: 'insufficient_evidence',
      message:
        'HTTP 429 responses did not contain parseable Retry-After, RateLimit, or X-RateLimit-* headers; server quota limits and reset windows remain unknown.',
    });
  } else if (retryAfter.validCount > 0) {
    findings.push({
      category: 'header_telemetry',
      confidence: 'confirmed_observation',
      message: `Valid Retry-After headers present on ${String(retryAfter.validCount)}/${String(metrics.rateLimitedCount)} 429 response(s) (min: ${String(retryAfter.minSeconds ?? 0)}s, median: ${String(retryAfter.medianSeconds ?? 0)}s, max: ${String(retryAfter.maxSeconds ?? 0)}s).`,
    });
  }

  if (context.timingPrecision === 'run_bounded_only') {
    findings.push({
      category: 'missing_evidence',
      confidence: 'insufficient_evidence',
      message:
        'Report contains run boundary timestamps and per-request response durations only (no per-request start timestamps); exact client inter-request pacing intervals could not be measured.',
    });
  }

  // Calibrated recommendations
  const isHar = context.adapter === 'har-json';
  const isBruno = context.adapter === 'bruno-json';
  const runnerPrefix =
    context.adapter === 'newman-json'
      ? 'newman run collection.json'
      : isBruno
        ? 'bru run'
        : 'postman collection run collection.json';
  const delayFlag = isBruno ? '--delay' : '--delay-request';
  const exportFlags = isBruno ? '--reporter-json' : '-r cli,json --reporter-json-export';
  const baselineFile = context.inputFileName ?? 'report.json';
  const quotaItems = context.quotaTelemetry ?? [];
  const quotaWindowHint = quotaItems.find(
    (q) => q.windowSeconds !== undefined || q.maxResetSecondsEstimate !== undefined,
  );

  if (context.headersOmittedSuspected) {
    recommendations.push({
      basis: 'insufficient_evidence',
      confidence: 'insufficient_evidence',
      summary: isHar
        ? 'All HTTP responses in the HAR capture lacked headers; export "Save all as HAR with content" / full response headers so Retry-After and RateLimit-* headers can be evaluated.'
        : 'Re-generate the JSON report without omitting response headers so Retry-After and RateLimit-* headers can be evaluated.',
      suggestedCommands: isHar
        ? []
        : isBruno
          ? ['bru run --reporter-json report.json']
          : [
              'postman collection run collection.json -r cli,json --reporter-json-export report.json',
            ],
    });
  } else if (
    metrics.rateLimitedCount > 0 &&
    retryAfter.validCount > 0 &&
    retryAfter.medianSeconds !== null
  ) {
    const topFolder = context.folders[0]?.folderLabel;
    const topEndpoint = endpoints[0]?.endpointKey;
    const scopeNote = topEndpoint
      ? `Primary trigger: ${topEndpoint}${topFolder && topFolder !== '<collection-root>' ? ` (folder: ${topFolder})` : ''}.`
      : '';
    const candidateDelayMs = Math.min(
      5000,
      Math.max(
        100,
        Math.round((retryAfter.medianSeconds * 1000) / Math.max(1, metrics.rateLimitedCount)),
      ),
    );
    const delayFile = `delay-${String(candidateDelayMs)}.json`;
    recommendations.push({
      basis: 'evidence_based',
      confidence: 'confirmed_observation',
      summary: isHar
        ? `Server returned explicit Retry-After guidance (median ${String(retryAfter.medianSeconds)}s, max ${String(retryAfter.maxSeconds ?? retryAfter.medianSeconds)}s). Honor Retry-After backoff in client fetch/retry logic or throttle bursts toward the affected endpoint. ${scopeNote}`.trim()
        : `Server returned explicit Retry-After guidance (median ${String(retryAfter.medianSeconds)}s, max ${String(retryAfter.maxSeconds ?? retryAfter.medianSeconds)}s). Respect server cooldown windows in runner/retry logic or run a controlled pacing experiment targeting the affected host/folder rather than inflating global collection delays unnecessarily. ${scopeNote}`.trim(),
      suggestedCommands: isHar
        ? []
        : [
            `${runnerPrefix} ${delayFlag} ${String(candidateDelayMs)} ${exportFlags} ${delayFile}`,
            `rate-inspect compare ${baselineFile} ${delayFile} --profile 0:delay=0 --profile 1:delay=${String(candidateDelayMs)}`,
          ],
    });
  } else if (metrics.rateLimitedCount > 0 || metrics.suspectedThrottleCount > 0) {
    const quotaDetail = quotaWindowHint
      ? ` Observed quota header telemetry (${quotaWindowHint.providerHint ?? quotaWindowHint.family}${quotaWindowHint.windowSeconds !== undefined ? `, window=${String(quotaWindowHint.windowSeconds)}s` : ''}${quotaWindowHint.maxResetSecondsEstimate !== undefined ? `, maxReset=${String(quotaWindowHint.maxResetSecondsEstimate)}s` : ''}) still requires empirical validation across fixed pacing intervals.`
      : '';
    recommendations.push({
      basis: 'insufficient_evidence',
      confidence: 'insufficient_evidence',
      summary: isHar
        ? `HAR capture showed throttling without explicit Retry-After wait durations.${quotaDetail} Throttle burst concurrency or inspect gateway quota configuration directly.`
        : `A single report without explicit Retry-After wait durations cannot establish a safe fixed request delay.${quotaDetail} Capture 2+ controlled runs with known ${delayFlag} values and compare trade-offs empirically.`,
      suggestedCommands: isHar
        ? []
        : [
            `${runnerPrefix} ${delayFlag} 250 ${exportFlags} delay-250.json`,
            `${runnerPrefix} ${delayFlag} 500 ${exportFlags} delay-500.json`,
            `rate-inspect compare ${baselineFile} delay-250.json delay-500.json --profile 0:delay=0 --profile 1:delay=250 --profile 2:delay=500`,
          ],
    });
  }

  return { findings, recommendations };
}
