import type { PacingComparisonReport, RateLimitAnalysisReport } from '../domain/types.js';
import {
  DEFAULT_MAX_DISPLAY,
  escapeMdText,
  formatDurationMs,
  formatInlineCode,
  formatTableCodeCell,
  sliceForDisplay,
} from './format-helpers.js';

export interface MarkdownRenderOptions {
  maxDisplay?: number;
}

export function renderMarkdownReport(
  report: RateLimitAnalysisReport,
  options: MarkdownRenderOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];

  lines.push('# API Rate Limit Diagnostic Report');
  lines.push('');
  lines.push(
    `**Report:** ${formatInlineCode(report.input.fileName)} | **Adapter:** ${formatInlineCode(report.input.adapter)} | **Collection:** ${report.input.collectionName ? formatInlineCode(report.input.collectionName) : '_unspecified_'} | **Schema:** \`v${report.schemaVersion}\``,
  );
  lines.push('');

  lines.push('## Execution & Rate-Limit Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Total executions | ${String(metrics.totalExecutions)} |`);
  lines.push(`| Executions with HTTP response | ${String(metrics.executionsWithResponse)} |`);
  lines.push(`| Transport / network errors | ${String(metrics.transportErrorCount)} |`);
  lines.push(`| HTTP 429 Too Many Requests | ${String(metrics.rateLimitedCount)} |`);
  lines.push(`| HTTP 429 rate (of HTTP responses) | ${metrics.rateLimitedPercent.toFixed(2)}% |`);
  lines.push(
    `| Suspected throttling (403/503 w/ headers) | ${String(metrics.suspectedThrottleCount)} |`,
  );
  lines.push(`| Affected hosts | ${String(metrics.affectedHostCount)} |`);
  lines.push(`| Affected endpoints | ${String(metrics.affectedEndpointCount)} |`);
  lines.push(`| Affected collection folders | ${String(metrics.affectedFolderCount)} |`);
  lines.push(`| Run duration | ${formatDurationMs(metrics.runDurationMs)} |`);
  lines.push(
    `| Retry-After coverage (on 429) | ${metrics.retryAfterCoveragePercent.toFixed(2)}% |`,
  );
  lines.push('');

  lines.push('## HTTP Status Distribution');
  lines.push('');
  lines.push('| Classification | Count |');
  lines.push('| --- | ---: |');
  for (const [cls, count] of Object.entries(report.statusDistribution)) {
    if (count > 0 || cls === 'rate_limited_429') {
      lines.push(`| ${formatTableCodeCell(cls)} | ${String(count)} |`);
    }
  }
  lines.push('');

  if (report.firstRateLimitTrigger) {
    const t = report.firstRateLimitTrigger;
    lines.push('## First Rate-Limit Trigger');
    lines.push('');
    lines.push(
      `- **Execution index:** #${String(t.executionIndex)} (Iteration ${String(t.iteration + 1)}, ${String(t.requestsBeforeTrigger)} request(s) before trigger)`,
    );
    lines.push(`- **Endpoint:** ${formatInlineCode(t.endpointKey)}`);
    lines.push(`- **Folder:** ${formatInlineCode(t.folderLabel)}`);
    lines.push(`- **Request name:** ${escapeMdText(t.requestName)}`);
    if (t.retryAfterWaitSeconds !== null) {
      lines.push(`- **Retry-After:** ${String(t.retryAfterWaitSeconds)}s`);
    }
    lines.push('');
  }

  if (report.affectedHosts.length > 0) {
    const { visible } = sliceForDisplay(report.affectedHosts, maxDisplay);
    lines.push('## Host Breakdown');
    lines.push('');
    lines.push(
      '| Host | Executions | HTTP 429 | 429 Rate | Suspected (403/503) | Retry-After | RateLimit Headers |',
    );
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const h of visible) {
      lines.push(
        `| ${formatTableCodeCell(h.host)} | ${String(h.totalExecutions)} | ${String(h.rateLimitedCount)} | ${h.rateLimitedPercent.toFixed(2)}% | ${String(h.suspectedThrottleCount)} | ${String(h.retryAfterCount)} | ${String(h.metadataHeaderCount)} |`,
      );
    }
    lines.push('');
  }

  if (report.affectedEndpoints.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.affectedEndpoints, maxDisplay);
    lines.push('## Affected Endpoints');
    lines.push('');
    lines.push(
      '| Endpoint | Bucket | Folder | HTTP 429 | 429 Rate | First Index | Retry-After (s) |',
    );
    lines.push('| --- | --- | --- | ---: | ---: | ---: | --- |');
    for (const ep of visible) {
      const waits =
        ep.retryAfterValuesSeconds.length > 0 ? ep.retryAfterValuesSeconds.join(', ') : '-';
      lines.push(
        `| ${formatTableCodeCell(ep.endpointKey)} | ${escapeMdText(ep.bucketKey)} | ${escapeMdText(ep.sampleFolder)} | ${String(ep.rateLimitedCount)} | ${ep.rateLimitedPercent.toFixed(2)}% | ${ep.firstTriggerIndex !== null ? String(ep.firstTriggerIndex) : '-'} | ${escapeMdText(waits)} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(
        `_Showing first ${String(visible.length)} of ${String(report.affectedEndpoints.length)} endpoints._`,
      );
    }
    lines.push('');
  }

  if (report.affectedFolders.length > 0) {
    const { visible } = sliceForDisplay(report.affectedFolders, maxDisplay);
    lines.push('## Affected Collection Folders');
    lines.push('');
    lines.push('| Folder | Executions | HTTP 429 | 429 Rate | Share of All 429s |');
    lines.push('| --- | ---: | ---: | ---: | ---: |');
    for (const f of visible) {
      lines.push(
        `| ${escapeMdText(f.folderLabel)} | ${String(f.totalExecutions)} | ${String(f.rateLimitedCount)} | ${f.rateLimitedPercent.toFixed(2)}% | ${f.shareOfAll429Percent.toFixed(1)}% |`,
      );
    }
    lines.push('');
  }

  if (report.retryAfterSummary.presentCount > 0) {
    const ra = report.retryAfterSummary;
    lines.push('## Retry-After Summary');
    lines.push('');
    lines.push(
      `Observed on **${String(ra.presentCount)}** 429 response(s) (${String(ra.validCount)} valid, ${String(ra.invalidCount)} invalid, ${String(ra.pastHttpDateCount)} past HTTP-date). Min: **${ra.minSeconds !== null ? `${String(ra.minSeconds)}s` : 'n/a'}**, Median: **${ra.medianSeconds !== null ? `${String(ra.medianSeconds)}s` : 'n/a'}**, Max: **${ra.maxSeconds !== null ? `${String(ra.maxSeconds)}s` : 'n/a'}**.`,
    );
    lines.push('');
  }

  if (report.incidents.length > 0) {
    const { visible } = sliceForDisplay(report.incidents, maxDisplay);
    lines.push('## Incident Clusters');
    lines.push('');
    lines.push('| Incident | Exec Range | Streak | Iteration(s) | Retry-After (s) |');
    lines.push('| ---: | --- | ---: | --- | --- |');
    for (const c of visible) {
      const waits = c.validRetryAfterSeconds.length > 0 ? c.validRetryAfterSeconds.join(', ') : '-';
      lines.push(
        `| #${String(c.incidentNumber)} | #${String(c.startIndex)}–#${String(c.endIndex)} | ${String(c.streakLength)} | ${escapeMdText(c.iterationRange)} | ${escapeMdText(waits)} |`,
      );
    }
    lines.push('');
  }

  if (report.quotaTelemetry.length > 0) {
    lines.push('## Quota & Header Telemetry');
    lines.push('');
    lines.push(
      '| Source | Resource / Policy | Observed | Exhausted | Limit | Min Remaining | Window |',
    );
    lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
    for (const q of report.quotaTelemetry) {
      const source = q.providerHint ?? q.family;
      const scope = [q.resource, q.policyName].filter(Boolean).join(' / ') || '-';
      const limitStr =
        q.minLimit !== undefined
          ? q.minLimit === q.maxLimit
            ? String(q.minLimit)
            : `${String(q.minLimit)}–${String(q.maxLimit)}`
          : '-';
      const remStr = q.minRemaining !== undefined ? String(q.minRemaining) : '-';
      const winStr = q.windowSeconds !== undefined ? `${String(q.windowSeconds)}s` : '-';
      lines.push(
        `| ${formatTableCodeCell(source)} | ${escapeMdText(scope)} | ${String(q.observationCount)} | ${String(q.exhaustedCount)} | ${escapeMdText(limitStr)} | ${escapeMdText(remStr)} | ${escapeMdText(winStr)} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Diagnostic Findings & Confidence');
  lines.push('');
  for (const f of report.findings) {
    lines.push(`- ${formatInlineCode(f.confidence)} ${escapeMdText(f.message)}`);
  }
  lines.push('');

  if (report.recommendations.length > 0) {
    lines.push('## Recommended Next Steps');
    lines.push('');
    for (const r of report.recommendations) {
      lines.push(
        `- **Basis: ${formatInlineCode(r.basis)}** (${formatInlineCode(r.confidence)}): ${escapeMdText(r.summary)}`,
      );
      for (const cmd of r.suggestedCommands) {
        lines.push(`  - \`${cmd}\``);
      }
    }
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push('## Warnings');
    lines.push('');
    for (const w of report.warnings) {
      lines.push(`- ${escapeMdText(w)}`);
    }
    lines.push('');
  }

  if (report.qualityGate.configured) {
    lines.push('## Quality Gate');
    lines.push('');
    lines.push(`Overall status: **${report.qualityGate.passed ? 'PASSED' : 'FAILED'}**`);
    lines.push('');
    lines.push('| Rule | Status | Actual | Threshold | Details |');
    lines.push('| --- | --- | ---: | ---: | --- |');
    for (const c of report.qualityGate.checks) {
      lines.push(
        `| ${formatTableCodeCell(c.rule)} | ${c.passed ? 'PASS' : 'FAIL'} | ${String(c.actual)} | ${String(c.threshold)} | ${escapeMdText(c.message)} |`,
      );
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

export function renderComparisonMarkdownReport(report: PacingComparisonReport): string {
  const lines: string[] = [];
  lines.push('# API Rate Limit Pacing Profile Comparison');
  lines.push('');
  lines.push(
    `**Comparable:** ${report.comparable ? 'Yes' : 'With caveats'} | **Schema:** \`v${report.schemaVersion}\``,
  );
  lines.push('');
  lines.push(
    '| Profile | File | Delay | Env | Executions | HTTP 429 | 429 Rate | Duration | Δ 429 | Δ Duration | Status |',
  );
  lines.push('| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |');
  for (const p of report.profiles) {
    const delay = p.delayRequestMs !== null ? `${String(p.delayRequestMs)}ms` : 'unknown';
    const d429 =
      p.delta429FromBaseline === null
        ? 'baseline'
        : p.delta429FromBaseline > 0
          ? `+${String(p.delta429FromBaseline)}`
          : String(p.delta429FromBaseline);
    const dDur =
      p.deltaDurationMsFromBaseline === null
        ? 'baseline'
        : `${p.deltaDurationMsFromBaseline >= 0 ? '+' : ''}${formatDurationMs(p.deltaDurationMsFromBaseline)}`;
    lines.push(
      `| ${escapeMdText(p.label)} | ${formatTableCodeCell(p.fileName)} | ${delay} | ${escapeMdText(p.environmentName ?? '-')} | ${String(p.totalExecutions)} | ${String(p.rateLimitedCount)} | ${p.rateLimitedPercent.toFixed(2)}% | ${formatDurationMs(p.runDurationMs)} | ${d429} | ${dDur} | ${p.incompleteOrAborted ? 'INCOMPLETE' : 'OK'} |`,
    );
  }
  lines.push('');

  if (report.comparabilityWarnings.length > 0) {
    lines.push('## Comparability Warnings');
    lines.push('');
    for (const w of report.comparabilityWarnings) {
      lines.push(`- ${escapeMdText(w)}`);
    }
    lines.push('');
  }

  lines.push('## Findings & Recommendations');
  lines.push('');
  for (const f of report.findings) {
    lines.push(`- ${formatInlineCode(f.confidence)} ${escapeMdText(f.message)}`);
  }
  for (const r of report.recommendations) {
    lines.push(`- **${formatInlineCode(r.basis)}**: ${escapeMdText(r.summary)}`);
  }
  lines.push('');

  return `${lines.join('\n')}\n`;
}
