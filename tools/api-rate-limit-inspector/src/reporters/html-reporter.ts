import type { PacingComparisonReport, RateLimitAnalysisReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY, formatDurationMs, sliceForDisplay } from './format-helpers.js';

export interface HtmlRenderOptions {
  maxDisplay?: number;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SHARED_CSS = `
  :root {
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-2: #0b1220;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #34d399;
    --red: #f87171;
    --yellow: #fbbf24;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 28px 20px 48px;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container { max-width: 1180px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 16px;
    align-items: flex-start; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px;
  }
  h1 { margin: 0 0 6px; font-size: 1.5rem; }
  h2 { font-size: 1.1rem; margin: 28px 0 12px; color: var(--accent); }
  .meta { display: flex; flex-wrap: wrap; gap: 8px; font-size: 0.85rem; color: var(--muted); }
  .pill {
    background: var(--surface); border: 1px solid var(--border); border-radius: 999px;
    padding: 3px 10px; font-size: 0.8rem;
  }
  .badge-pass { color: var(--green); border-color: var(--green); font-weight: 600; }
  .badge-fail { color: var(--red); border-color: var(--red); font-weight: 600; }
  .badge-warn { color: var(--yellow); border-color: var(--yellow); font-weight: 600; }
  .kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 20px;
  }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .kpi .label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .value { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
  .val-red { color: var(--red); }
  .val-green { color: var(--green); }
  .val-yellow { color: var(--yellow); }
  .panel {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px;
  }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; }
  th { color: var(--muted); font-weight: 600; background: var(--surface-2); }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
  code { background: var(--surface-2); padding: 2px 5px; border-radius: 4px; font-size: 0.83rem; word-break: break-all; }
  pre {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; overflow-x: auto; font-size: 0.82rem; color: #cbd5e1;
  }
  .timeline-bar {
    position: relative; height: 22px; background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 6px; overflow: hidden; margin: 10px 0 8px;
  }
  .timeline-seg {
    position: absolute; top: 0; bottom: 0; background: var(--red); opacity: 0.88; min-width: 3px;
  }
  ul { margin: 8px 0 0 18px; padding: 0; }
  li { margin: 6px 0; }
  .note { color: var(--muted); font-size: 0.85rem; }
`;

function wrapHtmlDocument(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>${SHARED_CSS}</style>
</head>
<body>
  <div class="container">
    ${bodyHtml}
  </div>
</body>
</html>
`;
}

function buildBackoffSnippet(report: RateLimitAnalysisReport): string {
  const waitSec = report.retryAfterSummary.medianSeconds ?? 2;
  if (report.input.adapter === 'bruno-json') {
    return `// Run Bruno CLI with empirical pacing delay:
bru run --delay ${String(Math.min(5000, Math.max(250, Math.round(waitSec * 250))))} --reporter-json paced.json`;
  }
  return `// Postman / Newman Post-response script or client retry helper:
if (pm.response.code === 429) {
  const retryAfter = Number(pm.response.headers.get('Retry-After')) || ${String(waitSec)};
  console.warn(\`HTTP 429 on \${pm.info.requestName}; suggested cooldown: \${retryAfter}s\`);
}`;
}

export function renderHtmlReport(
  report: RateLimitAnalysisReport,
  options: HtmlRenderOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;

  const gatePill = !report.qualityGate.configured
    ? `<span class="pill">Quality Gate: Not Configured</span>`
    : report.qualityGate.passed
      ? `<span class="pill badge-pass">Quality Gate: PASSED</span>`
      : `<span class="pill badge-fail">Quality Gate: FAILED</span>`;

  const timelineHtml =
    metrics.totalExecutions > 0 && report.incidents.length > 0
      ? `<div class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong>HTTP 429 Burst Timeline (Exec #0 .. #${String(metrics.totalExecutions - 1)})</strong>
            <span class="note">${String(report.incidents.length)} incident cluster(s)</span>
          </div>
          <div class="timeline-bar" aria-label="HTTP 429 incident timeline">
            ${report.incidents
              .map((c) => {
                const leftPct = (c.startIndex / metrics.totalExecutions) * 100;
                const widthPct = (c.streakLength / metrics.totalExecutions) * 100;
                return `<div class="timeline-seg" style="left:${leftPct.toFixed(2)}%;width:${Math.max(0.5, widthPct).toFixed(2)}%" title="${escapeHtml(`Incident #${String(c.incidentNumber)}: exec #${String(c.startIndex)}-#${String(c.endIndex)} (streak ${String(c.streakLength)})`)}"></div>`;
              })
              .join('')}
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th class="num">#</th><th>Exec Range</th><th class="num">Streak</th><th>Iteration(s)</th><th>Retry-After (s)</th></tr></thead>
              <tbody>
                ${sliceForDisplay(report.incidents, maxDisplay)
                  .visible.map(
                    (c) =>
                      `<tr><td class="num">#${String(c.incidentNumber)}</td><td>#${String(c.startIndex)}–#${String(c.endIndex)}</td><td class="num">${String(c.streakLength)}</td><td>${escapeHtml(c.iterationRange)}</td><td>${escapeHtml(c.validRetryAfterSeconds.length > 0 ? c.validRetryAfterSeconds.join(', ') : '-')}</td></tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>`
      : '';

  const endpointsHtml =
    report.affectedEndpoints.length > 0
      ? `<h2>Affected Endpoints</h2>
        <div class="panel table-wrap">
          <table>
            <thead><tr><th>Endpoint</th><th>Bucket</th><th>Folder</th><th class="num">429s</th><th class="num">429 Rate</th><th class="num">First Index</th><th>Retry-After (s)</th></tr></thead>
            <tbody>
              ${sliceForDisplay(report.affectedEndpoints, maxDisplay)
                .visible.map(
                  (ep) =>
                    `<tr><td><code>${escapeHtml(ep.endpointKey)}</code></td><td>${escapeHtml(ep.bucketKey)}</td><td>${escapeHtml(ep.sampleFolder)}</td><td class="num">${String(ep.rateLimitedCount)}</td><td class="num">${ep.rateLimitedPercent.toFixed(2)}%</td><td class="num">${ep.firstTriggerIndex !== null ? String(ep.firstTriggerIndex) : '-'}</td><td>${escapeHtml(ep.retryAfterValuesSeconds.length > 0 ? ep.retryAfterValuesSeconds.join(', ') : '-')}</td></tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>`
      : '';

  const hostsHtml =
    report.affectedHosts.length > 0
      ? `<h2>Host Breakdown</h2>
        <div class="panel table-wrap">
          <table>
            <thead><tr><th>Host</th><th class="num">Executions</th><th class="num">429s</th><th class="num">429 Rate</th><th class="num">403/503 Suspected</th><th class="num">Retry-After</th><th class="num">Quota Headers</th></tr></thead>
            <tbody>
              ${sliceForDisplay(report.affectedHosts, maxDisplay)
                .visible.map(
                  (h) =>
                    `<tr><td><code>${escapeHtml(h.host)}</code></td><td class="num">${String(h.totalExecutions)}</td><td class="num">${String(h.rateLimitedCount)}</td><td class="num">${h.rateLimitedPercent.toFixed(2)}%</td><td class="num">${String(h.suspectedThrottleCount)}</td><td class="num">${String(h.retryAfterCount)}</td><td class="num">${String(h.metadataHeaderCount)}</td></tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>`
      : '';

  const quotaHtml =
    report.quotaTelemetry.length > 0
      ? `<h2>Quota &amp; Header Telemetry</h2>
        <div class="panel table-wrap">
          <table>
            <thead><tr><th>Source</th><th>Resource / Policy</th><th class="num">Observed</th><th class="num">Exhausted</th><th class="num">Limit</th><th class="num">Min Remaining</th><th class="num">Window</th></tr></thead>
            <tbody>
              ${report.quotaTelemetry
                .map((q) => {
                  const limitStr =
                    q.minLimit !== undefined
                      ? q.minLimit === q.maxLimit
                        ? String(q.minLimit)
                        : `${String(q.minLimit)}–${String(q.maxLimit)}`
                      : '-';
                  return `<tr><td><code>${escapeHtml(q.providerHint ?? q.family)}</code></td><td>${escapeHtml([q.resource, q.policyName].filter(Boolean).join(' / ') || '-')}</td><td class="num">${String(q.observationCount)}</td><td class="num">${String(q.exhaustedCount)}</td><td class="num">${escapeHtml(limitStr)}</td><td class="num">${q.minRemaining !== undefined ? String(q.minRemaining) : '-'}</td><td class="num">${q.windowSeconds !== undefined ? `${String(q.windowSeconds)}s` : '-'}</td></tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>`
      : '';

  const snippetHtml =
    metrics.rateLimitedCount > 0 || metrics.suspectedThrottleCount > 0
      ? `<h2>Quick Mitigation Snippet</h2>
        <div class="panel"><pre><code>${escapeHtml(buildBackoffSnippet(report))}</code></pre></div>`
      : '';

  const body = `
    <header>
      <div>
        <h1>API Rate Limit Diagnostic Report</h1>
        <div class="meta">
          <span class="pill">File: ${escapeHtml(report.input.fileName)}</span>
          <span class="pill">Adapter: ${escapeHtml(report.input.adapter)}</span>
          <span class="pill">Collection: ${escapeHtml(report.input.collectionName ?? 'unspecified')}</span>
          <span class="pill">Timing: ${escapeHtml(report.input.timingPrecision)}</span>
          <span class="pill">Redaction: ${report.input.redactionApplied ? 'on' : 'off'}</span>
        </div>
      </div>
      <div>${gatePill}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="label">Total Executions</div><div class="value">${String(metrics.totalExecutions)}</div></div>
      <div class="kpi"><div class="label">HTTP Responses</div><div class="value">${String(metrics.executionsWithResponse)}</div></div>
      <div class="kpi"><div class="label">HTTP 429 Count</div><div class="value ${metrics.rateLimitedCount > 0 ? 'val-red' : 'val-green'}">${String(metrics.rateLimitedCount)}</div></div>
      <div class="kpi"><div class="label">HTTP 429 Rate</div><div class="value">${metrics.rateLimitedPercent.toFixed(2)}%</div></div>
      <div class="kpi"><div class="label">Suspected 403/503</div><div class="value ${metrics.suspectedThrottleCount > 0 ? 'val-yellow' : ''}">${String(metrics.suspectedThrottleCount)}</div></div>
      <div class="kpi"><div class="label">Affected Endpoints</div><div class="value">${String(metrics.affectedEndpointCount)}</div></div>
      <div class="kpi"><div class="label">Run Duration</div><div class="value">${escapeHtml(formatDurationMs(metrics.runDurationMs))}</div></div>
    </div>

    ${timelineHtml}
    ${hostsHtml}
    ${endpointsHtml}
    ${quotaHtml}

    <h2>Diagnostic Findings &amp; Confidence</h2>
    <div class="panel"><ul>${report.findings
      .map((f) => `<li><code>${escapeHtml(f.confidence)}</code> ${escapeHtml(f.message)}</li>`)
      .join('')}</ul></div>

    ${
      report.recommendations.length > 0
        ? `<h2>Recommended Next Steps</h2>
           <div class="panel"><ul>${report.recommendations
             .map(
               (r) =>
                 `<li><strong>${escapeHtml(r.basis)}</strong> (<code>${escapeHtml(r.confidence)}</code>): ${escapeHtml(r.summary)}${r.suggestedCommands.map((c) => `<pre><code>${escapeHtml(c)}</code></pre>`).join('')}</li>`,
             )
             .join('')}</ul></div>`
        : ''
    }
    ${snippetHtml}
    ${
      report.warnings.length > 0
        ? `<h2>Warnings</h2><div class="panel"><ul>${report.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul></div>`
        : ''
    }
  `;

  return wrapHtmlDocument(`API Rate Limit Report — ${report.input.fileName}`, body);
}

export function renderComparisonHtmlReport(report: PacingComparisonReport): string {
  const statusPill = report.comparable
    ? `<span class="pill badge-pass">Comparable</span>`
    : `<span class="pill badge-warn">Comparable With Caveats</span>`;

  const body = `
    <header>
      <div>
        <h1>API Rate Limit Pacing Profile Comparison</h1>
        <div class="meta">
          <span class="pill">Profiles: ${String(report.profiles.length)}</span>
          <span class="pill">Schema: v${escapeHtml(report.schemaVersion)}</span>
        </div>
      </div>
      <div>${statusPill}</div>
    </header>

    <h2>Profiles</h2>
    <div class="panel table-wrap">
      <table>
        <thead><tr><th>Profile</th><th>File</th><th>Adapter</th><th class="num">Delay</th><th class="num">Execs</th><th class="num">429s</th><th class="num">429 Rate</th><th class="num">Duration</th><th class="num">&Delta; 429</th><th>Status</th></tr></thead>
        <tbody>
          ${report.profiles
            .map(
              (p) =>
                `<tr><td>${escapeHtml(p.label)}</td><td><code>${escapeHtml(p.fileName)}</code></td><td>${escapeHtml(p.adapter)}</td><td class="num">${p.delayRequestMs !== null ? `${String(p.delayRequestMs)}ms` : 'unknown'}</td><td class="num">${String(p.totalExecutions)}</td><td class="num">${String(p.rateLimitedCount)}</td><td class="num">${p.rateLimitedPercent.toFixed(2)}%</td><td class="num">${escapeHtml(formatDurationMs(p.runDurationMs))}</td><td class="num">${p.delta429FromBaseline === null ? 'baseline' : `${p.delta429FromBaseline > 0 ? '+' : ''}${String(p.delta429FromBaseline)}`}</td><td>${p.incompleteOrAborted ? '<span class="val-red">INCOMPLETE</span>' : '<span class="val-green">OK</span>'}</td></tr>`,
            )
            .join('')}
        </tbody>
      </table>
    </div>

    ${
      report.comparabilityWarnings.length > 0
        ? `<h2>Comparability Warnings</h2><div class="panel"><ul>${report.comparabilityWarnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul></div>`
        : ''
    }

    <h2>Findings &amp; Recommendations</h2>
    <div class="panel"><ul>
      ${report.findings.map((f) => `<li><code>${escapeHtml(f.confidence)}</code> ${escapeHtml(f.message)}</li>`).join('')}
      ${report.recommendations.map((r) => `<li><strong>${escapeHtml(r.basis)}</strong>: ${escapeHtml(r.summary)}</li>`).join('')}
    </ul></div>
  `;

  return wrapHtmlDocument('API Rate Limit Pacing Comparison', body);
}
