import type { AuthzRegressionReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY, sliceForDisplay } from './format-helpers.js';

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

export function renderHtmlReport(
  report: AuthzRegressionReport,
  options: HtmlRenderOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;

  const gateBadge = !report.qualityGate.configured
    ? `<span class="pill">Quality Gate: Not Configured</span>`
    : report.qualityGate.passed
      ? `<span class="pill pass">Quality Gate: PASSED</span>`
      : `<span class="pill fail">Quality Gate: FAILED</span>`;

  const nonPassing = report.results.filter((r) => r.verdict !== 'pass');
  const { visible: shownIssues, omittedCount: omittedIssues } = sliceForDisplay(
    nonPassing,
    maxDisplay,
  );
  const { visible: shownResults, omittedCount: omittedResults } = sliceForDisplay(
    report.results,
    maxDisplay,
  );

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>API Authorization Regression Report</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --card2: #0b1220; --border: #334155; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --green: #34d399; --red: #f87171; --yellow: #fbbf24; }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 28px 20px 48px; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1200px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 22px; }
    h1 { margin: 0 0 8px; font-size: 1.45rem; }
    h2 { font-size: 1.08rem; margin: 26px 0 10px; color: var(--accent); }
    .meta { display: flex; flex-wrap: wrap; gap: 8px; }
    .pill { background: var(--card); border: 1px solid var(--border); border-radius: 999px; padding: 3px 10px; font-size: 0.8rem; color: var(--muted); }
    .pill.pass { color: var(--green); border-color: var(--green); font-weight: 600; }
    .pill.fail { color: var(--red); border-color: var(--red); font-weight: 600; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .kpi .lbl { font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi .val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
    .v-green { color: var(--green); } .v-red { color: var(--red); } .v-yellow { color: var(--yellow); }
    .panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
    th { color: var(--muted); background: var(--card2); font-weight: 600; }
    td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
    code { font-family: ui-monospace, Consolas, monospace; background: var(--card2); padding: 2px 5px; border-radius: 4px; font-size: 0.82rem; word-break: break-word; }
    ul { margin: 8px 0 0 18px; padding: 0; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>API Authorization Regression Report</h1>
        <div class="meta">
          <span class="pill">Target: ${escapeHtml(report.target.baseUrl)}</span>
          <span class="pill">Env: ${escapeHtml(report.target.environment)}</span>
          <span class="pill">OpenAPI: ${escapeHtml(report.target.openApiSpecVersion ?? 'none')}</span>
          <span class="pill">Mode: ${report.target.mutationsEnabled ? 'mutations opt-in' : 'read-only'}</span>
        </div>
      </div>
      <div>${gateBadge}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="lbl">Executed Cases</div><div class="val">${String(metrics.executedCases)}</div></div>
      <div class="kpi"><div class="lbl">Passed</div><div class="val v-green">${String(metrics.passedCases)}</div></div>
      <div class="kpi"><div class="lbl">Regressions</div><div class="val ${metrics.failedCases > 0 ? 'v-red' : 'v-green'}">${String(metrics.failedCases)}</div></div>
      <div class="kpi"><div class="lbl">BOLA / Cross-Tenant</div><div class="val ${metrics.bolaFailures + metrics.crossTenantFailures > 0 ? 'v-red' : ''}">${String(metrics.bolaFailures)} / ${String(metrics.crossTenantFailures)}</div></div>
      <div class="kpi"><div class="lbl">BFLA / AuthN</div><div class="val">${String(metrics.bflaFailures)} / ${String(metrics.authnFailures)}</div></div>
      <div class="kpi"><div class="lbl">Runtime Errors</div><div class="val ${metrics.errorCases > 0 ? 'v-yellow' : ''}">${String(metrics.errorCases)}</div></div>
      <div class="kpi"><div class="lbl">OpenAPI Coverage (Depth)</div><div class="val">${metrics.openApiCoveragePercent !== null ? `${metrics.openApiCoveragePercent.toFixed(1)}% (${(metrics.openApiDepthCoveragePercent ?? 0).toFixed(1)}%)` : 'n/a'}</div></div>
    </div>

    ${
      shownIssues.length > 0
        ? `<h2>Failures &amp; Errors</h2>
           <div class="panel"><table>
             <thead><tr><th>Verdict</th><th>Type</th><th>OWASP</th><th>Actor</th><th>Request</th><th class="num">Actual</th><th>Details &amp; Repro</th></tr></thead>
             <tbody>
               ${shownIssues
                 .map(
                   (r) =>
                     `<tr><td class="${r.verdict === 'fail' ? 'v-red' : 'v-yellow'}">${escapeHtml(r.verdict.toUpperCase())}</td><td><code>${escapeHtml(r.failureType ?? 'FAIL')}</code></td><td>${escapeHtml(r.owaspCategory ?? '-')}</td><td><code>${escapeHtml(r.actorId)}</code></td><td><code>${escapeHtml(`${r.method} ${r.resolvedPath}`)}</code></td><td class="num">${r.actualStatus !== null ? String(r.actualStatus) : '-'}</td><td>${escapeHtml(r.reason)}<br/><code>${escapeHtml(r.reproductionHint)}</code></td></tr>`,
                 )
                 .join('')}
             </tbody>
           </table>${omittedIssues > 0 ? `<p class="pill">Omitted ${String(omittedIssues)} more issue(s).</p>` : ''}</div>`
        : ''
    }

    <h2>Full Authorization Matrix Results</h2>
    <div class="panel"><table>
      <thead><tr><th>Actor</th><th>Resource</th><th>Request</th><th>Expected</th><th class="num">Actual</th><th>Category</th><th>Verdict</th></tr></thead>
      <tbody>
        ${shownResults
          .map(
            (r) =>
              `<tr><td><code>${escapeHtml(r.actorId)}</code></td><td><code>${escapeHtml(r.resourceId)}</code></td><td><code>${escapeHtml(`${r.method} ${r.resolvedPath}`)}</code></td><td>${escapeHtml(`${r.expectedDecision} [${r.expectedStatus.join(',')}]`)}</td><td class="num">${r.actualStatus !== null ? String(r.actualStatus) : '-'}</td><td><code>${escapeHtml(r.inferredCategory)}</code></td><td class="${r.verdict === 'pass' ? 'v-green' : r.verdict === 'fail' ? 'v-red' : 'v-yellow'}">${escapeHtml(r.verdict.toUpperCase())}</td></tr>`,
          )
          .join('')}
      </tbody>
    </table>${omittedResults > 0 ? `<p class="pill">Omitted ${String(omittedResults)} more result(s).</p>` : ''}</div>

    ${
      report.uncoveredOperations.length > 0
        ? `<h2>Uncovered OpenAPI Operations</h2>
           <div class="panel"><ul>${report.uncoveredOperations
             .map(
               (op) =>
                 `<li><code>${escapeHtml(`${op.method} ${op.pathTemplate}`)}</code>${op.operationId ? ` (${escapeHtml(op.operationId)})` : ''}</li>`,
             )
             .join('')}</ul></div>`
        : ''
    }

    ${
      report.warnings.length > 0
        ? `<h2>Warnings</h2><div class="panel"><ul>${report.warnings
            .map((w) => `<li>${escapeHtml(w)}</li>`)
            .join('')}</ul></div>`
        : ''
    }
  </div>
</body>
</html>
`;
}
