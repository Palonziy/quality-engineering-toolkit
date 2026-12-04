import type { ConsistencyReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY, escapeHtml, formatMs, sliceForDisplay } from './format-helpers.js';

export function renderConsistencyHtmlReport(
  report: ConsistencyReport,
  options: { maxDisplay?: number } = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const probeList = Object.values(report.probes);
  const { visible: shownSamples, omittedCount } = sliceForDisplay(report.samples, maxDisplay);

  const gateBadge = report.qualityGate.configured
    ? `<span class="badge ${report.qualityGate.passed ? 'ok' : 'fail'}">${report.qualityGate.passed ? 'QUALITY GATE PASSED' : 'QUALITY GATE FAILED'}</span>`
    : '<span class="badge">COMPLETED</span>';

  const maxObservedOrSlo = Math.max(
    100,
    ...probeList.map((p) => Math.max(p.consistencyConfig.overallTimeoutMs, p.latencyMs.max ?? 0)),
  );

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>API Consistency Probe — ${escapeHtml(report.scenario.id)}</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f8fafc; --border:#334155; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; --blue:#38bdf8; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
    main { max-width: 1200px; margin: 0 auto; padding: 24px; }
    header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }
    h1 { margin:0 0 6px; font-size:22px; }
    h2 { margin:24px 0 12px; font-size:16px; color:var(--blue); }
    .meta { color:var(--muted); font-size:13px; }
    .badge { display:inline-block; padding:5px 12px; border-radius:999px; font-weight:600; font-size:12px; background:var(--card); border:1px solid var(--border); }
    .badge.ok { color:var(--green); border-color:var(--green); }
    .badge.fail { color:var(--red); border-color:var(--red); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
    .lbl { font-size:12px; color:var(--muted); }
    .val { font-size:22px; font-weight:700; margin-top:4px; }
    .panel { background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:16px; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { background:rgba(15,23,42,0.5); color:var(--muted); font-weight:600; }
    .num { text-align:right; font-variant-numeric:tabular-nums; }
    .bar-wrap { position:relative; height:14px; background:#0f172a; border-radius:6px; overflow:hidden; min-width:160px; }
    .bar-p50 { position:absolute; top:0; left:0; height:100%; background:var(--blue); }
    .bar-slo { position:absolute; top:0; bottom:0; width:2px; background:var(--amber); }
    .ok-txt { color:var(--green); } .fail-txt { color:var(--red); } .warn-txt { color:var(--amber); }
    code { background:rgba(15,23,42,0.7); padding:2px 6px; border-radius:4px; font-size:12px; }
  </style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>API Consistency Probe Report</h1>
      <div class="meta">Scenario <code>${escapeHtml(report.scenario.id)}</code> &middot; Target <code>${escapeHtml(report.target.baseUrl)}</code> (${escapeHtml(report.target.environment)}) &middot; Schema v${escapeHtml(report.schemaVersion)}</div>
    </div>
    <div>${gateBadge}</div>
  </header>

  <section class="grid">
    <div class="card"><div class="lbl">Samples Executed</div><div class="val">${String(report.scenario.executedSamples)} / ${String(report.scenario.configuredSamples)}</div></div>
    <div class="card"><div class="lbl">Completed Writes</div><div class="val">${String(report.scenario.completedSamples)}</div></div>
    <div class="card"><div class="lbl">Failed Writes</div><div class="val ${report.scenario.failedWrites > 0 ? 'fail-txt' : 'ok-txt'}">${String(report.scenario.failedWrites)}</div></div>
    <div class="card"><div class="lbl">Total HTTP Requests</div><div class="val">${String(report.scenario.totalHttpRequests)}</div></div>
    <div class="card"><div class="lbl">Total Duration</div><div class="val">${String(report.scenario.durationMs)} ms</div></div>
  </section>

  <h2>Per-Probe Convergence Timeline &amp; Quantiles</h2>
  <div class="panel"><table>
    <thead><tr><th>Probe</th><th>Timeline (P50 vs SLO marker)</th><th class="num">SLO</th><th class="num">Converged</th><th class="num">Timeouts</th><th class="num">P50</th><th class="num">P95</th><th class="num">Max</th></tr></thead>
    <tbody>
      ${probeList
        .map((p) => {
          const p50Pct = Math.min(100, ((p.latencyMs.p50 ?? 0) / maxObservedOrSlo) * 100);
          const sloPct = Math.min(
            100,
            (p.consistencyConfig.maxStalenessMs / maxObservedOrSlo) * 100,
          );
          return `<tr>
            <td><code>${escapeHtml(p.probeName)}</code></td>
            <td><div class="bar-wrap" title="Blue=P50, Amber line=maxStalenessMs SLO"><div class="bar-p50" style="width:${p50Pct.toFixed(1)}%"></div><div class="bar-slo" style="left:${sloPct.toFixed(1)}%"></div></div></td>
            <td class="num">${String(p.consistencyConfig.maxStalenessMs)} ms</td>
            <td class="num">${String(p.counts.converged)}/${String(p.counts.executed)} (${p.rates.convergenceSuccessRatePercent.toFixed(1)}%)</td>
            <td class="num ${p.counts.timedOut > 0 ? 'fail-txt' : ''}">${String(p.counts.timedOut)}</td>
            <td class="num">${escapeHtml(formatMs(p.latencyMs.p50))}</td>
            <td class="num">${escapeHtml(formatMs(p.latencyMs.p95))}</td>
            <td class="num">${escapeHtml(formatMs(p.latencyMs.max))}</td>
          </tr>`;
        })
        .join('')}
    </tbody>
  </table></div>

  <h2>Sample Traces</h2>
  <div class="panel"><table>
    <thead><tr><th>Sample</th><th>Write</th><th>Probes Summary</th><th>Cleanup</th></tr></thead>
    <tbody>
      ${shownSamples
        .map((s) => {
          const writeDetail = s.write.errorMessage
            ? `<br/><span class="fail-txt">${escapeHtml(s.write.errorMessage)}</span>`
            : '';
          const probeBadges = Object.values(s.probes)
            .map(
              (pr) =>
                `<code>${escapeHtml(pr.probeName)}</code>: <span class="${pr.outcome === 'converged_within_slo' ? 'ok-txt' : pr.outcome === 'converged_slo_breached' ? 'warn-txt' : 'fail-txt'}">${escapeHtml(pr.outcome)}</span> (${escapeHtml(formatMs(pr.convergenceMs))}, ${String(pr.attempts)} tries)${pr.failureReason ? ` — <span class="meta">${escapeHtml(pr.failureReason)}</span>` : ''}`,
            )
            .join('<br/>');
          return `<tr><td><code>${escapeHtml(s.sampleId)}</code></td><td>${escapeHtml(s.write.outcome)} (${s.write.status !== null ? String(s.write.status) : '-'})${writeDetail}</td><td>${probeBadges}</td><td>${escapeHtml(s.cleanupStatus)}</td></tr>`;
        })
        .join('')}
    </tbody>
  </table>${omittedCount > 0 ? `<div style="padding:10px 12px" class="meta">Omitted ${String(omittedCount)} more sample(s).</div>` : ''}</div>

  ${
    report.warnings.length > 0
      ? `<h2>Warnings</h2><div class="panel"><ul>${report.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul></div>`
      : ''
  }

  ${
    report.qualityGate.configured
      ? `<h2>Quality Gate Checks</h2><div class="panel"><table><thead><tr><th>Rule</th><th>Status</th><th class="num">Actual</th><th class="num">Threshold</th><th>Details</th></tr></thead><tbody>${report.qualityGate.checks
          .map(
            (c) =>
              `<tr><td><code>${escapeHtml(c.rule)}</code></td><td class="${c.passed ? 'ok-txt' : 'fail-txt'}">${c.passed ? 'PASS' : 'FAIL'}</td><td class="num">${escapeHtml(String(c.actual))}</td><td class="num">${escapeHtml(String(c.threshold))}</td><td>${escapeHtml(c.message)}</td></tr>`,
          )
          .join('')}</tbody></table></div>`
      : ''
  }
</main>
</body>
</html>
`;
}
