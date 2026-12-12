import type { AnalysisReport } from '../domain/types.js';

export interface HtmlRenderOptions {
  liveMode?: boolean;
  /**
   * Content-Security-Policy nonce added to the inline `<style>` and `<script>` elements, so
   * the live server can send a policy without `'unsafe-inline'`.
   */
  nonce?: string;
}

/** Rows the test explorer adds to the page at a time; more are appended on request. */
export const HTML_EXPLORER_PAGE_SIZE = 200;

const DERIVED_TEST_LISTS = [
  'flakyTests',
  'failedTests',
  'interruptedTests',
  'inconclusiveTests',
] as const;

function escapeHtmlText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Serializes a report for embedding in the dashboard. The per-outcome lists repeat entries of
 * `tests`, so they are written as `null` and rebuilt by the page (same order, same content)
 * before anything reads them or the JSON is downloaded.
 */
export function serializeReportForHtmlScript(report: AnalysisReport): string {
  const compact: Record<string, unknown> = { ...report };
  for (const key of DERIVED_TEST_LISTS) {
    compact[key] = null;
  }
  return JSON.stringify(compact)
    .replace(/&/g, '\\u0026')
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029')
    .replace(/##\[/g, '#\\u0023[');
}

const REPORT_CSS = `
:root {
  --bg-canvas: #f5f7fb;
  --bg-surface: #ffffff;
  --bg-subtle: #f1f5f9;
  --bg-elevated: #ffffff;
  --border-hairline: #e2e8f0;
  --border-strong: #cbd5e1;
  --ink-primary: #0f172a;
  --ink-secondary: #475569;
  --ink-muted: #64748b;
  --accent-brand: #0284c7;
  --accent-brand-soft: #e0f2fe;
  --status-pass: #059669;
  --status-pass-soft: #ecfdf5;
  --status-pass-border: #a7f3d0;
  --status-flaky: #d97706;
  --status-flaky-soft: #fffbeb;
  --status-flaky-border: #fde68a;
  --status-fail: #e11d48;
  --status-fail-soft: #fff1f2;
  --status-fail-border: #fecdd3;
  --status-skip: #64748b;
  --status-skip-soft: #f1f5f9;
  --status-skip-border: #cbd5e1;
  --status-expected-fail: #4f46e5;
  --status-expected-fail-soft: #eef2ff;
  --status-expected-fail-border: #c7d2fe;
  --shadow-card: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.04);
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --radius-lg: 16px;
  --radius-md: 10px;
  --radius-sm: 6px;
}

[data-theme="dark"] {
  --bg-canvas: #0b1120;
  --bg-surface: #111827;
  --bg-subtle: #1e293b;
  --bg-elevated: #172033;
  --border-hairline: #1f2937;
  --border-strong: #334155;
  --ink-primary: #f8fafc;
  --ink-secondary: #cbd5e1;
  --ink-muted: #94a3b8;
  --accent-brand: #38bdf8;
  --accent-brand-soft: rgba(56, 189, 248, 0.14);
  --status-pass: #34d399;
  --status-pass-soft: rgba(16, 185, 129, 0.14);
  --status-pass-border: rgba(52, 211, 153, 0.35);
  --status-flaky: #fbbf24;
  --status-flaky-soft: rgba(245, 158, 11, 0.14);
  --status-flaky-border: rgba(251, 191, 36, 0.35);
  --status-fail: #fb7185;
  --status-fail-soft: rgba(244, 63, 94, 0.14);
  --status-fail-border: rgba(251, 113, 133, 0.35);
  --status-skip: #94a3b8;
  --status-skip-soft: rgba(148, 163, 184, 0.12);
  --status-skip-border: rgba(148, 163, 184, 0.28);
  --status-expected-fail: #818cf8;
  --status-expected-fail-soft: rgba(129, 140, 248, 0.14);
  --status-expected-fail-border: rgba(129, 140, 248, 0.35);
  --shadow-card: 0 1px 2px rgba(0, 0, 0, 0.25), 0 10px 28px rgba(0, 0, 0, 0.25);
}

*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  overflow-x: clip;
  background: var(--bg-canvas);
  color: var(--ink-primary);
  font-family: var(--font-sans);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.page-shell {
  max-width: 1320px;
  margin: 0 auto;
  padding: 24px 24px 56px;
}

button, input, select {
  font: inherit;
  color: inherit;
}

button:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible {
  outline: 2px solid var(--accent-brand);
  outline-offset: 2px;
}

.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 20px;
}

.brand-group {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.brand-mark {
  width: 42px;
  height: 42px;
  border-radius: 12px;
  background: var(--accent-brand-soft);
  color: var(--accent-brand);
  border: 1px solid var(--border-hairline);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}

.brand-title {
  margin: 0;
  font-size: 1.35rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  overflow-wrap: break-word;
}

.brand-meta {
  margin: 2px 0 0;
  font-size: 0.875rem;
  color: var(--ink-secondary);
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

.topbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.live-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 12px;
  border-radius: 999px;
  font-size: 0.8125rem;
  font-weight: 600;
  background: var(--status-pass-soft);
  color: var(--status-pass);
  border: 1px solid var(--status-pass-border);
}

.live-pill[data-state="reconnecting"] {
  background: var(--status-flaky-soft);
  color: var(--status-flaky);
  border-color: var(--status-flaky-border);
}

.live-pill[data-state="error"] {
  background: var(--status-fail-soft);
  color: var(--status-fail);
  border-color: var(--status-fail-border);
}

.live-ring {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: currentColor;
  animation: pulse-ring 1.8s ease-in-out infinite;
}

@keyframes pulse-ring {
  0%, 100% { transform: scale(1); opacity: 1; }
  50% { transform: scale(1.35); opacity: 0.55; }
}

.btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 8px 14px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  color: var(--ink-primary);
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
  transition: transform 140ms ease, background-color 140ms ease, border-color 140ms ease;
}

.btn:hover {
  background: var(--bg-subtle);
  transform: translateY(-1px);
}

.btn:active {
  transform: translateY(0);
}

.gate-banner {
  border-radius: var(--radius-lg);
  padding: 14px 18px;
  margin-bottom: 20px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  box-shadow: var(--shadow-card);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.gate-banner[data-status="pass"] {
  background: var(--status-pass-soft);
  border-color: var(--status-pass-border);
}

.gate-banner[data-status="fail"] {
  background: var(--status-fail-soft);
  border-color: var(--status-fail-border);
}

.gate-banner[data-status="warn"] {
  background: var(--status-flaky-soft);
  border-color: var(--status-flaky-border);
}

.gate-headline {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 0.95rem;
}

.gate-checks {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
}

.chip-pass, .chip-passed { color: var(--status-pass); background: var(--status-pass-soft); border-color: var(--status-pass-border); }
.chip-flaky { color: var(--status-flaky); background: var(--status-flaky-soft); border-color: var(--status-flaky-border); }
.chip-failed { color: var(--status-fail); background: var(--status-fail-soft); border-color: var(--status-fail-border); }
.chip-expected_failure { color: var(--status-expected-fail); background: var(--status-expected-fail-soft); border-color: var(--status-expected-fail-border); }
.chip-skipped, .chip-interrupted, .chip-inconclusive { color: var(--status-skip); background: var(--status-skip-soft); border-color: var(--status-skip-border); }
.chip-interrupted { color: var(--status-fail); background: var(--status-fail-soft); border-color: var(--status-fail-border); }
.chip-inconclusive { color: var(--status-flaky); background: var(--status-flaky-soft); border-color: var(--status-flaky-border); }

.analytics-grid {
  display: grid;
  grid-template-columns: minmax(290px, 340px) minmax(0, 1fr);
  gap: 18px;
  margin-bottom: 20px;
}

@media (max-width: 960px) {
  .analytics-grid {
    grid-template-columns: 1fr;
  }
}

.panel {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-card);
  padding: 20px;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}

.panel-title {
  margin: 0;
  font-size: 0.95rem;
  font-weight: 700;
  color: var(--ink-primary);
}

.panel-subtitle {
  font-size: 0.8rem;
  color: var(--ink-muted);
}

.donut-wrap {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 16px;
}

.donut-stage {
  position: relative;
  width: 204px;
  height: 204px;
}

.donut-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  pointer-events: none;
}

.donut-value {
  font-size: 1.75rem;
  font-weight: 800;
  letter-spacing: -0.03em;
  line-height: 1.1;
}

.donut-caption {
  font-size: 0.78rem;
  color: var(--ink-muted);
  margin-top: 2px;
}

.legend-grid {
  width: 100%;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 12px;
}

.legend-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 0.82rem;
  color: var(--ink-secondary);
}

.legend-label {
  display: flex;
  align-items: center;
  gap: 7px;
}

.legend-swatch {
  width: 10px;
  height: 10px;
  border-radius: 3px;
  flex-shrink: 0;
}

.kpi-column {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.kpi-bento {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .kpi-bento {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.kpi-tile {
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  padding: 14px 16px;
  min-width: 0;
}

.kpi-label {
  font-size: 0.78rem;
  color: var(--ink-muted);
  margin-bottom: 4px;
}

.kpi-number {
  font-size: 1.45rem;
  font-weight: 800;
  letter-spacing: -0.02em;
  line-height: 1.15;
}

.kpi-detail {
  font-size: 0.76rem;
  color: var(--ink-secondary);
  margin-top: 4px;
}

.efficiency-block {
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  padding: 14px 16px;
}

.efficiency-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.82rem;
  margin-bottom: 8px;
}

.bar-track {
  height: 12px;
  border-radius: 999px;
  background: var(--border-hairline);
  overflow: hidden;
  display: flex;
}

.bar-segment-productive {
  background: var(--status-pass);
  height: 100%;
}

.bar-segment-wasted {
  background: var(--status-flaky);
  height: 100%;
}

.secondary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 18px;
  margin-bottom: 20px;
}

.error-group-item {
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  background: var(--bg-subtle);
  padding: 10px 12px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 4px;
  text-align: left;
  width: 100%;
  transition: border-color 120ms ease, background-color 120ms ease;
}

.error-group-item:hover {
  border-color: var(--accent-brand);
}

.error-group-item[aria-pressed="true"] {
  border-color: var(--accent-brand);
  background: var(--accent-brand-soft);
}

.slow-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.slow-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.slow-meta {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  font-size: 0.83rem;
}

.slow-title {
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.slow-bar-bg {
  height: 8px;
  border-radius: 999px;
  background: var(--bg-subtle);
  overflow: hidden;
}

.slow-bar-fill {
  height: 100%;
  border-radius: 999px;
  background: var(--accent-brand);
  transform-origin: left center;
}

.warnings-list {
  margin: 0;
  padding-left: 18px;
  font-size: 0.84rem;
  color: var(--ink-secondary);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.explorer-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}

.filter-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.pill-btn {
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
  color: var(--ink-secondary);
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 120ms ease, color 120ms ease, border-color 120ms ease;
}

.pill-btn:hover {
  border-color: var(--border-strong);
}

.pill-btn[aria-pressed="true"] {
  background: var(--ink-primary);
  color: var(--bg-surface);
  border-color: var(--ink-primary);
}

.search-sort-group {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.input-control {
  padding: 7px 12px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  font-size: 0.85rem;
  min-width: 210px;
}

.select-control {
  padding: 7px 10px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  font-size: 0.85rem;
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
}

.test-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
}

.test-table th {
  text-align: left;
  padding: 10px 12px;
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--ink-muted);
  border-bottom: 1px solid var(--border-hairline);
  white-space: nowrap;
}

.test-row {
  border-bottom: 1px solid var(--border-hairline);
  cursor: pointer;
  transition: background-color 120ms ease;
}

.test-row:hover {
  background: var(--bg-subtle);
}

.test-row td {
  padding: 11px 12px;
  vertical-align: top;
}

.test-name {
  font-weight: 600;
  color: var(--ink-primary);
  overflow-wrap: anywhere;
}

.test-location {
  font-size: 0.78rem;
  color: var(--ink-muted);
  margin-top: 2px;
  overflow-wrap: anywhere;
}

.attempt-strip {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 4px;
}

.attempt-dot {
  padding: 2px 7px;
  border-radius: var(--radius-sm);
  font-size: 0.74rem;
  font-weight: 600;
  border: 1px solid var(--border-hairline);
}

.attempt-passed { color: var(--status-pass); background: var(--status-pass-soft); border-color: var(--status-pass-border); }
.attempt-failed, .attempt-timedOut, .attempt-interrupted { color: var(--status-fail); background: var(--status-fail-soft); border-color: var(--status-fail-border); }
.attempt-skipped, .attempt-unknown { color: var(--status-skip); background: var(--status-skip-soft); border-color: var(--status-skip-border); }

.detail-row td {
  background: var(--bg-subtle);
  padding: 14px 16px;
  border-bottom: 1px solid var(--border-hairline);
}

.attempt-timeline {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.attempt-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.attempt-card-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.82rem;
}

.error-box {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--status-fail);
  background: var(--status-fail-soft);
  border: 1px solid var(--status-fail-border);
  border-radius: var(--radius-sm);
  padding: 8px 10px;
  overflow-wrap: anywhere;
}

.explorer-pager {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 4px 0;
}

.noscript-note {
  padding: 16px;
  font-family: sans-serif;
}

.empty-state {
  text-align: center;
  padding: 32px 16px;
  color: var(--ink-muted);
  font-size: 0.9rem;
}

@media (prefers-reduced-motion: reduce) {
  .live-ring { animation: none; }
  .btn, .pill-btn, .test-row { transition: none; }
}
`;

const CLIENT_SCRIPT = `
(function () {
  var PAGE_SIZE = ${String(HTML_EXPLORER_PAGE_SIZE)};

  // The embedded report omits the per-outcome lists (they repeat entries of "tests").
  function hydrateReport(report) {
    var lists = { flakyTests: 'flaky', failedTests: 'failed', interruptedTests: 'interrupted', inconclusiveTests: 'inconclusive' };
    Object.keys(lists).forEach(function (key) {
      if (!Array.isArray(report[key])) {
        report[key] = report.tests.filter(function (tc) { return tc.outcome === lists[key]; });
      }
    });
    return report;
  }

  var state = {
    report: hydrateReport(window.__PW_FLAKE_REPORT__),
    rowLimit: PAGE_SIZE,
    filterKey: '',
    outcomeFilter: 'all',
    projectFilter: 'all',
    signatureFilter: null,
    search: '',
    sortBy: 'default',
    expandedKeys: new Set(),
    liveStatus: window.__PW_FLAKE_LIVE__ ? 'connected' : 'static'
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (var k in attrs) {
      if (Object.prototype.hasOwnProperty.call(attrs, k)) {
        node.setAttribute(k, String(attrs[k]));
      }
    }
    return node;
  }

  function fmtDuration(ms) {
    if (ms < 1000) return Math.round(ms) + 'ms';
    return (ms / 1000).toFixed(2) + 's';
  }

  function initTheme() {
    var saved = null;
    try {
      saved = localStorage.getItem('pw-flake-theme');
    } catch (_e) {}
    if (saved === 'dark' || saved === 'light') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    var next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('pw-flake-theme', next);
    } catch (_e) {}
    render();
  }

  function buildDonut(metrics) {
    var segments = [
      { key: 'passed', label: 'Passed', count: metrics.passedTests, color: 'var(--status-pass)' },
      { key: 'flaky', label: 'Flaky', count: metrics.flakyTests, color: 'var(--status-flaky)' },
      { key: 'failed', label: 'Failed', count: metrics.failedTests, color: 'var(--status-fail)' },
      { key: 'expected_failure', label: 'Expected Fail', count: metrics.expectedFailureTests, color: 'var(--status-expected-fail)' },
      { key: 'skipped', label: 'Skipped', count: metrics.skippedTests, color: 'var(--status-skip)' },
      { key: 'interrupted', label: 'Interrupted', count: metrics.interruptedTests + metrics.inconclusiveTests, color: 'var(--border-strong)' }
    ];

    var total = metrics.totalLogicalTests || 1;
    var r = 78;
    var c = 2 * Math.PI * r;
    var svg = svgEl('svg', { viewBox: '0 0 204 204', width: '204', height: '204', role: 'img', 'aria-label': 'Test outcome distribution' });
    svg.appendChild(svgEl('circle', {
      cx: 102, cy: 102, r: r,
      fill: 'none', stroke: 'var(--bg-subtle)', 'stroke-width': 22
    }));

    var offset = 0;
    for (var i = 0; i < segments.length; i++) {
      var seg = segments[i];
      if (!seg.count) continue;
      var len = (seg.count / total) * c;
      var circle = svgEl('circle', {
        cx: 102, cy: 102, r: r,
        fill: 'none',
        stroke: seg.color,
        'stroke-width': 22,
        'stroke-dasharray': len.toFixed(2) + ' ' + c.toFixed(2),
        'stroke-dashoffset': (-offset).toFixed(2),
        transform: 'rotate(-90 102 102)'
      });
      var title = svgEl('title', {});
      title.textContent = seg.label + ': ' + seg.count;
      circle.appendChild(title);
      svg.appendChild(circle);
      offset += len;
    }

    var stage = el('div', 'donut-stage');
    stage.appendChild(svg);
    var center = el('div', 'donut-center');
    var centerValue = el('div', 'donut-value mono', metrics.passRatePercent.toFixed(1) + '%');
    var centerCap = el('div', 'donut-caption', 'Pass rate (' + metrics.executedLogicalTests + ' run)');
    center.appendChild(centerValue);
    center.appendChild(centerCap);
    stage.appendChild(center);

    var legend = el('div', 'legend-grid');
    for (var j = 0; j < segments.length; j++) {
      var item = segments[j];
      var row = el('div', 'legend-item');
      var left = el('span', 'legend-label');
      var swatch = el('span', 'legend-swatch');
      swatch.style.background = item.color;
      left.appendChild(swatch);
      left.appendChild(document.createTextNode(item.label));
      var right = el('strong', 'mono', String(item.count));
      row.appendChild(left);
      row.appendChild(right);
      legend.appendChild(row);
    }

    var wrap = el('div', 'donut-wrap');
    wrap.appendChild(stage);
    wrap.appendChild(legend);
    return wrap;
  }

  function outcomeLabel(outcome) {
    var map = {
      passed: 'Passed',
      flaky: 'Flaky',
      failed: 'Failed',
      expected_failure: 'Expected Failure',
      skipped: 'Skipped',
      interrupted: 'Interrupted',
      inconclusive: 'Inconclusive'
    };
    return map[outcome] || outcome;
  }

  function render() {
    var root = document.getElementById('app');
    if (!root) return;
    var report = state.report;
    var m = report.metrics;
    root.textContent = '';

    var shell = el('div', 'page-shell');

    // Top bar
    var topbar = el('header', 'topbar');
    var brandGroup = el('div', 'brand-group');
    var mark = el('div', 'brand-mark');
    var markSvg = svgEl('svg', { width: 22, height: 22, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2.2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
    markSvg.appendChild(svgEl('path', { d: 'M3 12h4l3-8 4 16 3-8h4' }));
    mark.appendChild(markSvg);
    brandGroup.appendChild(mark);

    var brandText = el('div', '');
    brandText.appendChild(el('h1', 'brand-title', 'Playwright Flake Analyzer'));
    var metaLine = el('p', 'brand-meta');
    metaLine.appendChild(el('span', 'mono', report.input.fileName));
    if (report.input.playwrightProjects.length > 0) {
      metaLine.appendChild(el('span', '', 'Projects: ' + report.input.playwrightProjects.join(', ')));
    }
    if (report.input.startTime) {
      metaLine.appendChild(el('span', 'mono', report.input.startTime));
    }
    brandText.appendChild(metaLine);
    brandGroup.appendChild(brandText);
    topbar.appendChild(brandGroup);

    var actions = el('div', 'topbar-actions');
    if (window.__PW_FLAKE_LIVE__) {
      var pill = el('span', 'live-pill');
      pill.setAttribute('data-state', state.liveStatus);
      pill.appendChild(el('span', 'live-ring'));
      var statusLabel = state.liveStatus === 'connected' ? 'Live • Auto-updating'
        : state.liveStatus === 'reconnecting' ? 'Reconnecting...'
        : 'Report parse error (waiting for next write)';
      pill.appendChild(document.createTextNode(statusLabel));
      actions.appendChild(pill);
    }

    var jsonBtn = el('button', 'btn', 'Download JSON');
    jsonBtn.type = 'button';
    jsonBtn.addEventListener('click', function () {
      var blob = new Blob([JSON.stringify(state.report, null, 2)], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'pw-flake-analysis.json';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
    actions.appendChild(jsonBtn);

    var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    var themeBtn = el('button', 'btn', isDark ? 'Light Theme' : 'Dark Theme');
    themeBtn.type = 'button';
    themeBtn.addEventListener('click', toggleTheme);
    actions.appendChild(themeBtn);
    topbar.appendChild(actions);
    shell.appendChild(topbar);

    // Status / Quality gate banner
    var banner = el('section', 'gate-banner');
    var bannerState = report.qualityGate.configured
      ? (report.qualityGate.passed ? 'pass' : 'fail')
      : (m.failedTests > 0 || m.flakyTests > 0 ? 'warn' : 'pass');
    banner.setAttribute('data-status', bannerState);

    var headlineText = report.qualityGate.configured
      ? (report.qualityGate.passed ? 'Quality Gate Passed' : 'Quality Gate Failed')
      : (m.flakyTests === 0 && m.failedTests === 0
        ? 'Clean Execution — No Flaky or Failed Tests Detected'
        : 'Reliability Signals Detected (' + m.flakyTests + ' Flaky, ' + m.failedTests + ' Failed)');
    banner.appendChild(el('div', 'gate-headline', headlineText));

    if (report.qualityGate.checks.length > 0) {
      var checksWrap = el('div', 'gate-checks');
      for (var g = 0; g < report.qualityGate.checks.length; g++) {
        var chk = report.qualityGate.checks[g];
        checksWrap.appendChild(el('span', 'chip ' + (chk.passed ? 'chip-pass' : 'chip-failed'), (chk.passed ? 'PASS ' : 'FAIL ') + chk.rule + ': ' + chk.actual + ' / ' + chk.threshold));
      }
      banner.appendChild(checksWrap);
    }
    shell.appendChild(banner);

    // Analytics Grid
    var grid = el('section', 'analytics-grid');
    var donutPanel = el('div', 'panel');
    var donutHead = el('div', 'panel-header');
    donutHead.appendChild(el('h2', 'panel-title', 'Outcome Distribution'));
    donutHead.appendChild(el('span', 'panel-subtitle mono', m.totalLogicalTests + ' logical tests'));
    donutPanel.appendChild(donutHead);
    donutPanel.appendChild(buildDonut(m));
    grid.appendChild(donutPanel);

    var kpiPanel = el('div', 'panel kpi-column');
    var kpiHead = el('div', 'panel-header');
    kpiHead.appendChild(el('h2', 'panel-title', 'Reliability & Execution Metrics'));
    kpiHead.appendChild(el('span', 'panel-subtitle', 'Schema v' + report.schemaVersion));
    kpiPanel.appendChild(kpiHead);

    var bento = el('div', 'kpi-bento');
    var tiles = [
      { label: 'Flaky Rate', val: m.flakyRatePercent.toFixed(2) + '%', detail: m.flakyTests + ' flaky of ' + m.executedLogicalTests + ' executed', tone: m.flakyTests > 0 ? 'var(--status-flaky)' : 'var(--status-pass)' },
      { label: 'Failure Rate', val: m.failureRatePercent.toFixed(2) + '%', detail: m.failedTests + ' persistent / unexpected', tone: m.failedTests > 0 ? 'var(--status-fail)' : 'var(--status-pass)' },
      { label: 'Pass Rate', val: m.passRatePercent.toFixed(2) + '%', detail: (m.passedTests + m.expectedFailureTests) + ' expected outcomes', tone: 'var(--status-pass)' },
      { label: 'Execution Attempts', val: String(m.totalAttempts), detail: m.totalRetries + ' retry attempt(s)', tone: 'var(--ink-primary)' },
      { label: 'Avg Test Duration', val: fmtDuration(m.averageTestDurationMs), detail: 'Total executed: ' + fmtDuration(m.executedDurationMs), tone: 'var(--accent-brand)' },
      { label: 'Wasted Retry Time', val: fmtDuration(m.wastedRetryDurationMs), detail: m.executedDurationMs > 0 ? ((m.wastedRetryDurationMs / m.executedDurationMs) * 100).toFixed(1) + '% of executed time' : '0.0%', tone: m.wastedRetryDurationMs > 0 ? 'var(--status-flaky)' : 'var(--ink-muted)' }
    ];

    for (var t = 0; t < tiles.length; t++) {
      var tile = el('div', 'kpi-tile');
      tile.appendChild(el('div', 'kpi-label', tiles[t].label));
      var num = el('div', 'kpi-number mono', tiles[t].val);
      num.style.color = tiles[t].tone;
      tile.appendChild(num);
      tile.appendChild(el('div', 'kpi-detail', tiles[t].detail));
      bento.appendChild(tile);
    }
    kpiPanel.appendChild(bento);

    var eff = el('div', 'efficiency-block');
    var effHead = el('div', 'efficiency-head');
    effHead.appendChild(el('strong', '', 'Retry Time Efficiency'));
    var prodMs = Math.max(0, m.executedDurationMs - m.wastedRetryDurationMs);
    effHead.appendChild(el('span', 'mono', 'Productive ' + fmtDuration(prodMs) + ' vs Wasted retries ' + fmtDuration(m.wastedRetryDurationMs)));
    eff.appendChild(effHead);
    var track = el('div', 'bar-track');
    var totalExec = m.executedDurationMs > 0 ? m.executedDurationMs : 1;
    var prodPct = m.executedDurationMs > 0 ? Math.max(0, Math.min(100, (prodMs / totalExec) * 100)) : 100;
    var wastePct = m.executedDurationMs > 0 ? Math.max(0, 100 - prodPct) : 0;
    var prodSeg = el('div', 'bar-segment-productive');
    prodSeg.style.width = prodPct.toFixed(2) + '%';
    var wasteSeg = el('div', 'bar-segment-wasted');
    wasteSeg.style.width = wastePct.toFixed(2) + '%';
    track.appendChild(prodSeg);
    track.appendChild(wasteSeg);
    eff.appendChild(track);
    kpiPanel.appendChild(eff);

    grid.appendChild(kpiPanel);
    shell.appendChild(grid);

    // Secondary row: Error signature groups + Slowest tests + History trends + Warnings
    var errorGroups = report.errorGroups || [];
    if (errorGroups.length > 0 || report.slowestTests.length > 0 || report.history || report.warnings.length > 0 || report.input.globalErrors.length > 0) {
      var secGrid = el('section', 'secondary-grid');

      if (errorGroups.length > 0) {
        var egPanel = el('div', 'panel');
        var egHead = el('div', 'panel-header');
        egHead.appendChild(el('h2', 'panel-title', 'Top Error Signatures'));
        egHead.appendChild(el('span', 'panel-subtitle', 'Click to filter matching tests'));
        egPanel.appendChild(egHead);
        var egList = el('div', 'slow-list');
        var topGroups = errorGroups.slice(0, 6);
        for (var egIdx = 0; egIdx < topGroups.length; egIdx++) {
          (function (grp) {
            var btn = el('button', 'error-group-item');
            btn.type = 'button';
            var isPressed = state.signatureFilter === grp.signature;
            btn.setAttribute('aria-pressed', isPressed ? 'true' : 'false');
            var topRow = el('div', 'slow-meta');
            topRow.appendChild(el('span', 'mono', grp.count + 'x (flaky: ' + grp.flakyCount + ', failed: ' + grp.failedCount + ')'));
            topRow.appendChild(el('span', 'panel-subtitle', grp.projects.join(', ')));
            btn.appendChild(topRow);
            btn.appendChild(el('div', 'mono test-location', grp.signature));
            btn.addEventListener('click', function () {
              state.signatureFilter = state.signatureFilter === grp.signature ? null : grp.signature;
              render();
            });
            egList.appendChild(btn);
          })(topGroups[egIdx]);
        }
        egPanel.appendChild(egList);
        secGrid.appendChild(egPanel);
      }

      if (report.slowestTests.length > 0) {
        var slowPanel = el('div', 'panel');
        var slowHead = el('div', 'panel-header');
        slowHead.appendChild(el('h2', 'panel-title', 'Slowest Executed Tests'));
        slowHead.appendChild(el('span', 'panel-subtitle', 'Top ' + report.slowestTests.length));
        slowPanel.appendChild(slowHead);

        var maxDur = report.slowestTests[0].totalDurationMs || 1;
        var slowList = el('div', 'slow-list');
        for (var s = 0; s < report.slowestTests.length; s++) {
          var entry = report.slowestTests[s];
          var sRow = el('div', 'slow-row');
          var sMeta = el('div', 'slow-meta');
          sMeta.appendChild(el('span', 'slow-title', entry.fullTitle + ' (' + entry.projectName + ')'));
          sMeta.appendChild(el('span', 'mono', fmtDuration(entry.totalDurationMs) + (entry.exceedsSlowThreshold ? ' [SLOW]' : '')));
          sRow.appendChild(sMeta);
          var barBg = el('div', 'slow-bar-bg');
          var barFill = el('div', 'slow-bar-fill');
          barFill.style.width = Math.max(4, (entry.totalDurationMs / maxDur) * 100).toFixed(1) + '%';
          if (entry.outcome === 'failed') barFill.style.background = 'var(--status-fail)';
          else if (entry.outcome === 'flaky') barFill.style.background = 'var(--status-flaky)';
          barBg.appendChild(barFill);
          sRow.appendChild(barBg);
          slowList.appendChild(sRow);
        }
        slowPanel.appendChild(slowList);
        secGrid.appendChild(slowPanel);
      }

      if (report.warnings.length > 0 || report.input.globalErrors.length > 0) {
        var warnPanel = el('div', 'panel');
        var warnHead = el('div', 'panel-header');
        warnHead.appendChild(el('h2', 'panel-title', 'Diagnostics & Warnings'));
        warnPanel.appendChild(warnHead);
        var wList = el('ul', 'warnings-list');
        for (var w = 0; w < report.warnings.length; w++) {
          wList.appendChild(el('li', '', report.warnings[w]));
        }
        for (var ge = 0; ge < report.input.globalErrors.length; ge++) {
          wList.appendChild(el('li', 'mono', 'Global error: ' + report.input.globalErrors[ge]));
        }
        warnPanel.appendChild(wList);
        secGrid.appendChild(warnPanel);
      }

      if (report.history && report.history.topChronicFlakyTests.length > 0) {
        var histPanel = el('div', 'panel');
        var histHead = el('div', 'panel-header');
        histHead.appendChild(el('h2', 'panel-title', 'Chronic Flaky Tests (History)'));
        histHead.appendChild(el('span', 'panel-subtitle mono', report.history.totalRunsRecorded + ' runs'));
        histPanel.appendChild(histHead);
        var histList = el('div', 'slow-list');
        var chronicList = report.history.topChronicFlakyTests.slice(0, 6);
        for (var ch = 0; ch < chronicList.length; ch++) {
          var cItem = chronicList[ch];
          var cRow = el('div', 'slow-row');
          var cMeta = el('div', 'slow-meta');
          cMeta.appendChild(el('span', 'slow-title', cItem.fullTitle + ' (' + cItem.projectName + ')'));
          cMeta.appendChild(el('span', 'mono', cItem.flakyRuns + '/' + cItem.runs + ' (' + cItem.flakyRateAcrossRunsPercent.toFixed(1) + '%)'));
          cRow.appendChild(cMeta);
          var cBg = el('div', 'slow-bar-bg');
          var cFill = el('div', 'slow-bar-fill');
          cFill.style.width = Math.max(4, Math.min(100, cItem.flakyRateAcrossRunsPercent)).toFixed(1) + '%';
          cFill.style.background = 'var(--status-flaky)';
          cBg.appendChild(cFill);
          cRow.appendChild(cBg);
          histList.appendChild(cRow);
        }
        histPanel.appendChild(histList);
        secGrid.appendChild(histPanel);
      }

      shell.appendChild(secGrid);
    }

    // Interactive Test Explorer
    var explorer = el('section', 'panel');
    var expHead = el('div', 'panel-header');
    expHead.appendChild(el('h2', 'panel-title', 'Interactive Test Explorer'));
    expHead.appendChild(el('span', 'panel-subtitle', 'Click any row to inspect attempt timeline'));
    explorer.appendChild(expHead);

    var controls = el('div', 'explorer-controls');
    var pills = el('div', 'filter-pills');
    var filterDefs = [
      { id: 'all', label: 'All', count: report.tests.length },
      { id: 'flaky', label: 'Flaky', count: m.flakyTests },
      { id: 'failed', label: 'Failed', count: m.failedTests },
      { id: 'passed', label: 'Passed', count: m.passedTests },
      { id: 'expected_failure', label: 'Expected Fail', count: m.expectedFailureTests },
      { id: 'skipped', label: 'Skipped', count: m.skippedTests },
      { id: 'interrupted', label: 'Interrupted', count: m.interruptedTests },
      { id: 'inconclusive', label: 'Inconclusive', count: m.inconclusiveTests }
    ];

    if (report.baseline) {
      filterDefs.splice(2, 0, { id: 'new_flaky', label: 'New Flaky', count: report.baseline.newFlakyCount });
    }

    var signatureTestKeys = null;
    if (state.signatureFilter) {
      for (var sg = 0; sg < errorGroups.length; sg++) {
        if (errorGroups[sg].signature === state.signatureFilter) {
          signatureTestKeys = new Set(errorGroups[sg].testKeys);
          break;
        }
      }
    }

    for (var f = 0; f < filterDefs.length; f++) {
      (function (fd) {
        if (fd.id !== 'all' && fd.count === 0) return;
        var pBtn = el('button', 'pill-btn', fd.label + ' (' + fd.count + ')');
        pBtn.type = 'button';
        pBtn.setAttribute('aria-pressed', state.outcomeFilter === fd.id ? 'true' : 'false');
        pBtn.addEventListener('click', function () {
          state.outcomeFilter = fd.id;
          render();
        });
        pills.appendChild(pBtn);
      })(filterDefs[f]);
    }
    controls.appendChild(pills);

    var searchGroup = el('div', 'search-sort-group');
    var searchInput = el('input', 'input-control');
    searchInput.type = 'search';
    searchInput.placeholder = 'Filter by title, file, or error...';
    searchInput.value = state.search;
    searchInput.addEventListener('input', function (ev) {
      state.search = ev.target.value;
      var cursor = ev.target.selectionStart;
      render();
      var fresh = document.getElementById('pw-search-box');
      if (fresh) {
        fresh.focus();
        if (typeof cursor === 'number') fresh.setSelectionRange(cursor, cursor);
      }
    });
    searchInput.id = 'pw-search-box';
    searchGroup.appendChild(searchInput);

    if (report.input.playwrightProjects.length > 1) {
      var projSelect = el('select', 'select-control');
      projSelect.appendChild(el('option', '', 'All Projects')).value = 'all';
      for (var p = 0; p < report.input.playwrightProjects.length; p++) {
        var opt = el('option', '', report.input.playwrightProjects[p]);
        opt.value = report.input.playwrightProjects[p];
        if (state.projectFilter === opt.value) opt.selected = true;
        projSelect.appendChild(opt);
      }
      projSelect.addEventListener('change', function (ev) {
        state.projectFilter = ev.target.value;
        render();
      });
      searchGroup.appendChild(projSelect);
    }

    var sortSelect = el('select', 'select-control');
    var sortOpts = [
      { value: 'default', label: 'Sort: File Order' },
      { value: 'duration', label: 'Sort: Slowest First' },
      { value: 'attempts', label: 'Sort: Most Attempts' }
    ];
    for (var so = 0; so < sortOpts.length; so++) {
      var sOpt = el('option', '', sortOpts[so].label);
      sOpt.value = sortOpts[so].value;
      if (state.sortBy === sOpt.value) sOpt.selected = true;
      sortSelect.appendChild(sOpt);
    }
    sortSelect.addEventListener('change', function (ev) {
      state.sortBy = ev.target.value;
      render();
    });
    searchGroup.appendChild(sortSelect);
    controls.appendChild(searchGroup);
    explorer.appendChild(controls);

    var q = state.search.trim().toLowerCase();
    var newFlakySet = new Set(report.baseline ? report.baseline.newFlakyTestKeys : []);
    var filtered = report.tests.filter(function (tc) {
      if (state.outcomeFilter === 'new_flaky') {
        if (!newFlakySet.has(tc.testKey)) return false;
      } else if (state.outcomeFilter !== 'all' && tc.outcome !== state.outcomeFilter) {
        return false;
      }
      if (signatureTestKeys && !signatureTestKeys.has(tc.testKey)) return false;
      if (state.projectFilter !== 'all' && tc.projectName !== state.projectFilter) return false;
      if (q) {
        var hay = (tc.fullTitle + ' ' + tc.file + ' ' + tc.projectName + ' ' + (tc.primaryErrorSummary || '')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (state.sortBy === 'duration') {
      filtered = filtered.slice().sort(function (a, b) { return b.totalDurationMs - a.totalDurationMs; });
    } else if (state.sortBy === 'attempts') {
      filtered = filtered.slice().sort(function (a, b) { return b.attemptCount - a.attemptCount || b.totalDurationMs - a.totalDurationMs; });
    }

    // Rendering every row of a large report makes each keystroke rebuild tens of thousands
    // of nodes, so rows are added one page at a time. Changing a filter starts again at one page.
    var filterKey = JSON.stringify([state.outcomeFilter, state.projectFilter, state.signatureFilter, q, state.sortBy]);
    if (filterKey !== state.filterKey) {
      state.filterKey = filterKey;
      state.rowLimit = PAGE_SIZE;
    }
    var shownCount = Math.min(filtered.length, state.rowLimit);

    if (filtered.length === 0) {
      explorer.appendChild(el('div', 'empty-state', 'No tests match the current search or filter criteria.'));
    } else {
      var wrap = el('div', 'table-wrap');
      var table = el('table', 'test-table');
      var thead = el('thead', '');
      var headTr = el('tr', '');
      ['Outcome', 'Test Case', 'Project', 'Attempts', 'Duration'].forEach(function (col) {
        headTr.appendChild(el('th', '', col));
      });
      thead.appendChild(headTr);
      table.appendChild(thead);

      var tbody = el('tbody', '');
      for (var idx = 0; idx < shownCount; idx++) {
        (function (tc) {
          var tr = el('tr', 'test-row');
          var tdOutcome = el('td', '');
          tdOutcome.appendChild(el('span', 'chip chip-' + tc.outcome, outcomeLabel(tc.outcome)));
          tr.appendChild(tdOutcome);

          var tdTitle = el('td', '');
          tdTitle.appendChild(el('div', 'test-name', tc.fullTitle));
          var locText = tc.file + (tc.line > 0 ? ':' + tc.line : '') + (tc.repeatIndex > 0 ? ' [repeat #' + (tc.repeatIndex + 1) + ']' : '');
          tdTitle.appendChild(el('div', 'test-location mono', locText));
          if (tc.primaryErrorSummary) {
            tdTitle.appendChild(el('div', 'test-location mono', tc.primaryErrorSummary));
          }
          tr.appendChild(tdTitle);

          tr.appendChild(el('td', 'mono', tc.projectName));

          var tdAtt = el('td', '');
          var strip = el('div', 'attempt-strip');
          if (tc.attempts.length === 0) {
            strip.appendChild(el('span', 'attempt-dot attempt-skipped', 'none'));
          } else {
            for (var a = 0; a < tc.attempts.length; a++) {
              var att = tc.attempts[a];
              strip.appendChild(el('span', 'attempt-dot attempt-' + att.status, '#' + att.attemptNumber + ' ' + att.status));
            }
          }
          tdAtt.appendChild(strip);
          tr.appendChild(tdAtt);

          tr.appendChild(el('td', 'mono', fmtDuration(tc.totalDurationMs)));

          var isExpanded = state.expandedKeys.has(tc.testKey);
          tr.tabIndex = 0;
          tr.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
          function toggleRow() {
            if (state.expandedKeys.has(tc.testKey)) state.expandedKeys.delete(tc.testKey);
            else state.expandedKeys.add(tc.testKey);
            render();
          }
          tr.addEventListener('click', toggleRow);
          tr.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter' || ev.key === ' ') {
              ev.preventDefault();
              toggleRow();
            }
          });
          tbody.appendChild(tr);

          if (isExpanded) {
            var dTr = el('tr', 'detail-row');
            var dTd = el('td', '');
            dTd.colSpan = 5;
            var timeline = el('div', 'attempt-timeline');
            var metaNote = 'Expected: ' + tc.expectedStatus + ' | Sub-status: ' + tc.subStatus + ' | Basis: ' + tc.classificationBasis;
            if (tc.diagnosticNote) metaNote += ' | Note: ' + tc.diagnosticNote;
            timeline.appendChild(el('div', 'panel-subtitle mono', metaNote));

            if (tc.attempts.length === 0) {
              timeline.appendChild(el('div', 'panel-subtitle', 'No execution attempts were recorded for this test.'));
            } else {
              for (var da = 0; da < tc.attempts.length; da++) {
                var dAtt = tc.attempts[da];
                var card = el('div', 'attempt-card');
                var cHead = el('div', 'attempt-card-head');
                cHead.appendChild(el('strong', 'mono', 'Attempt #' + dAtt.attemptNumber + ' (retry=' + dAtt.retry + ') — ' + dAtt.status));
                cHead.appendChild(el('span', 'mono', fmtDuration(dAtt.durationMs) + (dAtt.workerIndex !== undefined ? ' | worker #' + dAtt.workerIndex : '')));
                card.appendChild(cHead);
                if (dAtt.errorSummary) {
                  card.appendChild(el('div', 'error-box', dAtt.errorSummary));
                }
                timeline.appendChild(card);
              }
            }
            dTd.appendChild(timeline);
            dTr.appendChild(dTd);
            tbody.appendChild(dTr);
          }
        })(filtered[idx]);
      }

      table.appendChild(tbody);
      wrap.appendChild(table);
      explorer.appendChild(wrap);

      if (filtered.length > shownCount) {
        var pager = el('div', 'explorer-pager');
        pager.appendChild(el('span', 'panel-subtitle', 'Showing ' + shownCount + ' of ' + filtered.length + ' matching tests'));
        var remaining = filtered.length - shownCount;
        var moreBtn = el('button', 'btn', 'Show ' + Math.min(PAGE_SIZE, remaining) + ' more');
        moreBtn.type = 'button';
        moreBtn.id = 'pw-show-more';
        moreBtn.addEventListener('click', function () {
          state.rowLimit += PAGE_SIZE;
          render();
        });
        pager.appendChild(moreBtn);
        explorer.appendChild(pager);
      }
    }

    shell.appendChild(explorer);
    root.appendChild(shell);
  }

  initTheme();
  render();

  if (window.__PW_FLAKE_LIVE__ && typeof EventSource !== 'undefined') {
    var es = new EventSource('/events');
    es.addEventListener('open', function () {
      state.liveStatus = 'connected';
      render();
    });
    es.addEventListener('report-updated', function (ev) {
      try {
        state.report = hydrateReport(JSON.parse(ev.data));
        state.liveStatus = 'connected';
        render();
      } catch (_e) {}
    });
    es.addEventListener('report-error', function () {
      state.liveStatus = 'error';
      render();
    });
    es.addEventListener('error', function () {
      state.liveStatus = 'reconnecting';
      render();
    });
  }
})();
`;

export function renderHtmlReport(report: AnalysisReport, options: HtmlRenderOptions = {}): string {
  const safeTitle = escapeHtmlText(`Playwright Flake Analyzer — ${report.input.fileName}`);
  const serializedReport = serializeReportForHtmlScript(report);
  const liveFlag = options.liveMode ? 'true' : 'false';
  const nonceAttr =
    options.nonce !== undefined && /^[A-Za-z0-9+/=_-]+$/.test(options.nonce)
      ? ` nonce="${options.nonce}"`
      : '';
  const { metrics } = report;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeTitle}</title>
  <style${nonceAttr}>${REPORT_CSS}</style>
</head>
<body>
  <div id="app">
    <main class="page-shell">
      <div class="panel">
        <h1 class="brand-title">${safeTitle}</h1>
        <p class="brand-meta">Total: ${String(metrics.totalLogicalTests)} | Passed: ${String(metrics.passedTests)} | Flaky: ${String(metrics.flakyTests)} | Failed: ${String(metrics.failedTests)} | Flaky Rate: ${metrics.flakyRatePercent.toFixed(2)}%</p>
      </div>
    </main>
  </div>
  <noscript>
    <p class="noscript-note">Enable JavaScript to inspect the interactive charts, search filters, and attempt timelines.</p>
  </noscript>
  <script${nonceAttr}>
    window.__PW_FLAKE_LIVE__ = ${liveFlag};
    window.__PW_FLAKE_REPORT__ = ${serializedReport};
  </script>
  <script${nonceAttr}>${CLIENT_SCRIPT}</script>
</body>
</html>
`;
}
