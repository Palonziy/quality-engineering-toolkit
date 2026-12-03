import type { AuthzRegressionReport, ResolvedTestCase } from '../domain/types.js';
import {
  DEFAULT_MAX_DISPLAY,
  escapeMdText,
  formatInlineCode,
  formatTableCodeCell,
  sliceForDisplay,
} from './format-helpers.js';

export interface MarkdownRenderOptions {
  maxDisplay?: number;
}

export function renderMarkdownReport(
  report: AuthzRegressionReport,
  options: MarkdownRenderOptions = {},
): string {
  const maxDisplay = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const { metrics } = report;
  const lines: string[] = [];

  lines.push('# API Authorization Regression Report');
  lines.push('');
  lines.push(
    `**Target:** ${formatInlineCode(report.target.baseUrl)} | **Environment:** ${formatInlineCode(report.target.environment)} | **OpenAPI:** ${report.target.openApiSpecVersion ? formatInlineCode(report.target.openApiSpecVersion) : '_none_'} | **Mutations:** ${report.target.mutationsEnabled ? 'enabled (opt-in)' : 'read-only'} | **Schema:** \`v${report.schemaVersion}\``,
  );
  lines.push('');

  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Planned cases | ${String(metrics.plannedCases)} |`);
  lines.push(`| Executed cases | ${String(metrics.executedCases)} |`);
  lines.push(`| Passed | ${String(metrics.passedCases)} |`);
  lines.push(`| Policy failures | ${String(metrics.failedCases)} |`);
  lines.push(`| Runtime / safety errors | ${String(metrics.errorCases)} |`);
  lines.push(`| Pass rate | ${metrics.passRatePercent.toFixed(2)}% |`);
  lines.push(`| BOLA failures (API1) | ${String(metrics.bolaFailures)} |`);
  lines.push(`| BFLA failures (API5) | ${String(metrics.bflaFailures)} |`);
  lines.push(`| Cross-tenant failures | ${String(metrics.crossTenantFailures)} |`);
  lines.push(`| AuthN / soft-200 failures | ${String(metrics.authnFailures)} |`);
  if (metrics.openApiOperationsTotal !== null) {
    lines.push(
      `| OpenAPI operation coverage | ${String(metrics.openApiOperationsCovered ?? 0)} / ${String(metrics.openApiOperationsTotal)} (${(metrics.openApiCoveragePercent ?? 0).toFixed(2)}%) |`,
    );
    lines.push(
      `| OpenAPI depth coverage (allow+deny) | ${String(metrics.openApiDepthCoveredOperations ?? 0)} / ${String(metrics.openApiOperationsTotal)} (${(metrics.openApiDepthCoveragePercent ?? 0).toFixed(2)}%) |`,
    );
  }
  lines.push(`| Execution duration | ${String(metrics.durationMs)} ms |`);
  lines.push('');

  const nonPassing = report.results.filter((r) => r.verdict !== 'pass');
  if (nonPassing.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(nonPassing, maxDisplay);
    lines.push('## Regressions & Errors');
    lines.push('');
    lines.push(
      '| Verdict | Type | OWASP | Actor | Resource | Request | Expected | Actual | Details |',
    );
    lines.push('| --- | --- | --- | --- | --- | --- | --- | ---: | --- |');
    for (const r of visible) {
      lines.push(
        `| ${r.verdict.toUpperCase()} | ${formatTableCodeCell(r.failureType ?? 'FAIL')} | ${escapeMdText(r.owaspCategory ?? '-')} | ${formatTableCodeCell(r.actorId)} | ${formatTableCodeCell(r.resourceId)} | ${formatTableCodeCell(`${r.method} ${r.resolvedPath}`)} | ${escapeMdText(`${r.expectedDecision} [${r.expectedStatus.join(',')}]`)} | ${r.actualStatus !== null ? String(r.actualStatus) : '-'} | ${escapeMdText(r.reason)} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(`_Omitted ${String(omittedCount)} additional non-passing case(s)._`);
    }
    lines.push('');
  }

  if (report.uncoveredOperations.length > 0) {
    const { visible, omittedCount } = sliceForDisplay(report.uncoveredOperations, maxDisplay);
    lines.push('## Uncovered OpenAPI Operations');
    lines.push('');
    lines.push('| Method | Path | operationId | Schemes |');
    lines.push('| --- | --- | --- | --- |');
    for (const op of visible) {
      lines.push(
        `| ${formatTableCodeCell(op.method)} | ${formatTableCodeCell(op.pathTemplate)} | ${op.operationId ? formatTableCodeCell(op.operationId) : '-'} | ${escapeMdText(op.securitySchemes.join(', ') || 'none')} |`,
      );
    }
    if (omittedCount > 0) {
      lines.push('');
      lines.push(`_Omitted ${String(omittedCount)} more uncovered operation(s)._`);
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

export function renderPlanMarkdown(cases: ResolvedTestCase[], warnings: string[]): string {
  const lines: string[] = ['# Authorization Matrix Plan', ''];
  lines.push(`Planned cases: **${String(cases.length)}**`, '');
  lines.push('| Case ID | Actor | Resource | Method | Resolved Path | Decision | Category |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');
  for (const c of cases) {
    lines.push(
      `| ${formatTableCodeCell(c.caseId)} | ${formatTableCodeCell(c.actorId)} | ${formatTableCodeCell(c.resourceId)} | ${formatTableCodeCell(c.method)} | ${formatTableCodeCell(c.resolvedPath)} | ${escapeMdText(`${c.expectedDecision} [${c.expectedStatus.join(',')}]`)} | ${formatTableCodeCell(c.inferredCategory)} |`,
    );
  }
  if (warnings.length > 0) {
    lines.push('', '## Warnings', '');
    for (const w of warnings) {
      lines.push(`- ${escapeMdText(w)}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
