import { adaptPlaywrightReport } from '../adapter/playwright-adapter.js';
import { validatePlaywrightJsonReport } from '../adapter/playwright-schema.js';
import { CliUsageError } from '../domain/errors.js';
import { REPORT_SCHEMA_VERSION } from '../domain/types.js';
import type {
  AnalysisOptions,
  AnalysisReport,
  AnalyzedTestCase,
  BaselineComparison,
  NormalizedReport,
  NormalizedTestCase,
} from '../domain/types.js';
import { compareAgainstBaseline } from './baseline.js';
import { classifyTestCase } from './classifier.js';
import { groupErrorsBySignature } from './error-grouping.js';
import {
  DEFAULT_SLOW_LIMIT,
  calculateMetrics,
  compareCodeUnits,
  identifySlowestTests,
} from './metrics.js';
import { derivePathPrefix, normalizePathPrefix } from './path-prefix.js';
import { evaluateQualityGate } from './quality-gate.js';

export const TOOL_VERSION = '0.1.2';

/**
 * Maps a logical outcome to the status Playwright itself reports for the test
 * (`expected`, `unexpected`, `flaky`, `skipped`). `null` means "no comparable status".
 */
function expectedPlaywrightStatus(test: AnalyzedTestCase): string | null {
  switch (test.outcome) {
    case 'passed':
    case 'expected_failure':
      return 'expected';
    case 'failed':
      return 'unexpected';
    case 'flaky':
      return 'flaky';
    case 'skipped':
    case 'interrupted':
      return 'skipped';
    case 'inconclusive':
      return null;
  }
}

const KNOWN_PLAYWRIGHT_STATUSES = new Set(['expected', 'unexpected', 'flaky', 'skipped']);

function countPlaywrightStatusMismatches(tests: AnalyzedTestCase[]): number {
  let mismatches = 0;
  for (const test of tests) {
    const reported = test.reportedStatus;
    if (reported === undefined || !KNOWN_PLAYWRIGHT_STATUSES.has(reported)) {
      continue;
    }
    const expected = expectedPlaywrightStatus(test);
    if (expected !== null && expected !== reported) {
      mismatches += 1;
    }
  }
  return mismatches;
}

function sortTestsDeterministically(tests: AnalyzedTestCase[]): AnalyzedTestCase[] {
  return [...tests].sort((a, b) => {
    const fileCmp = compareCodeUnits(a.file, b.file);
    if (fileCmp !== 0) return fileCmp;
    if (a.line !== b.line) return a.line - b.line;
    const titleCmp = compareCodeUnits(a.fullTitle, b.fullTitle);
    if (titleCmp !== 0) return titleCmp;
    const projectCmp = compareCodeUnits(a.projectName, b.projectName);
    if (projectCmp !== 0) return projectCmp;
    return a.repeatIndex - b.repeatIndex;
  });
}

function normalizeTag(tag: string): string {
  return tag.startsWith('@') ? tag.slice(1) : tag;
}

function filterTests(
  tests: NormalizedTestCase[],
  projectFilter: string[],
  tagFilter: string[],
): NormalizedTestCase[] {
  if (projectFilter.length === 0 && tagFilter.length === 0) {
    return tests;
  }
  const projectSet = new Set(projectFilter);
  const tagSet = new Set(tagFilter.map(normalizeTag));

  return tests.filter((t) => {
    if (projectSet.size > 0 && !projectSet.has(t.projectName) && !projectSet.has(t.projectId)) {
      return false;
    }
    if (tagSet.size > 0) {
      const testTags = t.tags.map(normalizeTag);
      if (!testTags.some((tag) => tagSet.has(tag))) {
        return false;
      }
    }
    return true;
  });
}

export function analyzeNormalizedReport(
  normalized: NormalizedReport,
  options: AnalysisOptions = {},
): AnalysisReport {
  const slowLimit = options.slowLimit ?? DEFAULT_SLOW_LIMIT;
  const slowThresholdMs = options.slowThresholdMs ?? 0;

  if (!Number.isSafeInteger(slowLimit) || slowLimit < 0) {
    throw new CliUsageError('Invalid slowLimit: expected a non-negative integer.');
  }
  if (!Number.isFinite(slowThresholdMs) || slowThresholdMs < 0) {
    throw new CliUsageError('Invalid slowThresholdMs: expected a non-negative finite number.');
  }

  const projectFilter = (options.projectFilter ?? []).filter((p) => p.length > 0);
  const tagFilter = (options.tagFilter ?? []).filter((t) => t.length > 0);
  const filteredTests = filterTests(normalized.tests, projectFilter, tagFilter);

  const analyzedTests = sortTestsDeterministically(
    filteredTests.map((testCase) => classifyTestCase(testCase)),
  );

  const metrics = calculateMetrics(analyzedTests, normalized.reportDurationMs);
  const slowestTests = identifySlowestTests(analyzedTests, slowLimit, slowThresholdMs);
  const errorGroups = groupErrorsBySignature(analyzedTests);

  let baseline: BaselineComparison | undefined;
  if (options.baselineData !== undefined) {
    baseline = compareAgainstBaseline(
      analyzedTests,
      options.baselineData,
      options.baselineSource ?? 'baseline.json',
      { rootDir: normalized.rootDir ?? null },
    );
  }

  const qualityGate = evaluateQualityGate(metrics, options.qualityGate, baseline, {
    globalErrorCount: normalized.globalErrorSummaries.length,
  });

  const pathPrefix =
    options.pathPrefix !== undefined
      ? normalizePathPrefix(options.pathPrefix)
      : derivePathPrefix(normalized.rootDir, options.workspaceDir);

  const warnings: string[] = [...normalized.adapterWarnings];
  if (analyzedTests.length === 0) {
    warnings.push(
      projectFilter.length > 0 || tagFilter.length > 0
        ? 'No test cases matched the configured project/tag filters.'
        : 'No test cases were found in the Playwright JSON report.',
    );
  }
  if (normalized.globalErrorSummaries.length > 0) {
    warnings.push(
      `Report contains ${String(normalized.globalErrorSummaries.length)} top-level global error(s) outside individual test results.`,
    );
  }
  if (metrics.interruptedTests > 0) {
    warnings.push(
      `${String(metrics.interruptedTests)} test(s) were interrupted or did not execute due to an early abort.`,
    );
  }
  if (metrics.inconclusiveTests > 0) {
    warnings.push(
      `${String(metrics.inconclusiveTests)} test(s) could not be classified conclusively due to incomplete or unrecognized data.`,
    );
  }
  const statusMismatches = countPlaywrightStatusMismatches(analyzedTests);
  if (statusMismatches > 0) {
    warnings.push(
      `${String(statusMismatches)} test(s) were classified differently from the status Playwright recorded for them; compare "outcome" with "reportedStatus" in the JSON output.`,
    );
  }

  const report: AnalysisReport = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: {
      name: 'playwright-flake-analyzer',
      version: options.toolVersion ?? TOOL_VERSION,
    },
    input: {
      fileName: options.inputFileName ?? 'playwright-report.json',
      startTime: normalized.startTime,
      playwrightProjects: normalized.projects,
      globalErrorCount: normalized.globalErrorSummaries.length,
      globalErrors: normalized.globalErrorSummaries,
      redactionApplied: options.redact ?? true,
      pathPrefix,
      filtersApplied: {
        projects: projectFilter,
        tags: tagFilter,
      },
    },
    metrics,
    flakyTests: analyzedTests.filter((t) => t.outcome === 'flaky'),
    failedTests: analyzedTests.filter((t) => t.outcome === 'failed'),
    interruptedTests: analyzedTests.filter((t) => t.outcome === 'interrupted'),
    inconclusiveTests: analyzedTests.filter((t) => t.outcome === 'inconclusive'),
    slowestTests,
    errorGroups,
    tests: analyzedTests,
    warnings,
    qualityGate,
  };

  if (baseline !== undefined) {
    report.baseline = baseline;
  }

  return report;
}

export function analyzePlaywrightReport(
  rawReportData: unknown,
  options: AnalysisOptions = {},
): AnalysisReport {
  const redact = options.redact ?? true;
  const validated = validatePlaywrightJsonReport(rawReportData);
  const normalized = adaptPlaywrightReport(validated, { redact });
  return analyzeNormalizedReport(normalized, { ...options, redact });
}
