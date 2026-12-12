import { z } from 'zod';
import { adaptPlaywrightReport } from '../adapter/playwright-adapter.js';
import { tryParsePlaywrightJsonReport } from '../adapter/playwright-schema.js';
import { InputFileError } from '../domain/errors.js';
import type { AnalyzedTestCase, BaselineComparison } from '../domain/types.js';
import { classifyTestCase } from './classifier.js';
import { compareCodeUnits } from './metrics.js';
import { matchesReportedFile, normalizePathPrefix } from './path-prefix.js';

export interface BaselineCompareOptions {
  /** Playwright `config.rootDir` of the current report, used to accept repository-relative quarantine paths. */
  rootDir?: string | null;
}

const QuarantineEntrySchema = z.union([
  z.string().min(1),
  z.object({
    testKey: z.string().optional(),
    file: z.string().optional(),
    title: z.string().optional(),
    fullTitle: z.string().optional(),
    project: z.string().optional(),
    projectName: z.string().optional(),
  }),
]);

const QuarantineFileSchema = z.object({
  quarantined: z.array(QuarantineEntrySchema),
});

const PreviousAnalysisTestSchema = z.object({
  testKey: z.string(),
  file: z.string(),
  title: z.string().optional(),
  fullTitle: z.string(),
  projectName: z.string(),
  outcome: z.string(),
});

const PreviousAnalysisReportSchema = z.object({
  schemaVersion: z.string(),
  flakyTests: z.array(PreviousAnalysisTestSchema),
  failedTests: z.array(PreviousAnalysisTestSchema).optional(),
});

interface QuarantineRule {
  testKey?: string;
  file?: string;
  title?: string;
  project?: string;
}

interface BaselineIndex {
  flakyKeys: Set<string>;
  flakyFingerprints: Set<string>;
  failedKeys: Set<string>;
  failedFingerprints: Set<string>;
  quarantineRules: QuarantineRule[];
  flakyTestsList: Array<{ testKey: string; fingerprint: string }>;
}

function toPosix(val: string): string {
  return val.replace(/\\/g, '/');
}

function makeFingerprint(file: string, fullTitle: string, projectName: string): string {
  return `${toPosix(file)}::${fullTitle}::${projectName}`;
}

function testFingerprint(test: AnalyzedTestCase): string {
  return makeFingerprint(test.file, test.fullTitle, test.projectName);
}

function extractBaselineIndex(rawBaseline: unknown): BaselineIndex {
  if (rawBaseline === null || typeof rawBaseline !== 'object' || Array.isArray(rawBaseline)) {
    throw new InputFileError(
      'Invalid baseline/quarantine JSON: expected a JSON object at top level.',
    );
  }

  const index: BaselineIndex = {
    flakyKeys: new Set(),
    flakyFingerprints: new Set(),
    failedKeys: new Set(),
    failedFingerprints: new Set(),
    quarantineRules: [],
    flakyTestsList: [],
  };

  // 1. Check if it is a previous pw-flake AnalysisReport JSON
  const prevReport = PreviousAnalysisReportSchema.safeParse(rawBaseline);
  if (prevReport.success) {
    for (const t of prevReport.data.flakyTests) {
      const fp = makeFingerprint(t.file, t.fullTitle, t.projectName);
      index.flakyKeys.add(t.testKey);
      index.flakyFingerprints.add(fp);
      index.flakyTestsList.push({ testKey: t.testKey, fingerprint: fp });
    }
    for (const t of prevReport.data.failedTests ?? []) {
      const fp = makeFingerprint(t.file, t.fullTitle, t.projectName);
      index.failedKeys.add(t.testKey);
      index.failedFingerprints.add(fp);
    }
    return index;
  }

  // 2. Check if it is a quarantine file { quarantined: [...] }
  const quarantine = QuarantineFileSchema.safeParse(rawBaseline);
  if (quarantine.success) {
    for (const entry of quarantine.data.quarantined) {
      if (typeof entry === 'string') {
        index.flakyKeys.add(entry);
        index.flakyFingerprints.add(entry);
        index.quarantineRules.push({ title: entry });
      } else {
        const rule: QuarantineRule = {};
        if (entry.testKey) {
          rule.testKey = entry.testKey;
          index.flakyKeys.add(entry.testKey);
        }
        const file = entry.file ? normalizePathPrefix(entry.file) : '';
        const title = entry.fullTitle ?? entry.title ?? '';
        const proj = entry.projectName ?? entry.project ?? '';
        if (file) rule.file = file;
        if (title) rule.title = title;
        if (proj) rule.project = proj;

        if (file && title && proj) {
          index.flakyFingerprints.add(makeFingerprint(file, title, proj));
        }
        // Always keep the selector as a rule as well: the fingerprint only matches the full
        // title verbatim, while the rule also matches the short title of a describe-nested test
        // and repository-relative file paths.
        if (rule.file || rule.title || rule.project) {
          index.quarantineRules.push(rule);
        }
      }
    }
    return index;
  }

  // 3. Check if it is a raw Playwright JSONReport
  const rawPlaywright = tryParsePlaywrightJsonReport(rawBaseline);
  if (rawPlaywright !== null) {
    const normalized = adaptPlaywrightReport(rawPlaywright, { redact: true });
    for (const tc of normalized.tests) {
      const classified = classifyTestCase(tc);
      const fp = testFingerprint(classified);
      if (classified.outcome === 'flaky') {
        index.flakyKeys.add(classified.testKey);
        index.flakyFingerprints.add(fp);
        index.flakyTestsList.push({ testKey: classified.testKey, fingerprint: fp });
      } else if (classified.outcome === 'failed') {
        index.failedKeys.add(classified.testKey);
        index.failedFingerprints.add(fp);
      }
    }
    return index;
  }

  throw new InputFileError(
    'Unsupported baseline format: expected a previous pw-flake JSON report, a Playwright JSON report, or a quarantine file ({ "quarantined": [...] }).',
  );
}

function matchesQuarantineRule(
  test: AnalyzedTestCase,
  rule: QuarantineRule,
  rootDir: string | null,
): boolean {
  if (rule.testKey && rule.testKey === test.testKey) {
    return true;
  }
  const hasFieldSelector = Boolean(rule.file || rule.title || rule.project);
  if (!hasFieldSelector) {
    return false;
  }
  if (rule.file && !matchesReportedFile(toPosix(test.file), rule.file, rootDir)) {
    return false;
  }
  if (rule.title && test.fullTitle !== rule.title && test.title !== rule.title) {
    return false;
  }
  if (rule.project && test.projectName !== rule.project && test.projectId !== rule.project) {
    return false;
  }
  return true;
}

function matchesBaseline(
  test: AnalyzedTestCase,
  keys: Set<string>,
  fingerprints: Set<string>,
  quarantineRules: QuarantineRule[],
  rootDir: string | null,
): boolean {
  if (keys.has(test.testKey) || fingerprints.has(testFingerprint(test))) {
    return true;
  }
  return quarantineRules.some((rule) => matchesQuarantineRule(test, rule, rootDir));
}

export function compareAgainstBaseline(
  currentTests: AnalyzedTestCase[],
  rawBaseline: unknown,
  baselineSource: string,
  options: BaselineCompareOptions = {},
): BaselineComparison {
  const index = extractBaselineIndex(rawBaseline);
  const rootDir = options.rootDir ?? null;

  const newFlakyTestKeys: string[] = [];
  const knownFlakyTestKeys: string[] = [];
  const newFailedTestKeys: string[] = [];

  const currentByKey = new Map<string, AnalyzedTestCase>();
  const currentByFingerprint = new Map<string, AnalyzedTestCase>();

  for (const test of currentTests) {
    currentByKey.set(test.testKey, test);
    currentByFingerprint.set(testFingerprint(test), test);

    if (test.outcome === 'flaky') {
      if (
        matchesBaseline(
          test,
          index.flakyKeys,
          index.flakyFingerprints,
          index.quarantineRules,
          rootDir,
        )
      ) {
        knownFlakyTestKeys.push(test.testKey);
      } else {
        newFlakyTestKeys.push(test.testKey);
      }
    } else if (test.outcome === 'failed') {
      if (
        !matchesBaseline(
          test,
          index.failedKeys,
          index.failedFingerprints,
          index.quarantineRules,
          rootDir,
        )
      ) {
        newFailedTestKeys.push(test.testKey);
      }
    }
  }

  const resolvedFlakyKeySet = new Set<string>();
  for (const baseFlaky of index.flakyTestsList) {
    const match =
      currentByKey.get(baseFlaky.testKey) ?? currentByFingerprint.get(baseFlaky.fingerprint);
    if (match && (match.outcome === 'passed' || match.outcome === 'expected_failure')) {
      resolvedFlakyKeySet.add(match.testKey);
    }
  }

  const resolvedFlakyTestKeys = Array.from(resolvedFlakyKeySet);

  return {
    baselineSource,
    newFlakyCount: newFlakyTestKeys.length,
    knownFlakyCount: knownFlakyTestKeys.length,
    resolvedFlakyCount: resolvedFlakyTestKeys.length,
    newFailedCount: newFailedTestKeys.length,
    newFlakyTestKeys: newFlakyTestKeys.sort(compareCodeUnits),
    knownFlakyTestKeys: knownFlakyTestKeys.sort(compareCodeUnits),
    resolvedFlakyTestKeys: resolvedFlakyTestKeys.sort(compareCodeUnits),
    newFailedTestKeys: newFailedTestKeys.sort(compareCodeUnits),
  };
}
