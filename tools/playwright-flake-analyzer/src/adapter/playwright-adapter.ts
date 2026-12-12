import {
  formatDescriptiveText,
  formatErrorSummary,
  sanitizeDisplayText,
} from '../domain/redaction.js';
import type {
  AttemptStatus,
  NormalizedAttempt,
  NormalizedReport,
  NormalizedTestCase,
  SourceLocation,
  TestAnnotationInfo,
} from '../domain/types.js';
import type {
  RawPlaywrightError,
  RawPlaywrightReport,
  RawPlaywrightSpec,
  RawPlaywrightSuite,
  RawPlaywrightTest,
  RawPlaywrightTestResult,
} from './playwright-schema.js';

const KNOWN_ATTEMPT_STATUSES = new Set<AttemptStatus>([
  'passed',
  'failed',
  'timedOut',
  'skipped',
  'interrupted',
]);

function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

function normalizeAttemptStatus(rawStatus: string | null | undefined): AttemptStatus {
  if (!rawStatus) {
    return 'unknown';
  }
  if (KNOWN_ATTEMPT_STATUSES.has(rawStatus as AttemptStatus)) {
    return rawStatus as AttemptStatus;
  }
  return 'unknown';
}

function extractErrorText(error: RawPlaywrightError | null | undefined): string | undefined {
  if (!error) {
    return undefined;
  }
  if (typeof error.message === 'string' && error.message.trim().length > 0) {
    return error.message;
  }
  if (typeof error.value === 'string' && error.value.trim().length > 0) {
    return error.value;
  }
  return undefined;
}

function extractPrimaryResultError(
  result: RawPlaywrightTestResult,
  redact: boolean,
): string | undefined {
  const fromPrimary = extractErrorText(result.error);
  if (fromPrimary) {
    return formatErrorSummary(fromPrimary, redact);
  }
  for (const err of result.errors ?? []) {
    const text = extractErrorText(err);
    if (text) {
      return formatErrorSummary(text, redact);
    }
  }
  return undefined;
}

function normalizeLocation(
  rawLoc:
    | {
        file?: string | null | undefined;
        line?: number | null | undefined;
        column?: number | null | undefined;
      }
    | null
    | undefined,
): SourceLocation | undefined {
  if (!rawLoc || typeof rawLoc.file !== 'string' || rawLoc.file.length === 0) {
    return undefined;
  }
  return {
    file: toPosixPath(sanitizeDisplayText(rawLoc.file)),
    line: typeof rawLoc.line === 'number' && Number.isFinite(rawLoc.line) ? rawLoc.line : 0,
    column: typeof rawLoc.column === 'number' && Number.isFinite(rawLoc.column) ? rawLoc.column : 0,
  };
}

function validRetryKey(rawRetry: number | null | undefined): number {
  return typeof rawRetry === 'number' && Number.isFinite(rawRetry) && rawRetry >= 0
    ? rawRetry
    : Number.MAX_SAFE_INTEGER;
}

function normalizeAttempts(
  rawResults: RawPlaywrightTestResult[],
  redact: boolean,
  warnings: string[],
  testTitle: string,
): NormalizedAttempt[] {
  const sorted = [...rawResults].sort((a, b) => validRetryKey(a.retry) - validRetryKey(b.retry));

  return sorted.map((result, index) => {
    const status = normalizeAttemptStatus(result.status);
    const safeRawStatus =
      typeof result.status === 'string' ? sanitizeDisplayText(result.status) : undefined;

    if (status === 'unknown') {
      warnings.push(
        `Test "${testTitle}" attempt #${String(index + 1)} has missing or unrecognized status "${safeRawStatus ?? 'null'}".`,
      );
    }

    const durationMs =
      typeof result.duration === 'number' &&
      Number.isFinite(result.duration) &&
      result.duration >= 0
        ? result.duration
        : 0;

    const retry =
      typeof result.retry === 'number' && Number.isFinite(result.retry) && result.retry >= 0
        ? result.retry
        : index;

    const attempt: NormalizedAttempt = {
      attemptNumber: index + 1,
      retry,
      status,
      durationMs,
    };

    if (safeRawStatus !== undefined) {
      attempt.rawStatus = safeRawStatus;
    }
    if (typeof result.startTime === 'string' && result.startTime.length > 0) {
      attempt.startTime = sanitizeDisplayText(result.startTime);
    }
    if (typeof result.workerIndex === 'number' && Number.isFinite(result.workerIndex)) {
      attempt.workerIndex = result.workerIndex;
    }

    const errorSummary = extractPrimaryResultError(result, redact);
    if (errorSummary) {
      attempt.errorSummary = errorSummary;
    }

    const errorLocation =
      normalizeLocation(result.errorLocation) ?? normalizeLocation(result.error?.location);
    if (errorLocation) {
      attempt.errorLocation = errorLocation;
    }

    return attempt;
  });
}

function normalizeAnnotations(rawTest: RawPlaywrightTest, redact: boolean): TestAnnotationInfo[] {
  const result: TestAnnotationInfo[] = [];
  for (const ann of rawTest.annotations ?? []) {
    if (typeof ann.type === 'string' && ann.type.length > 0) {
      const safeType = sanitizeDisplayText(ann.type);
      if (safeType.length === 0) {
        continue;
      }
      const entry: TestAnnotationInfo = { type: safeType };
      if (typeof ann.description === 'string' && ann.description.length > 0) {
        // Descriptions are free text (often issue URLs), so they get the same credential
        // redaction as error summaries. Titles, paths and tags are identifiers and are not redacted.
        entry.description = formatDescriptiveText(ann.description, redact);
      }
      result.push(entry);
    }
  }
  return result;
}

function normalizeSpecTests(
  spec: RawPlaywrightSpec,
  suitePath: string[],
  fallbackFile: string,
  redact: boolean,
  warnings: string[],
  repeatTracker: Map<string, number>,
): NormalizedTestCase[] {
  const rawFile =
    typeof spec.file === 'string' && spec.file.length > 0 ? spec.file : fallbackFile || '<unknown>';
  const file = toPosixPath(sanitizeDisplayText(rawFile));
  const line = typeof spec.line === 'number' && Number.isFinite(spec.line) ? spec.line : 0;
  const column = typeof spec.column === 'number' && Number.isFinite(spec.column) ? spec.column : 0;
  const rawTitle =
    typeof spec.title === 'string' && spec.title.trim().length > 0 ? spec.title : '<untitled test>';
  const title = sanitizeDisplayText(rawTitle) || '<untitled test>';
  const specId = typeof spec.id === 'string' ? sanitizeDisplayText(spec.id) : '';
  const tags = Array.isArray(spec.tags)
    ? spec.tags
        .filter((t): t is string => typeof t === 'string')
        .map((t) => sanitizeDisplayText(t))
        .filter((t) => t.length > 0)
    : [];

  // Playwright emits suite.title with OS separators on Windows while spec.file uses POSIX slashes.
  // Compare POSIX-normalized forms so file-level suite prefixes are stripped reliably across platforms.
  const firstSuite = suitePath[0];
  const describeSegments =
    firstSuite !== undefined && toPosixPath(firstSuite) === file ? suitePath.slice(1) : suitePath;
  const fullTitle = [...describeSegments, title].join(' > ');

  const rawTests = spec.tests ?? [];
  if (rawTests.length === 0) {
    warnings.push(`Spec "${fullTitle}" (${file}:${String(line)}) has no test execution entries.`);
    return [];
  }

  const normalized: NormalizedTestCase[] = [];

  for (const rawTest of rawTests) {
    const rawProjectId =
      typeof rawTest.projectId === 'string' && rawTest.projectId.length > 0
        ? rawTest.projectId
        : typeof rawTest.projectName === 'string' && rawTest.projectName.length > 0
          ? rawTest.projectName
          : 'default';
    const rawProjectName =
      typeof rawTest.projectName === 'string' && rawTest.projectName.length > 0
        ? rawTest.projectName
        : rawProjectId;

    const projectId = sanitizeDisplayText(rawProjectId) || 'default';
    const projectName = sanitizeDisplayText(rawProjectName) || projectId;

    const baseIdentity = specId || `${file}:${String(line)}:${String(column)}:${fullTitle}`;
    const repeatCounterKey = `${baseIdentity}::${projectId}`;
    const repeatIndex = repeatTracker.get(repeatCounterKey) ?? 0;
    repeatTracker.set(repeatCounterKey, repeatIndex + 1);

    const testKey = `${repeatCounterKey}::repeat-${String(repeatIndex)}`;
    const expectedStatus =
      typeof rawTest.expectedStatus === 'string' && rawTest.expectedStatus.length > 0
        ? sanitizeDisplayText(rawTest.expectedStatus)
        : 'passed';

    const attempts = normalizeAttempts(rawTest.results ?? [], redact, warnings, fullTitle);

    const normalizedTest: NormalizedTestCase = {
      testKey,
      specId,
      title,
      fullTitle,
      suitePath,
      file,
      line,
      column,
      projectId,
      projectName,
      repeatIndex,
      tags,
      expectedStatus,
      attempts,
      annotations: normalizeAnnotations(rawTest, redact),
    };

    if (typeof rawTest.status === 'string') {
      normalizedTest.reportedStatus = sanitizeDisplayText(rawTest.status);
    }

    normalized.push(normalizedTest);
  }

  return normalized;
}

export function adaptPlaywrightReport(
  report: RawPlaywrightReport,
  options: { redact?: boolean } = {},
): NormalizedReport {
  const redact = options.redact ?? true;
  const tests: NormalizedTestCase[] = [];
  const warnings: string[] = [];
  const projectSet = new Set<string>();
  const repeatTracker = new Map<string, number>();

  for (const project of report.config?.projects ?? []) {
    const rawName = project.name || project.id;
    if (rawName) {
      const safeName = sanitizeDisplayText(rawName);
      if (safeName.length > 0) {
        projectSet.add(safeName);
      }
    }
  }

  function visitSuite(suite: RawPlaywrightSuite, parentPath: string[], parentFile: string): void {
    const suiteTitle = typeof suite.title === 'string' ? sanitizeDisplayText(suite.title) : '';
    const nextPath = suiteTitle.length > 0 ? [...parentPath, suiteTitle] : parentPath;
    const suiteFile =
      typeof suite.file === 'string' && suite.file.length > 0
        ? toPosixPath(sanitizeDisplayText(suite.file))
        : parentFile;

    for (const spec of suite.specs ?? []) {
      const normalizedTests = normalizeSpecTests(
        spec,
        nextPath,
        suiteFile,
        redact,
        warnings,
        repeatTracker,
      );
      for (const testCase of normalizedTests) {
        projectSet.add(testCase.projectName);
        tests.push(testCase);
      }
    }

    for (const childSuite of suite.suites ?? []) {
      visitSuite(childSuite, nextPath, suiteFile);
    }
  }

  for (const topSuite of report.suites) {
    visitSuite(topSuite, [], '');
  }

  const globalErrorSummaries: string[] = [];
  for (const err of report.errors ?? []) {
    const text = extractErrorText(err);
    if (text) {
      globalErrorSummaries.push(formatErrorSummary(text, redact));
    }
  }

  const startTime =
    typeof report.stats?.startTime === 'string' && report.stats.startTime.length > 0
      ? sanitizeDisplayText(report.stats.startTime)
      : null;

  const reportDurationMs =
    typeof report.stats?.duration === 'number' &&
    Number.isFinite(report.stats.duration) &&
    report.stats.duration >= 0
      ? report.stats.duration
      : null;

  const rootDir =
    typeof report.config?.rootDir === 'string' && report.config.rootDir.length > 0
      ? toPosixPath(sanitizeDisplayText(report.config.rootDir))
      : null;

  return {
    startTime,
    reportDurationMs,
    rootDir,
    projects: Array.from(projectSet).sort(),
    globalErrorSummaries,
    tests,
    adapterWarnings: warnings,
  };
}
