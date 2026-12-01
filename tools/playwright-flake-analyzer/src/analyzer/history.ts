import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';
import type {
  AnalysisReport,
  ChronicFlakyTestTrend,
  HistoryRunSummary,
  HistoryTrendSummary,
  LogicalTestOutcome,
} from '../domain/types.js';
import { writeOutputFile } from '../input/file-writer.js';
import { compareCodeUnits } from './metrics.js';

export const DEFAULT_HISTORY_LIMIT = 30;
const HISTORY_SCHEMA_VERSION = '1.0.0';

const OutcomeEnum = z.enum([
  'passed',
  'flaky',
  'failed',
  'expected_failure',
  'skipped',
  'interrupted',
  'inconclusive',
]);

const HistoryRunSchema = z.object({
  recordedAt: z.string(),
  flakyRatePercent: z.number(),
  failureRatePercent: z.number(),
  executedLogicalTests: z.number(),
  flakyTests: z.number(),
  failedTests: z.number(),
  wastedRetryDurationMs: z.number(),
});

const HistoryTestRecordSchema = z.object({
  fingerprint: z.string(),
  fullTitle: z.string(),
  file: z.string(),
  projectName: z.string(),
  runs: z.number().int().min(0),
  flakyRuns: z.number().int().min(0),
  failedRuns: z.number().int().min(0),
  passedRuns: z.number().int().min(0),
  lastOutcome: OutcomeEnum,
});

const FlakeHistoryFileSchema = z.object({
  schemaVersion: z.string(),
  runs: z.array(HistoryRunSchema),
  tests: z.record(z.string(), HistoryTestRecordSchema),
});

export type FlakeHistoryFile = z.infer<typeof FlakeHistoryFileSchema>;

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function makeHistoryFingerprint(file: string, fullTitle: string, projectName: string): string {
  return `${file}::${fullTitle}::${projectName}`;
}

export function loadHistoryFile(rawHistoryPath: string): FlakeHistoryFile {
  if (!rawHistoryPath.trim() || rawHistoryPath.includes('\0')) {
    throw new InputFileError('History path must not be empty or contain null bytes.');
  }

  const resolved = path.resolve(rawHistoryPath);
  if (!fs.existsSync(resolved)) {
    return {
      schemaVersion: HISTORY_SCHEMA_VERSION,
      runs: [],
      tests: {},
    };
  }

  let content: string;
  try {
    content = fs.readFileSync(resolved, 'utf8');
  } catch (err) {
    throw new InputFileError(
      `Failed to read history file "${rawHistoryPath}": ${(err as Error).message}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    throw new InputFileError(
      `Invalid JSON in history file "${rawHistoryPath}": ${(err as Error).message}`,
    );
  }

  const validated = FlakeHistoryFileSchema.safeParse(parsed);
  if (!validated.success) {
    throw new InputFileError(
      `Unsupported history file structure in "${rawHistoryPath}". Remove or repair the file before continuing.`,
    );
  }

  return validated.data;
}

export function updateHistoryWithReport(
  history: FlakeHistoryFile,
  report: AnalysisReport,
  historySource: string,
  historyLimit: number = DEFAULT_HISTORY_LIMIT,
): { updatedHistory: FlakeHistoryFile; trendSummary: HistoryTrendSummary } {
  const recordedAt = report.input.startTime ?? new Date().toISOString();
  const runEntry: HistoryRunSummary = {
    recordedAt,
    flakyRatePercent: report.metrics.flakyRatePercent,
    failureRatePercent: report.metrics.failureRatePercent,
    executedLogicalTests: report.metrics.executedLogicalTests,
    flakyTests: report.metrics.flakyTests,
    failedTests: report.metrics.failedTests,
    wastedRetryDurationMs: report.metrics.wastedRetryDurationMs,
  };

  const nextRuns = [...history.runs, runEntry];
  const cappedRuns =
    historyLimit > 0 && nextRuns.length > historyLimit
      ? nextRuns.slice(nextRuns.length - historyLimit)
      : nextRuns;

  const nextTests: FlakeHistoryFile['tests'] = { ...history.tests };

  for (const test of report.tests) {
    if (test.outcome === 'skipped' || test.outcome === 'interrupted') {
      continue;
    }
    const fp = makeHistoryFingerprint(test.file, test.fullTitle, test.projectName);
    const existing = nextTests[fp] ?? {
      fingerprint: fp,
      fullTitle: test.fullTitle,
      file: test.file,
      projectName: test.projectName,
      runs: 0,
      flakyRuns: 0,
      failedRuns: 0,
      passedRuns: 0,
      lastOutcome: test.outcome as LogicalTestOutcome,
    };

    nextTests[fp] = {
      ...existing,
      fullTitle: test.fullTitle,
      file: test.file,
      projectName: test.projectName,
      runs: existing.runs + 1,
      flakyRuns: existing.flakyRuns + (test.outcome === 'flaky' ? 1 : 0),
      failedRuns: existing.failedRuns + (test.outcome === 'failed' ? 1 : 0),
      passedRuns:
        existing.passedRuns +
        (test.outcome === 'passed' || test.outcome === 'expected_failure' ? 1 : 0),
      lastOutcome: test.outcome,
    };
  }

  const chronic: ChronicFlakyTestTrend[] = Object.values(nextTests)
    .filter((entry) => entry.flakyRuns > 0)
    .map((entry) => ({
      fingerprint: entry.fingerprint,
      fullTitle: entry.fullTitle,
      file: entry.file,
      projectName: entry.projectName,
      runs: entry.runs,
      flakyRuns: entry.flakyRuns,
      failedRuns: entry.failedRuns,
      flakyRateAcrossRunsPercent: entry.runs > 0 ? round2((entry.flakyRuns / entry.runs) * 100) : 0,
      lastOutcome: entry.lastOutcome,
    }))
    .sort((a, b) => {
      if (b.flakyRuns !== a.flakyRuns) {
        return b.flakyRuns - a.flakyRuns;
      }
      if (b.flakyRateAcrossRunsPercent !== a.flakyRateAcrossRunsPercent) {
        return b.flakyRateAcrossRunsPercent - a.flakyRateAcrossRunsPercent;
      }
      return compareCodeUnits(a.fingerprint, b.fingerprint);
    })
    .slice(0, 10);

  const updatedHistory: FlakeHistoryFile = {
    schemaVersion: HISTORY_SCHEMA_VERSION,
    runs: cappedRuns,
    tests: nextTests,
  };

  const trendSummary: HistoryTrendSummary = {
    historySource,
    totalRunsRecorded: cappedRuns.length,
    topChronicFlakyTests: chronic,
    recentRuns: cappedRuns.slice(-10),
  };

  return { updatedHistory, trendSummary };
}

export function applyAndPersistHistory(
  rawHistoryPath: string,
  report: AnalysisReport,
  options: { historyLimit?: number; inputResolvedPath?: string | null } = {},
): HistoryTrendSummary {
  const loaded = loadHistoryFile(rawHistoryPath);
  const { updatedHistory, trendSummary } = updateHistoryWithReport(
    loaded,
    report,
    path.basename(rawHistoryPath),
    options.historyLimit ?? DEFAULT_HISTORY_LIMIT,
  );
  writeOutputFile(rawHistoryPath, `${JSON.stringify(updatedHistory, null, 2)}\n`, {
    inputResolvedPath: options.inputResolvedPath ?? null,
    overwrite: true,
  });
  return trendSummary;
}
