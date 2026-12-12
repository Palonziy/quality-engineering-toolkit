import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { InputFileError, OutputFileError } from '../domain/errors.js';
import type {
  AnalysisReport,
  ChronicFlakyTestTrend,
  HistoryRunSummary,
  HistoryTrendSummary,
  LogicalTestOutcome,
} from '../domain/types.js';
import { DEFAULT_MAX_INPUT_BYTES, decodeJsonBuffer } from '../input/file-reader.js';
import { type ProtectedPath, writeOutputFile } from '../input/file-writer.js';
import { compareCodeUnits } from './metrics.js';

export const DEFAULT_HISTORY_LIMIT = 30;
const HISTORY_SCHEMA_VERSION = '2.0.0';

const DEFAULT_LOCK_TIMEOUT_MS = 10_000;
const STALE_LOCK_AGE_MS = 30_000;
const LOCK_RETRY_INTERVAL_MS = 50;

/**
 * One character per retained run, oldest first, aligned with `runs[]`:
 * `p` passed or expected failure, `f` flaky, `x` failed, `i` inconclusive, `-` not executed.
 */
const ABSENT_CODE = '-';
type OutcomeCode = 'p' | 'f' | 'x' | 'i';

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
  runId: z.string().nullish(),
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
  outcomes: z
    .string()
    .regex(/^[pfxi-]*$/)
    .optional(),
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

type ParsedHistoryFile = z.infer<typeof FlakeHistoryFileSchema>;
type ParsedTestRecord = z.infer<typeof HistoryTestRecordSchema>;

export interface FlakeHistoryTestRecord {
  fingerprint: string;
  fullTitle: string;
  file: string;
  projectName: string;
  /** Per-run outcome codes aligned with `runs[]` (see the ledger format in the README). */
  outcomes: string;
  runs: number;
  flakyRuns: number;
  failedRuns: number;
  passedRuns: number;
  lastOutcome: LogicalTestOutcome;
}

export interface FlakeHistoryFile {
  schemaVersion: string;
  runs: HistoryRunSummary[];
  tests: Record<string, FlakeHistoryTestRecord>;
}

export interface HistoryUpdateResult {
  updatedHistory: FlakeHistoryFile;
  trendSummary: HistoryTrendSummary;
  /** `false` when this exact run was already recorded and the ledger was left as it was. */
  appended: boolean;
}

export interface PersistHistoryOptions {
  historyLimit?: number;
  inputResolvedPath?: string | null;
  /** Other files (baseline, config) the ledger must never replace. */
  protectedPaths?: ProtectedPath[];
  /** How long to wait for another pw-flake process holding the ledger lock. */
  lockTimeoutMs?: number;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function makeHistoryFingerprint(file: string, fullTitle: string, projectName: string): string {
  return `${file}::${fullTitle}::${projectName}`;
}

function outcomeToCode(outcome: LogicalTestOutcome): OutcomeCode | null {
  switch (outcome) {
    case 'passed':
    case 'expected_failure':
      return 'p';
    case 'flaky':
      return 'f';
    case 'failed':
      return 'x';
    case 'inconclusive':
      return 'i';
    case 'skipped':
    case 'interrupted':
      return null;
  }
}

function countCode(outcomes: string, code: string): number {
  let count = 0;
  for (let i = 0; i < outcomes.length; i += 1) {
    if (outcomes[i] === code) {
      count += 1;
    }
  }
  return count;
}

/** Forces an outcome string to exactly `length` characters, keeping the most recent runs. */
function alignOutcomes(outcomes: string, length: number): string {
  if (outcomes.length === length) {
    return outcomes;
  }
  if (outcomes.length > length) {
    return outcomes.slice(outcomes.length - length);
  }
  return outcomes.padStart(length, ABSENT_CODE);
}

/**
 * Ledgers written before schema 2.0.0 stored only all-time counters. They are converted to a
 * per-run window on load: counters are scaled down to the number of retained runs and the
 * last known outcome is placed last. The exact position of each historical outcome is unknown.
 */
function synthesizeOutcomesFromCounters(record: ParsedTestRecord, windowLength: number): string {
  const total = Math.min(record.runs, windowLength);
  if (total <= 0) {
    return ABSENT_CODE.repeat(windowLength);
  }
  const scale = total / record.runs;
  let flaky = Math.min(total, Math.round(record.flakyRuns * scale));
  if (record.flakyRuns > 0 && flaky === 0) {
    flaky = 1;
  }
  const failed = Math.min(total - flaky, Math.round(record.failedRuns * scale));
  const passed = Math.min(total - flaky - failed, Math.round(record.passedRuns * scale));
  const other = total - flaky - failed - passed;

  let sequence = 'i'.repeat(other) + 'p'.repeat(passed) + 'x'.repeat(failed) + 'f'.repeat(flaky);
  const lastCode = outcomeToCode(record.lastOutcome);
  if (lastCode !== null) {
    const existingIndex = sequence.lastIndexOf(lastCode);
    if (existingIndex >= 0) {
      sequence = sequence.slice(0, existingIndex) + sequence.slice(existingIndex + 1) + lastCode;
    }
  }
  return sequence.padStart(windowLength, ABSENT_CODE);
}

function buildTestRecord(
  base: { fingerprint: string; fullTitle: string; file: string; projectName: string },
  outcomes: string,
  lastOutcome: LogicalTestOutcome,
): FlakeHistoryTestRecord {
  const absent = countCode(outcomes, ABSENT_CODE);
  return {
    fingerprint: base.fingerprint,
    fullTitle: base.fullTitle,
    file: base.file,
    projectName: base.projectName,
    outcomes,
    runs: outcomes.length - absent,
    flakyRuns: countCode(outcomes, 'f'),
    failedRuns: countCode(outcomes, 'x'),
    passedRuns: countCode(outcomes, 'p'),
    lastOutcome,
  };
}

function normalizeLedger(parsed: ParsedHistoryFile): FlakeHistoryFile {
  const windowLength = parsed.runs.length;
  const tests: Record<string, FlakeHistoryTestRecord> = {};
  for (const [fingerprint, record] of Object.entries(parsed.tests)) {
    const outcomes =
      record.outcomes === undefined
        ? synthesizeOutcomesFromCounters(record, windowLength)
        : alignOutcomes(record.outcomes, windowLength);
    if (countCode(outcomes, ABSENT_CODE) === outcomes.length) {
      continue;
    }
    tests[fingerprint] = buildTestRecord(
      { ...record, fingerprint: record.fingerprint },
      outcomes,
      record.lastOutcome,
    );
  }
  return {
    schemaVersion: HISTORY_SCHEMA_VERSION,
    runs: parsed.runs.map((run) => ({ ...run, runId: run.runId ?? null })),
    tests,
  };
}

function emptyLedger(): FlakeHistoryFile {
  return { schemaVersion: HISTORY_SCHEMA_VERSION, runs: [], tests: {} };
}

export function loadHistoryFile(rawHistoryPath: string): FlakeHistoryFile {
  if (!rawHistoryPath.trim() || rawHistoryPath.includes('\0')) {
    throw new InputFileError('History path must not be empty or contain null bytes.');
  }
  if (rawHistoryPath.trim() === '-') {
    throw new InputFileError('History path cannot be "-" (stdin). Provide a file path.');
  }

  const resolved = path.resolve(rawHistoryPath);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolved);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return emptyLedger();
    }
    throw new InputFileError(
      `Unable to access history file "${rawHistoryPath}": ${(err as Error).message}`,
    );
  }

  if (!stats.isFile()) {
    throw new InputFileError(`History path is not a regular file: "${rawHistoryPath}".`);
  }
  if (stats.size > DEFAULT_MAX_INPUT_BYTES) {
    throw new InputFileError(`History file "${rawHistoryPath}" exceeds the maximum allowed size.`);
  }

  let content: string;
  try {
    content = decodeJsonBuffer(fs.readFileSync(resolved), `history file "${rawHistoryPath}"`);
  } catch (err) {
    if (err instanceof InputFileError) {
      throw err;
    }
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

  return normalizeLedger(validated.data);
}

interface RunTestEntry {
  fullTitle: string;
  file: string;
  projectName: string;
  outcome: LogicalTestOutcome;
}

/** Aggregates per fingerprint so `--repeat-each=N` records at most one outcome per test. */
function aggregateRunTests(report: AnalysisReport): Map<string, RunTestEntry> {
  const aggregated = new Map<string, RunTestEntry>();

  for (const test of report.tests) {
    if (test.outcome === 'skipped' || test.outcome === 'interrupted') {
      continue;
    }
    const fp = makeHistoryFingerprint(test.file, test.fullTitle, test.projectName);
    const prev = aggregated.get(fp);
    if (!prev) {
      aggregated.set(fp, {
        fullTitle: test.fullTitle,
        file: test.file,
        projectName: test.projectName,
        outcome: test.outcome,
      });
      continue;
    }
    // Precedence within a single repeated run: flaky > failed > inconclusive > passed/expected_failure.
    const nextOutcome: LogicalTestOutcome =
      prev.outcome === 'flaky' || test.outcome === 'flaky'
        ? 'flaky'
        : prev.outcome === 'failed' &&
            (test.outcome === 'passed' || test.outcome === 'expected_failure')
          ? 'flaky'
          : (prev.outcome === 'passed' || prev.outcome === 'expected_failure') &&
              test.outcome === 'failed'
            ? 'flaky'
            : prev.outcome === 'failed' || test.outcome === 'failed'
              ? 'failed'
              : prev.outcome === 'inconclusive' || test.outcome === 'inconclusive'
                ? 'inconclusive'
                : prev.outcome;
    aggregated.set(fp, { ...prev, outcome: nextOutcome });
  }

  return aggregated;
}

/**
 * Identity of an analysed run: report start time, applied filters and every recorded outcome.
 * Analysing the same report again yields the same id. Reports without a start time have no
 * stable identity and are always recorded.
 */
function computeRunId(report: AnalysisReport, runTests: Map<string, RunTestEntry>): string | null {
  const startTime = report.input.startTime;
  if (!startTime) {
    return null;
  }
  const hash = crypto.createHash('sha256');
  hash.update(
    JSON.stringify([
      startTime,
      report.input.filtersApplied.projects,
      report.input.filtersApplied.tags,
      report.metrics.totalLogicalTests,
    ]),
  );
  for (const fp of Array.from(runTests.keys()).sort(compareCodeUnits)) {
    hash.update(`\n${fp}\u0000${runTests.get(fp)?.outcome ?? ''}`);
  }
  return hash.digest('hex').slice(0, 20);
}

function summarizeTrend(history: FlakeHistoryFile, historySource: string): HistoryTrendSummary {
  const chronic: ChronicFlakyTestTrend[] = Object.values(history.tests)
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

  return {
    historySource,
    totalRunsRecorded: history.runs.length,
    topChronicFlakyTests: chronic,
    recentRuns: history.runs.slice(-10),
  };
}

/**
 * Applies the run window to both `runs[]` and every per-test outcome string, and drops tests
 * that were not executed in any retained run, so the ledger size is bounded by
 * `historyLimit` runs and the tests seen in them.
 */
function applyWindow(
  runs: HistoryRunSummary[],
  tests: Record<string, FlakeHistoryTestRecord>,
  historyLimit: number,
): FlakeHistoryFile {
  const drop = historyLimit > 0 && runs.length > historyLimit ? runs.length - historyLimit : 0;
  const keptRuns = drop > 0 ? runs.slice(drop) : runs;
  const keptTests: Record<string, FlakeHistoryTestRecord> = {};
  for (const fp of Object.keys(tests).sort(compareCodeUnits)) {
    const record = tests[fp];
    if (!record) {
      continue;
    }
    const outcomes = alignOutcomes(record.outcomes, runs.length).slice(drop);
    if (countCode(outcomes, ABSENT_CODE) === outcomes.length) {
      continue;
    }
    keptTests[fp] = buildTestRecord(record, outcomes, record.lastOutcome);
  }
  return { schemaVersion: HISTORY_SCHEMA_VERSION, runs: keptRuns, tests: keptTests };
}

export function updateHistoryWithReport(
  history: FlakeHistoryFile,
  report: AnalysisReport,
  historySource: string,
  historyLimit: number = DEFAULT_HISTORY_LIMIT,
): HistoryUpdateResult {
  const runTests = aggregateRunTests(report);
  const runId = computeRunId(report, runTests);

  if (runId !== null && history.runs.some((run) => run.runId === runId)) {
    const unchanged = applyWindow(history.runs, history.tests, historyLimit);
    return {
      updatedHistory: unchanged,
      trendSummary: summarizeTrend(unchanged, historySource),
      appended: false,
    };
  }

  const runEntry: HistoryRunSummary = {
    runId,
    recordedAt: report.input.startTime ?? new Date().toISOString(),
    flakyRatePercent: report.metrics.flakyRatePercent,
    failureRatePercent: report.metrics.failureRatePercent,
    executedLogicalTests: report.metrics.executedLogicalTests,
    flakyTests: report.metrics.flakyTests,
    failedTests: report.metrics.failedTests,
    wastedRetryDurationMs: report.metrics.wastedRetryDurationMs,
  };

  const previousRunCount = history.runs.length;
  const nextTests: Record<string, FlakeHistoryTestRecord> = {};

  for (const [fp, record] of Object.entries(history.tests)) {
    const entry = runTests.get(fp);
    const code = entry ? outcomeToCode(entry.outcome) : null;
    nextTests[fp] = {
      ...record,
      ...(entry
        ? { fullTitle: entry.fullTitle, file: entry.file, projectName: entry.projectName }
        : {}),
      outcomes: alignOutcomes(record.outcomes, previousRunCount) + (code ?? ABSENT_CODE),
      lastOutcome: entry ? entry.outcome : record.lastOutcome,
    };
  }

  for (const [fp, entry] of runTests.entries()) {
    if (Object.hasOwn(nextTests, fp)) {
      continue;
    }
    const code = outcomeToCode(entry.outcome);
    if (code === null) {
      continue;
    }
    nextTests[fp] = buildTestRecord(
      {
        fingerprint: fp,
        fullTitle: entry.fullTitle,
        file: entry.file,
        projectName: entry.projectName,
      },
      ABSENT_CODE.repeat(previousRunCount) + code,
      entry.outcome,
    );
  }

  const updatedHistory = applyWindow([...history.runs, runEntry], nextTests, historyLimit);

  return {
    updatedHistory,
    trendSummary: summarizeTrend(updatedHistory, historySource),
    appended: true,
  };
}

/**
 * Computes the trend this report would produce without touching the ledger on disk.
 */
export function previewHistoryTrend(
  rawHistoryPath: string,
  report: AnalysisReport,
  historyLimit: number = DEFAULT_HISTORY_LIMIT,
): HistoryTrendSummary {
  const loaded = loadHistoryFile(rawHistoryPath);
  return updateHistoryWithReport(loaded, report, path.basename(rawHistoryPath), historyLimit)
    .trendSummary;
}

function sleepSync(milliseconds: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

/**
 * Serialises read-modify-write cycles of one ledger across processes with an exclusive lock
 * file next to it. A lock older than 30 seconds is treated as abandoned.
 */
function withHistoryLock<T>(rawHistoryPath: string, timeoutMs: number, action: () => T): T {
  const lockPath = `${path.resolve(rawHistoryPath)}.lock`;
  const deadline = Date.now() + timeoutMs;
  let lockFd: number | null = null;

  while (lockFd === null) {
    try {
      lockFd = fs.openSync(lockPath, 'wx');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        throw new OutputFileError(
          `History directory does not exist: "${path.dirname(lockPath)}". Create the directory first or choose a valid path.`,
        );
      }
      if (code !== 'EEXIST') {
        throw new OutputFileError(
          `Cannot lock history file "${rawHistoryPath}": ${(err as Error).message}`,
        );
      }
      let lockModifiedMs: number;
      try {
        lockModifiedMs = fs.statSync(lockPath).mtimeMs;
      } catch {
        continue; // The holder released the lock between the two calls.
      }
      if (Date.now() - lockModifiedMs > STALE_LOCK_AGE_MS) {
        fs.rmSync(lockPath, { force: true });
        continue;
      }
      if (Date.now() >= deadline) {
        throw new OutputFileError(
          `History file "${rawHistoryPath}" is locked by another pw-flake process (lock file "${lockPath}"). Retry, or delete the lock file if no other run is active.`,
        );
      }
      sleepSync(LOCK_RETRY_INTERVAL_MS);
    }
  }

  try {
    return action();
  } finally {
    try {
      fs.closeSync(lockFd);
    } catch {
      // Closing can only fail if the descriptor is already gone.
    }
    fs.rmSync(lockPath, { force: true });
  }
}

/**
 * Loads the ledger, records the run and writes the ledger back atomically (temp file + rename)
 * while holding the ledger lock. Recording a run that is already in the ledger changes nothing.
 */
export function applyAndPersistHistory(
  rawHistoryPath: string,
  report: AnalysisReport,
  options: PersistHistoryOptions = {},
): HistoryTrendSummary {
  if (!rawHistoryPath.trim() || rawHistoryPath.includes('\0')) {
    throw new InputFileError('History path must not be empty or contain null bytes.');
  }
  if (rawHistoryPath.trim() === '-') {
    throw new InputFileError('History path cannot be "-" (stdin). Provide a file path.');
  }

  return withHistoryLock(rawHistoryPath, options.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS, () => {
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
      ...(options.protectedPaths !== undefined ? { protectedPaths: options.protectedPaths } : {}),
    });
    return trendSummary;
  });
}
