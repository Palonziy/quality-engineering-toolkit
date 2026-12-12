import path from 'node:path';
import { Command, CommanderError } from 'commander';
import { TOOL_VERSION, analyzePlaywrightReport } from '../analyzer/analyze.js';
import { DEFAULT_SLOW_LIMIT } from '../analyzer/metrics.js';
import {
  DEFAULT_HISTORY_LIMIT,
  applyAndPersistHistory,
  previewHistoryTrend,
} from '../analyzer/history.js';
import { AnalyzerError, CliUsageError } from '../domain/errors.js';
import type { QualityGateConfig } from '../domain/types.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  MAX_ALLOWED_INPUT_BYTES,
  readJsonReportFile,
} from '../input/file-reader.js';
import { type ProtectedPath, validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import { renderGithubAnnotations } from '../reporters/github-annotations-reporter.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderHtmlReport } from '../reporters/html-reporter.js';
import { renderJsonReport } from '../reporters/json-reporter.js';
import { renderMarkdownReport } from '../reporters/markdown-reporter.js';
import { renderTerminalReport } from '../reporters/terminal-reporter.js';
import { startLiveReportServer } from '../server/live-server.js';
import { loadCliConfig, resolveConfigRelativePath } from './config-loader.js';
import { EXIT_CODES } from './exit-codes.js';

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'html' | 'github-annotations';

const MAX_INPUT_MB_CEILING = MAX_ALLOWED_INPUT_BYTES / (1024 * 1024);

export interface AnalyzeCliOptions {
  format: OutputFormat;
  output?: string;
  overwrite: boolean;
  baseline?: string;
  history?: string;
  historyLimit: number;
  maxFlakyRate?: number;
  maxFlakyCount?: number;
  maxNewFlakyCount?: number;
  maxNewFlakyRate?: number;
  maxFailureRate?: number;
  maxFailedCount?: number;
  failOnInterrupted: boolean;
  failOnInconclusive: boolean;
  allowEmpty?: boolean;
  allowGlobalErrors?: boolean;
  /** Repository-relative directory of Playwright's rootDir, used for annotation paths. */
  pathPrefix?: string;
  /** Resolved path of the loaded config file, protected from being overwritten by output. */
  configPath?: string;
  slowLimit: number;
  slowThreshold: number;
  maxDisplay: number;
  maxInputMb: number;
  projectFilter: string[];
  tagFilter: string[];
  redact: boolean;
  color: boolean;
  quiet: boolean;
}

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isStdoutTty: boolean;
  noColorEnv: boolean;
}

interface RawCommanderOptions {
  config?: string;
  format?: string;
  output?: string;
  overwrite?: boolean;
  baseline?: string;
  history?: string;
  historyLimit?: string;
  maxFlakyRate?: string;
  maxFlakyCount?: string;
  maxNewFlakyCount?: string;
  maxNewFlakyRate?: string;
  maxFailureRate?: string;
  maxFailedCount?: string;
  failOnInterrupted?: boolean;
  failOnInconclusive?: boolean;
  allowEmpty?: boolean;
  allowGlobalErrors?: boolean;
  pathPrefix?: string;
  slowLimit?: string;
  slowThreshold?: string;
  maxDisplay?: string;
  maxInputMb?: string;
  project?: string[];
  tag?: string[];
  redact?: boolean;
  color?: boolean;
  quiet?: boolean;
  port?: string;
}

function parseFiniteNumber(raw: string, flagName: string, min: number, max: number): number {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new CliUsageError(`Invalid value for ${flagName}: expected a number.`);
  }
  // Plain decimal notation only: Number() would also accept "0x10", "1e3", "Infinity" or "".
  const num = /^(?:\d+(?:\.\d*)?|\.\d+)$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be a decimal number between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function parseIntRange(raw: string, flagName: string, min = 0, max = 1_000_000): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be a non-negative integer.`,
    );
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be an integer between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function parseFormat(raw: string): OutputFormat {
  const normalized = raw.trim().toLowerCase();
  if (
    normalized === 'terminal' ||
    normalized === 'json' ||
    normalized === 'markdown' ||
    normalized === 'html' ||
    normalized === 'github-annotations'
  ) {
    return normalized;
  }
  throw new CliUsageError(
    `Invalid format "${raw}". Supported formats: terminal, json, markdown, html, github-annotations.`,
  );
}

function collectOption(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function buildQualityGateConfig(opts: Partial<AnalyzeCliOptions>): QualityGateConfig {
  const gate: QualityGateConfig = {};
  if (opts.maxFlakyRate !== undefined) {
    gate.maxFlakyRate = opts.maxFlakyRate;
  }
  if (opts.maxFlakyCount !== undefined) {
    gate.maxFlakyCount = opts.maxFlakyCount;
  }
  if (opts.maxNewFlakyCount !== undefined) {
    gate.maxNewFlakyCount = opts.maxNewFlakyCount;
  }
  if (opts.maxNewFlakyRate !== undefined) {
    gate.maxNewFlakyRate = opts.maxNewFlakyRate;
  }
  if (opts.maxFailureRate !== undefined) {
    gate.maxFailureRate = opts.maxFailureRate;
  }
  if (opts.maxFailedCount !== undefined) {
    gate.maxFailedCount = opts.maxFailedCount;
  }
  if (opts.failOnInterrupted) {
    gate.failOnInterrupted = true;
  }
  if (opts.failOnInconclusive) {
    gate.failOnInconclusive = true;
  }
  if (opts.allowEmpty) {
    gate.allowEmpty = true;
  }
  if (opts.allowGlobalErrors) {
    gate.allowGlobalErrors = true;
  }
  return gate;
}

function isCliSource(cmd: Command, optName: string): boolean {
  return cmd.getOptionValueSource(optName) === 'cli';
}

function mergeOptionsWithConfig(cmd: Command, rawOpts: RawCommanderOptions): AnalyzeCliOptions {
  const { config, configPath } = loadCliConfig(rawOpts.config);

  const format = isCliSource(cmd, 'format')
    ? parseFormat(rawOpts.format ?? 'terminal')
    : (config.format ?? parseFormat(rawOpts.format ?? 'terminal'));

  const slowLimit = isCliSource(cmd, 'slowLimit')
    ? parseIntRange(rawOpts.slowLimit ?? String(DEFAULT_SLOW_LIMIT), '--slow-limit', 0, 1000)
    : (config.slowLimit ?? DEFAULT_SLOW_LIMIT);

  const slowThreshold = isCliSource(cmd, 'slowThreshold')
    ? parseFiniteNumber(rawOpts.slowThreshold ?? '0', '--slow-threshold', 0, 86_400_000)
    : (config.slowThreshold ?? 0);

  const maxDisplay = isCliSource(cmd, 'maxDisplay')
    ? parseIntRange(rawOpts.maxDisplay ?? String(DEFAULT_MAX_DISPLAY), '--max-display')
    : (config.maxDisplay ?? DEFAULT_MAX_DISPLAY);

  const maxInputMb = isCliSource(cmd, 'maxInputMb')
    ? parseFiniteNumber(rawOpts.maxInputMb ?? '50', '--max-input-mb', 0.001, MAX_INPUT_MB_CEILING)
    : (config.maxInputMb ?? 50);

  const projectFilter =
    isCliSource(cmd, 'project') && (rawOpts.project?.length ?? 0) > 0
      ? (rawOpts.project ?? [])
      : (config.project ?? []);

  const tagFilter =
    isCliSource(cmd, 'tag') && (rawOpts.tag?.length ?? 0) > 0
      ? (rawOpts.tag ?? [])
      : (config.tag ?? []);

  const redact = isCliSource(cmd, 'redact') ? rawOpts.redact !== false : (config.redact ?? true);

  const color = isCliSource(cmd, 'color') ? rawOpts.color !== false : (config.color ?? true);

  const quiet = isCliSource(cmd, 'quiet') ? Boolean(rawOpts.quiet) : (config.quiet ?? false);

  const failOnInterrupted = isCliSource(cmd, 'failOnInterrupted')
    ? Boolean(rawOpts.failOnInterrupted)
    : (config.failOnInterrupted ?? false);

  const failOnInconclusive = isCliSource(cmd, 'failOnInconclusive')
    ? Boolean(rawOpts.failOnInconclusive)
    : (config.failOnInconclusive ?? false);

  const historyLimit = isCliSource(cmd, 'historyLimit')
    ? parseIntRange(
        rawOpts.historyLimit ?? String(DEFAULT_HISTORY_LIMIT),
        '--history-limit',
        1,
        1000,
      )
    : (config.historyLimit ?? DEFAULT_HISTORY_LIMIT);

  const merged: AnalyzeCliOptions = {
    format,
    overwrite: Boolean(rawOpts.overwrite),
    historyLimit,
    failOnInterrupted,
    failOnInconclusive,
    slowLimit,
    slowThreshold,
    maxDisplay,
    maxInputMb,
    projectFilter,
    tagFilter,
    redact,
    color,
    quiet,
  };

  if (typeof rawOpts.output === 'string') {
    merged.output = rawOpts.output;
  }
  if (configPath !== null) {
    merged.configPath = configPath;
  }

  // Paths given on the command line are relative to the working directory; paths written in
  // a config file are relative to that file.
  const baselinePath = isCliSource(cmd, 'baseline')
    ? rawOpts.baseline
    : config.baseline !== undefined
      ? resolveConfigRelativePath(config.baseline, configPath)
      : undefined;
  if (typeof baselinePath === 'string') {
    merged.baseline = baselinePath;
  }

  const historyPath = isCliSource(cmd, 'history')
    ? rawOpts.history
    : config.history !== undefined
      ? resolveConfigRelativePath(config.history, configPath)
      : undefined;
  if (typeof historyPath === 'string') {
    merged.history = historyPath;
  }

  if (isCliSource(cmd, 'allowEmpty') ? Boolean(rawOpts.allowEmpty) : (config.allowEmpty ?? false)) {
    merged.allowEmpty = true;
  }
  if (
    isCliSource(cmd, 'allowGlobalErrors')
      ? Boolean(rawOpts.allowGlobalErrors)
      : (config.allowGlobalErrors ?? false)
  ) {
    merged.allowGlobalErrors = true;
  }

  const pathPrefix = isCliSource(cmd, 'pathPrefix') ? rawOpts.pathPrefix : config.pathPrefix;
  if (typeof pathPrefix === 'string') {
    if (pathPrefix.includes('\0') || /[\r\n]/.test(pathPrefix)) {
      throw new CliUsageError('Invalid value for --path-prefix: must be a single-line path.');
    }
    merged.pathPrefix = pathPrefix;
  }

  if (rawOpts.maxFlakyRate !== undefined) {
    merged.maxFlakyRate = parseFiniteNumber(rawOpts.maxFlakyRate, '--max-flaky-rate', 0, 100);
  } else if (config.maxFlakyRate !== undefined) {
    merged.maxFlakyRate = config.maxFlakyRate;
  }

  if (rawOpts.maxFlakyCount !== undefined) {
    merged.maxFlakyCount = parseIntRange(rawOpts.maxFlakyCount, '--max-flaky-count');
  } else if (config.maxFlakyCount !== undefined) {
    merged.maxFlakyCount = config.maxFlakyCount;
  }

  if (rawOpts.maxNewFlakyCount !== undefined) {
    merged.maxNewFlakyCount = parseIntRange(rawOpts.maxNewFlakyCount, '--max-new-flaky-count');
  } else if (config.maxNewFlakyCount !== undefined) {
    merged.maxNewFlakyCount = config.maxNewFlakyCount;
  }

  if (rawOpts.maxNewFlakyRate !== undefined) {
    merged.maxNewFlakyRate = parseFiniteNumber(
      rawOpts.maxNewFlakyRate,
      '--max-new-flaky-rate',
      0,
      100,
    );
  } else if (config.maxNewFlakyRate !== undefined) {
    merged.maxNewFlakyRate = config.maxNewFlakyRate;
  }

  if (rawOpts.maxFailureRate !== undefined) {
    merged.maxFailureRate = parseFiniteNumber(rawOpts.maxFailureRate, '--max-failure-rate', 0, 100);
  } else if (config.maxFailureRate !== undefined) {
    merged.maxFailureRate = config.maxFailureRate;
  }

  if (rawOpts.maxFailedCount !== undefined) {
    merged.maxFailedCount = parseIntRange(rawOpts.maxFailedCount, '--max-failed-count');
  } else if (config.maxFailedCount !== undefined) {
    merged.maxFailedCount = config.maxFailedCount;
  }

  return merged;
}

/** Repository root used to turn Playwright's rootDir into a repository-relative prefix. */
function resolveWorkspaceDir(): string {
  const fromActions = process.env['GITHUB_WORKSPACE'];
  return fromActions !== undefined && fromActions.length > 0 ? fromActions : process.cwd();
}

export function executeAnalyzeCommand(
  reportPath: string,
  options: AnalyzeCliOptions,
  io: CliIo,
): number {
  const maxBytes = Math.round(options.maxInputMb * 1024 * 1024);
  const loaded = readJsonReportFile(reportPath, maxBytes);

  if (options.history !== undefined && options.history.trim() === '-') {
    throw new CliUsageError('History path cannot be "-" (stdin). Provide a file path.');
  }

  // Files this run reads must never be replaced by what it writes.
  const baselineGuard: ProtectedPath[] =
    options.baseline !== undefined && options.baseline.trim() !== '-'
      ? [{ path: path.resolve(options.baseline), label: 'baseline file' }]
      : [];
  const configGuard: ProtectedPath[] =
    options.configPath !== undefined ? [{ path: options.configPath, label: 'config file' }] : [];
  const historyGuard: ProtectedPath[] =
    options.history !== undefined
      ? [{ path: path.resolve(options.history), label: 'history ledger' }]
      : [];
  const outputWriteOptions = {
    inputResolvedPath: loaded.resolvedPath,
    overwrite: options.overwrite,
    protectedPaths: [...baselineGuard, ...historyGuard, ...configGuard],
  };

  if (options.output !== undefined) {
    validateOutputPath(options.output, outputWriteOptions);
  }
  if (options.history !== undefined) {
    validateOutputPath(options.history, {
      inputResolvedPath: loaded.resolvedPath,
      overwrite: true,
      protectedPaths: [...baselineGuard, ...configGuard],
    });
  }

  let baselineData: unknown;
  let baselineSource: string | undefined;
  if (options.baseline !== undefined) {
    if (options.baseline.trim() === '-') {
      throw new CliUsageError('Baseline path cannot be "-" (stdin). Provide a file path.');
    }
    const loadedBaseline = readJsonReportFile(options.baseline, maxBytes);
    baselineData = loadedBaseline.data;
    baselineSource = loadedBaseline.fileName;
  }

  const report = analyzePlaywrightReport(loaded.data, {
    inputFileName: loaded.fileName,
    slowLimit: options.slowLimit,
    slowThresholdMs: options.slowThreshold,
    redact: options.redact,
    projectFilter: options.projectFilter,
    tagFilter: options.tagFilter,
    qualityGate: buildQualityGateConfig(options),
    workspaceDir: resolveWorkspaceDir(),
    ...(options.pathPrefix !== undefined ? { pathPrefix: options.pathPrefix } : {}),
    ...(baselineData !== undefined ? { baselineData } : {}),
    ...(baselineSource !== undefined ? { baselineSource } : {}),
  });

  // The trend shown in the report is computed first; the ledger itself is only written once
  // the report has been delivered, so a failed run leaves no trace in the history.
  if (options.history !== undefined) {
    report.history = previewHistoryTrend(options.history, report, options.historyLimit);
  }

  let rendered: string;
  switch (options.format) {
    case 'json':
      rendered = renderJsonReport(report);
      break;
    case 'markdown':
      rendered = renderMarkdownReport(report, { maxDisplay: options.maxDisplay });
      break;
    case 'html':
      rendered = renderHtmlReport(report);
      break;
    case 'github-annotations':
      rendered = renderGithubAnnotations(report, { maxDisplay: options.maxDisplay });
      break;
    case 'terminal': {
      const useColor =
        options.output === undefined && options.color && io.isStdoutTty && !io.noColorEnv;
      rendered = renderTerminalReport(report, {
        useColor,
        quiet: options.quiet,
        maxDisplay: options.maxDisplay,
      });
      break;
    }
  }

  if (options.output !== undefined) {
    const writtenPath = writeOutputFile(options.output, rendered, outputWriteOptions);
    if (!options.quiet) {
      io.stderr(`Report written to ${writtenPath}\n`);
    }
  } else {
    io.stdout(rendered);
  }

  if (options.history !== undefined) {
    applyAndPersistHistory(options.history, report, {
      historyLimit: options.historyLimit,
      inputResolvedPath: loaded.resolvedPath,
      protectedPaths: [...baselineGuard, ...configGuard],
    });
  }

  if (report.qualityGate.configured && !report.qualityGate.passed) {
    if (options.output !== undefined) {
      for (const check of report.qualityGate.checks) {
        if (!check.passed) {
          io.stderr(`Quality gate failed [${check.rule}]: ${check.message}\n`);
        }
      }
    }
    return EXIT_CODES.QUALITY_GATE_FAILED;
  }

  return EXIT_CODES.SUCCESS;
}

export function createCliProgram(io: CliIo): {
  program: Command;
  getExitCode: () => number;
} {
  let commandExitCode: number = EXIT_CODES.SUCCESS;

  const program = new Command();
  program
    .name('pw-flake')
    .description(
      'Analyze Playwright JSON execution reports for flaky tests, retry patterns, reliability metrics, and CI quality gates.',
    )
    .version(TOOL_VERSION, '-v, --version', 'Display tool version')
    .showHelpAfterError('(Run "pw-flake --help" for usage information)')
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
    })
    .exitOverride();

  const analyzeCmd = program
    .command('analyze', { isDefault: true })
    .description('Analyze a Playwright JSON report file (pass "-" to read JSON from stdin)')
    .argument('<report-path>', 'Path to the Playwright JSON report file, or "-" for stdin')
    .option('-c, --config <path>', 'Path to .pwflakerc.json or pw-flake.config.json')
    .option(
      '-f, --format <format>',
      'Output format: terminal, json, markdown, html, or github-annotations',
      'terminal',
    )
    .option('-o, --output <path>', 'Write output to file instead of stdout')
    .option('--overwrite', 'Allow overwriting an existing output file', false)
    .option('-b, --baseline <path>', 'Compare against a baseline report or quarantine JSON file')
    .option('--history <path>', 'Update and read a persistent multi-run flake history JSON file')
    .option(
      '--history-limit <runs>',
      'Maximum number of recent runs retained in the history file',
      String(DEFAULT_HISTORY_LIMIT),
    )
    .option(
      '--max-flaky-rate <percent>',
      'Fail with exit code 2 if flaky rate percentage exceeds this value (0-100)',
    )
    .option(
      '--max-flaky-count <count>',
      'Fail with exit code 2 if flaky test count exceeds this integer',
    )
    .option(
      '--max-new-flaky-count <count>',
      'Fail with exit code 2 if new flaky test count (vs --baseline) exceeds this integer',
    )
    .option(
      '--max-new-flaky-rate <percent>',
      'Fail with exit code 2 if new flaky rate (vs --baseline) exceeds this value (0-100)',
    )
    .option(
      '--max-failure-rate <percent>',
      'Fail with exit code 2 if failure rate percentage exceeds this value (0-100)',
    )
    .option(
      '--max-failed-count <count>',
      'Fail with exit code 2 if failed test count exceeds this integer',
    )
    .option('--fail-on-interrupted', 'Fail with exit code 2 if any test was interrupted', false)
    .option(
      '--fail-on-inconclusive',
      'Fail with exit code 2 if any test classification is inconclusive',
      false,
    )
    .option(
      '--allow-empty',
      'Do not fail a configured quality gate when zero tests were executed',
      false,
    )
    .option(
      '--allow-global-errors',
      'Do not fail a configured quality gate when the report has top-level global errors',
      false,
    )
    .option(
      '--path-prefix <dir>',
      'Repository-relative directory of the Playwright rootDir, prepended to file paths in GitHub annotations (default: derived from the report)',
    )
    .option(
      '--slow-limit <count>',
      'Maximum number of slowest tests to report',
      String(DEFAULT_SLOW_LIMIT),
    )
    .option(
      '--slow-threshold <ms>',
      'Highlight tests whose total duration meets or exceeds this threshold in ms',
      '0',
    )
    .option(
      '--max-display <count>',
      'Maximum items shown per section in terminal/markdown output (0 = unlimited); github-annotations shows at most 10 per level',
      String(DEFAULT_MAX_DISPLAY),
    )
    .option(
      '--max-input-mb <mb>',
      `Maximum allowed input JSON size in MB (0.001-${String(MAX_INPUT_MB_CEILING)})`,
      String(DEFAULT_MAX_INPUT_BYTES / (1024 * 1024)),
    )
    .option(
      '--project <name>',
      'Filter analysis to specific Playwright project(s) (repeatable)',
      collectOption,
      [],
    )
    .option(
      '--tag <tag>',
      'Filter analysis to tests matching specific tag(s) (repeatable)',
      collectOption,
      [],
    )
    .option('--no-redact', 'Disable conservative redaction of sensitive tokens in error summaries')
    .option('--no-color', 'Disable ANSI colors in terminal output')
    .option('-q, --quiet', 'Suppress header, footer, and status messages', false)
    .action((reportPath: string, rawOpts: RawCommanderOptions) => {
      const merged = mergeOptionsWithConfig(analyzeCmd, rawOpts);
      commandExitCode = executeAnalyzeCommand(reportPath, merged, io);
    });

  const serveCmd = program
    .command('serve')
    .description('Start a local live-reloading visual dashboard for a Playwright JSON report')
    .argument('<report-path>', 'Path to the Playwright JSON report file to watch')
    .option('-c, --config <path>', 'Path to .pwflakerc.json or pw-flake.config.json')
    .option('-p, --port <port>', 'Port on 127.0.0.1 to listen on (0 for random)', '4173')
    .option('-b, --baseline <path>', 'Compare against a baseline report or quarantine JSON file')
    .option(
      '--history <path>',
      'Read a multi-run flake history JSON file to show trends (serve never writes it)',
    )
    .option(
      '--history-limit <runs>',
      'Number of recent runs considered when previewing history trends',
      String(DEFAULT_HISTORY_LIMIT),
    )
    .option('--max-flaky-rate <percent>', 'Quality gate threshold (0-100)')
    .option('--max-flaky-count <count>', 'Quality gate flaky count integer')
    .option('--max-new-flaky-count <count>', 'Quality gate new flaky count integer')
    .option('--max-new-flaky-rate <percent>', 'Quality gate new flaky rate (0-100)')
    .option('--max-failure-rate <percent>', 'Quality gate failure rate (0-100)')
    .option('--max-failed-count <count>', 'Quality gate failed count integer')
    .option('--fail-on-interrupted', 'Quality gate flag for interrupted tests', false)
    .option('--fail-on-inconclusive', 'Quality gate flag for inconclusive tests', false)
    .option('--allow-empty', 'Do not fail a configured gate when zero tests were executed', false)
    .option(
      '--allow-global-errors',
      'Do not fail a configured gate when the report has global errors',
      false,
    )
    .option(
      '--slow-limit <count>',
      'Maximum number of slowest tests to report',
      String(DEFAULT_SLOW_LIMIT),
    )
    .option('--slow-threshold <ms>', 'Slow test threshold in ms', '0')
    .option(
      '--max-input-mb <mb>',
      `Maximum allowed input JSON size in MB (0.001-${String(MAX_INPUT_MB_CEILING)})`,
      String(DEFAULT_MAX_INPUT_BYTES / (1024 * 1024)),
    )
    .option('--project <name>', 'Filter to specific Playwright project(s)', collectOption, [])
    .option('--tag <tag>', 'Filter to specific tag(s)', collectOption, [])
    .option('--no-redact', 'Disable conservative redaction of sensitive tokens')
    .action(async (reportPath: string, rawOpts: RawCommanderOptions) => {
      const port = parseIntRange(rawOpts.port ?? '4173', '--port', 0, 65_535);
      const merged = mergeOptionsWithConfig(serveCmd, rawOpts);
      const maxInputBytes = Math.round(merged.maxInputMb * 1024 * 1024);

      let baselineData: unknown;
      let baselineSource: string | undefined;
      if (merged.baseline !== undefined) {
        if (merged.baseline.trim() === '-') {
          throw new CliUsageError('Baseline path cannot be "-" (stdin). Provide a file path.');
        }
        const loadedBaseline = readJsonReportFile(merged.baseline, maxInputBytes);
        baselineData = loadedBaseline.data;
        baselineSource = loadedBaseline.fileName;
      }

      if (merged.history !== undefined && merged.history.trim() === '-') {
        throw new CliUsageError('History path cannot be "-" (stdin). Provide a file path.');
      }

      const handle = await startLiveReportServer(reportPath, {
        port,
        maxInputBytes,
        ...(merged.history !== undefined
          ? { historyPath: merged.history, historyLimit: merged.historyLimit }
          : {}),
        analysisOptions: {
          slowLimit: merged.slowLimit,
          slowThresholdMs: merged.slowThreshold,
          redact: merged.redact,
          projectFilter: merged.projectFilter,
          tagFilter: merged.tagFilter,
          qualityGate: buildQualityGateConfig(merged),
          workspaceDir: resolveWorkspaceDir(),
          ...(merged.pathPrefix !== undefined ? { pathPrefix: merged.pathPrefix } : {}),
          ...(baselineData !== undefined ? { baselineData } : {}),
          ...(baselineSource !== undefined ? { baselineSource } : {}),
        },
        onLog: (msg) => io.stderr(`[pw-flake serve] ${msg}\n`),
      });

      io.stdout(`Playwright Flake Analyzer live dashboard: ${handle.url}\n`);
      io.stderr(`Watching ${reportPath} for updates. Press Ctrl+C to stop.\n`);

      await new Promise<void>((resolve) => {
        const shutdown = (): void => {
          process.off('SIGINT', shutdown);
          process.off('SIGTERM', shutdown);
          void handle.close().then(() => resolve());
        };
        process.on('SIGINT', shutdown);
        process.on('SIGTERM', shutdown);
      });

      commandExitCode = EXIT_CODES.SUCCESS;
    });

  return {
    program,
    getExitCode: () => commandExitCode,
  };
}

/**
 * Swallows the error a stream raises when its reader has gone away (EPIPE, or EOF on Windows
 * pipes). Any other stream error is rethrown.
 */
export function ignoreBrokenPipe(stream: NodeJS.WritableStream): void {
  stream.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EPIPE' || err.code === 'EOF' || err.code === 'ERR_STREAM_DESTROYED') {
      return;
    }
    throw err;
  });
}

export async function runCli(argv: string[], customIo?: Partial<CliIo>): Promise<number> {
  const io: CliIo = {
    stdout: customIo?.stdout ?? ((text: string) => process.stdout.write(text)),
    stderr: customIo?.stderr ?? ((text: string) => process.stderr.write(text)),
    isStdoutTty: customIo?.isStdoutTty ?? process.stdout.isTTY,
    noColorEnv: customIo?.noColorEnv ?? Boolean(process.env['NO_COLOR']),
  };

  const { program, getExitCode } = createCliProgram(io);

  try {
    await program.parseAsync(argv, { from: 'node' });
    return getExitCode();
  } catch (err) {
    if (err instanceof CommanderError) {
      // Commander reports every successful informational exit (--help, --version and the
      // "help [command]" command) with exit code 0; everything else is a usage error.
      return err.exitCode === 0 ? EXIT_CODES.SUCCESS : EXIT_CODES.INVALID_ARGUMENTS;
    }

    if (err instanceof AnalyzerError) {
      io.stderr(`Error: ${err.message}\n`);
      return err.exitCode;
    }

    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Unexpected error: ${message}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
