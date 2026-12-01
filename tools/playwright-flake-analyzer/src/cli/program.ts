import { Command, CommanderError } from 'commander';
import { TOOL_VERSION, analyzePlaywrightReport } from '../analyzer/analyze.js';
import { DEFAULT_SLOW_LIMIT } from '../analyzer/metrics.js';
import { AnalyzerError, CliUsageError } from '../domain/errors.js';
import type { QualityGateConfig } from '../domain/types.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  MAX_ALLOWED_INPUT_BYTES,
  readJsonReportFile,
} from '../input/file-reader.js';
import { validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderHtmlReport } from '../reporters/html-reporter.js';
import { renderJsonReport } from '../reporters/json-reporter.js';
import { renderMarkdownReport } from '../reporters/markdown-reporter.js';
import { renderTerminalReport } from '../reporters/terminal-reporter.js';
import { startLiveReportServer } from '../server/live-server.js';
import { EXIT_CODES } from './exit-codes.js';

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'html';

const MAX_INPUT_MB_CEILING = MAX_ALLOWED_INPUT_BYTES / (1024 * 1024);

export interface AnalyzeCliOptions {
  format: OutputFormat;
  output?: string;
  overwrite: boolean;
  maxFlakyRate?: number;
  maxFlakyCount?: number;
  maxFailureRate?: number;
  maxFailedCount?: number;
  failOnInterrupted: boolean;
  failOnInconclusive: boolean;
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
  format?: string;
  output?: string;
  overwrite?: boolean;
  maxFlakyRate?: string;
  maxFlakyCount?: string;
  maxFailureRate?: string;
  maxFailedCount?: string;
  failOnInterrupted?: boolean;
  failOnInconclusive?: boolean;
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
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be a finite number between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function parseNonNegativeInt(raw: string, flagName: string, max = 1_000_000): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be a non-negative integer.`,
    );
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be an integer <= ${String(max)}.`,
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
    normalized === 'html'
  ) {
    return normalized;
  }
  throw new CliUsageError(
    `Invalid format "${raw}". Supported formats: terminal, json, markdown, html.`,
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
  return gate;
}

function parseSharedGateOptions(rawOpts: RawCommanderOptions): Partial<AnalyzeCliOptions> {
  const parsed: Partial<AnalyzeCliOptions> = {
    failOnInterrupted: Boolean(rawOpts.failOnInterrupted),
    failOnInconclusive: Boolean(rawOpts.failOnInconclusive),
    slowLimit: parseNonNegativeInt(
      rawOpts.slowLimit ?? String(DEFAULT_SLOW_LIMIT),
      '--slow-limit',
      1000,
    ),
    slowThreshold: parseFiniteNumber(
      rawOpts.slowThreshold ?? '0',
      '--slow-threshold',
      0,
      86_400_000,
    ),
    maxInputMb: parseFiniteNumber(
      rawOpts.maxInputMb ?? '50',
      '--max-input-mb',
      0.001,
      MAX_INPUT_MB_CEILING,
    ),
    projectFilter: rawOpts.project ?? [],
    tagFilter: rawOpts.tag ?? [],
    redact: rawOpts.redact !== false,
  };

  if (rawOpts.maxFlakyRate !== undefined) {
    parsed.maxFlakyRate = parseFiniteNumber(rawOpts.maxFlakyRate, '--max-flaky-rate', 0, 100);
  }
  if (rawOpts.maxFlakyCount !== undefined) {
    parsed.maxFlakyCount = parseNonNegativeInt(rawOpts.maxFlakyCount, '--max-flaky-count');
  }
  if (rawOpts.maxFailureRate !== undefined) {
    parsed.maxFailureRate = parseFiniteNumber(rawOpts.maxFailureRate, '--max-failure-rate', 0, 100);
  }
  if (rawOpts.maxFailedCount !== undefined) {
    parsed.maxFailedCount = parseNonNegativeInt(rawOpts.maxFailedCount, '--max-failed-count');
  }

  return parsed;
}

export function executeAnalyzeCommand(
  reportPath: string,
  options: AnalyzeCliOptions,
  io: CliIo,
): number {
  const maxBytes = Math.round(options.maxInputMb * 1024 * 1024);
  const loaded = readJsonReportFile(reportPath, maxBytes);

  if (options.output !== undefined) {
    validateOutputPath(options.output, {
      inputResolvedPath: loaded.resolvedPath,
      overwrite: options.overwrite,
    });
  }

  const report = analyzePlaywrightReport(loaded.data, {
    inputFileName: loaded.fileName,
    slowLimit: options.slowLimit,
    slowThresholdMs: options.slowThreshold,
    redact: options.redact,
    projectFilter: options.projectFilter,
    tagFilter: options.tagFilter,
    qualityGate: buildQualityGateConfig(options),
  });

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
    const writtenPath = writeOutputFile(options.output, rendered, {
      inputResolvedPath: loaded.resolvedPath,
      overwrite: options.overwrite,
    });
    if (!options.quiet) {
      io.stderr(`Report written to ${writtenPath}\n`);
    }
  } else {
    io.stdout(rendered);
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

  program
    .command('analyze')
    .description('Analyze a Playwright JSON report file (pass "-" to read JSON from stdin)')
    .argument('<report-path>', 'Path to the Playwright JSON report file, or "-" for stdin')
    .option('-f, --format <format>', 'Output format: terminal, json, markdown, or html', 'terminal')
    .option('-o, --output <path>', 'Write output to file instead of stdout')
    .option('--overwrite', 'Allow overwriting an existing output file', false)
    .option(
      '--max-flaky-rate <percent>',
      'Fail with exit code 2 if flaky rate percentage exceeds this value (0-100)',
    )
    .option(
      '--max-flaky-count <count>',
      'Fail with exit code 2 if flaky test count exceeds this integer',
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
      'Maximum items shown per section in terminal/markdown output (0 = unlimited)',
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
      const shared = parseSharedGateOptions(rawOpts);
      const parsedOptions: AnalyzeCliOptions = {
        format: parseFormat(rawOpts.format ?? 'terminal'),
        overwrite: Boolean(rawOpts.overwrite),
        failOnInterrupted: shared.failOnInterrupted ?? false,
        failOnInconclusive: shared.failOnInconclusive ?? false,
        slowLimit: shared.slowLimit ?? DEFAULT_SLOW_LIMIT,
        slowThreshold: shared.slowThreshold ?? 0,
        maxDisplay: parseNonNegativeInt(
          rawOpts.maxDisplay ?? String(DEFAULT_MAX_DISPLAY),
          '--max-display',
        ),
        maxInputMb: shared.maxInputMb ?? 50,
        projectFilter: shared.projectFilter ?? [],
        tagFilter: shared.tagFilter ?? [],
        redact: shared.redact ?? true,
        color: rawOpts.color !== false,
        quiet: Boolean(rawOpts.quiet),
      };

      if (typeof rawOpts.output === 'string') {
        parsedOptions.output = rawOpts.output;
      }
      if (shared.maxFlakyRate !== undefined) {
        parsedOptions.maxFlakyRate = shared.maxFlakyRate;
      }
      if (shared.maxFlakyCount !== undefined) {
        parsedOptions.maxFlakyCount = shared.maxFlakyCount;
      }
      if (shared.maxFailureRate !== undefined) {
        parsedOptions.maxFailureRate = shared.maxFailureRate;
      }
      if (shared.maxFailedCount !== undefined) {
        parsedOptions.maxFailedCount = shared.maxFailedCount;
      }

      commandExitCode = executeAnalyzeCommand(reportPath, parsedOptions, io);
    });

  program
    .command('serve')
    .description('Start a local live-reloading visual dashboard for a Playwright JSON report')
    .argument('<report-path>', 'Path to the Playwright JSON report file to watch')
    .option('-p, --port <port>', 'Port on 127.0.0.1 to listen on (0 for random)', '4173')
    .option('--max-flaky-rate <percent>', 'Quality gate threshold (0-100)')
    .option('--max-flaky-count <count>', 'Quality gate flaky count integer')
    .option('--max-failure-rate <percent>', 'Quality gate failure rate (0-100)')
    .option('--max-failed-count <count>', 'Quality gate failed count integer')
    .option('--fail-on-interrupted', 'Quality gate flag for interrupted tests', false)
    .option('--fail-on-inconclusive', 'Quality gate flag for inconclusive tests', false)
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
      const port = parseNonNegativeInt(rawOpts.port ?? '4173', '--port', 65_535);
      const shared = parseSharedGateOptions(rawOpts);
      const maxInputBytes = Math.round((shared.maxInputMb ?? 50) * 1024 * 1024);

      const handle = await startLiveReportServer(reportPath, {
        port,
        maxInputBytes,
        analysisOptions: {
          slowLimit: shared.slowLimit ?? DEFAULT_SLOW_LIMIT,
          slowThresholdMs: shared.slowThreshold ?? 0,
          redact: shared.redact ?? true,
          projectFilter: shared.projectFilter ?? [],
          tagFilter: shared.tagFilter ?? [],
          qualityGate: buildQualityGateConfig(shared),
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
      if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version') {
        return EXIT_CODES.SUCCESS;
      }
      return EXIT_CODES.INVALID_ARGUMENTS;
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
