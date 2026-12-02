import path from 'node:path';
import { Command, CommanderError } from 'commander';
import { z } from 'zod';
import { analyzeExecutionReport } from '../analyzer/analyze.js';
import { compareExecutionReports } from '../analyzer/compare.js';
import { CliUsageError, InspectorError } from '../domain/errors.js';
import {
  TOOL_VERSION,
  type AdapterSelection,
  type CustomHeaderRule,
  type PacingProfileInput,
  type ProviderProfileId,
  type QualityGateConfig,
  type RateLimitScopeRule,
} from '../domain/types.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  MAX_ALLOWED_INPUT_BYTES,
  readJsonReportFile,
} from '../input/file-reader.js';
import { validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderComparisonHtmlReport, renderHtmlReport } from '../reporters/html-reporter.js';
import { renderJsonReport } from '../reporters/json-reporter.js';
import {
  renderComparisonMarkdownReport,
  renderMarkdownReport,
} from '../reporters/markdown-reporter.js';
import {
  renderComparisonTerminalReport,
  renderExplainTerminalReport,
  renderTerminalReport,
} from '../reporters/terminal-reporter.js';
import { loadCliConfig } from './config-loader.js';
import { EXIT_CODES } from './exit-codes.js';

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'html';

const MAX_INPUT_MB_CEILING = MAX_ALLOWED_INPUT_BYTES / (1024 * 1024);

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isStdoutTty: boolean;
  noColorEnv: boolean;
}

interface RawCommanderOptions {
  config?: string;
  adapter?: string;
  provider?: string;
  format?: string;
  output?: string;
  overwrite?: boolean;
  max429Count?: string;
  max429Rate?: string;
  failOn429?: boolean;
  failOnSuspectedThrottle?: boolean;
  maxDisplay?: string;
  maxInputMb?: string;
  redact?: boolean;
  color?: boolean;
  quiet?: boolean;
  profile?: string[];
  profilesFile?: string;
  strictCompare?: boolean;
}

interface ParsedProfileSpec {
  target: string;
  label?: string;
  delayRequestMs?: number;
  concurrency?: number;
  environmentName?: string;
  identityLabel?: string;
}

const ProfilesFileEntrySchema = z
  .object({
    report: z.string().min(1),
    label: z.string().min(1).optional(),
    delayRequestMs: z.number().min(0).optional(),
    concurrency: z.number().int().min(1).optional(),
    environmentName: z.string().min(1).optional(),
    identityLabel: z.string().min(1).optional(),
    runnerType: z.enum(['newman', 'postman-cli', 'bruno', 'har', 'unknown']).optional(),
  })
  .strict();

function collectOption(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function parseFiniteNumber(raw: string, flagName: string, min: number, max: number): number {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CliUsageError(`Invalid value for ${flagName}: expected a number.`);
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be between ${String(min)} and ${String(max)}.`,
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
  const norm = raw.trim().toLowerCase();
  if (norm === 'terminal' || norm === 'json' || norm === 'markdown' || norm === 'html') {
    return norm;
  }
  throw new CliUsageError(
    `Invalid format "${raw}". Supported formats: terminal, json, markdown, html.`,
  );
}

function parseAdapter(raw: string): AdapterSelection {
  const norm = raw.trim().toLowerCase();
  if (norm === 'auto' || norm === 'newman' || norm === 'newman-json') {
    return norm === 'newman' ? 'newman-json' : norm;
  }
  if (norm === 'postman-cli' || norm === 'postman-cli-json') {
    return 'postman-cli-json';
  }
  if (norm === 'har' || norm === 'har-json') {
    return 'har-json';
  }
  if (norm === 'bruno' || norm === 'bruno-json') {
    return 'bruno-json';
  }
  throw new CliUsageError(
    `Invalid adapter "${raw}". Supported adapters: auto, newman, postman-cli, har, bruno.`,
  );
}

function parseProvider(raw: string): ProviderProfileId {
  const norm = raw.trim().toLowerCase();
  if (
    norm === 'auto' ||
    norm === 'github' ||
    norm === 'openai' ||
    norm === 'cloudflare' ||
    norm === 'shopify' ||
    norm === 'custom'
  ) {
    return norm;
  }
  throw new CliUsageError(
    `Invalid provider "${raw}". Supported: auto, github, openai, cloudflare, shopify, custom.`,
  );
}

function parseProfileSpec(rawSpec: string): ParsedProfileSpec {
  // Skip Windows drive prefix like "C:\" or "D:/" when scanning for the ":key=val" delimiter.
  const searchFrom = /^[a-zA-Z]:[\\/]/.test(rawSpec) ? 2 : 0;
  const colonIdx = rawSpec.indexOf(':', searchFrom);
  if (colonIdx <= 0 || colonIdx === rawSpec.length - 1) {
    throw new CliUsageError(
      `Invalid --profile "${rawSpec}". Expected "<indexOrFile>:delay=<ms>,label=<name>,env=<env>".`,
    );
  }
  const target = rawSpec.slice(0, colonIdx).trim();
  const rest = rawSpec.slice(colonIdx + 1).trim();
  const parsed: ParsedProfileSpec = { target };

  for (const part of rest.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 0) {
      // Allow shorthand e.g. "0:250ms" or "0:baseline"
      if (/^\d+(?:ms)?$/i.test(trimmed)) {
        parsed.delayRequestMs = parseIntRange(
          trimmed.replace(/ms$/i, ''),
          '--profile delay',
          0,
          86_400_000,
        );
      } else {
        parsed.label = trimmed;
      }
      continue;
    }
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const val = trimmed.slice(eq + 1).trim();
    if (!val) {
      throw new CliUsageError(`Empty value for "${key}" in --profile "${rawSpec}".`);
    }
    if (key === 'delay') {
      const cleaned = val.replace(/ms$/i, '');
      parsed.delayRequestMs = parseIntRange(cleaned, '--profile delay', 0, 86_400_000);
    } else if (key === 'concurrency') {
      parsed.concurrency = parseIntRange(val, '--profile concurrency', 1, 10_000);
    } else if (key === 'label') {
      parsed.label = val;
    } else if (key === 'env') {
      parsed.environmentName = val;
    } else if (key === 'identity') {
      parsed.identityLabel = val;
    } else {
      throw new CliUsageError(`Unknown key "${key}" in --profile "${rawSpec}".`);
    }
  }
  return parsed;
}

function isCliSource(cmd: Command, optName: string): boolean {
  return cmd.getOptionValueSource(optName) === 'cli';
}

interface ResolvedCommonOptions {
  adapter: AdapterSelection;
  provider: ProviderProfileId;
  format: OutputFormat;
  output?: string;
  overwrite: boolean;
  maxDisplay: number;
  maxInputMb: number;
  redact: boolean;
  color: boolean;
  quiet: boolean;
  qualityGate: QualityGateConfig;
  customHeaderRules?: CustomHeaderRule[];
  scopeRules?: RateLimitScopeRule[];
}

function resolveOptions(cmd: Command, rawOpts: RawCommanderOptions): ResolvedCommonOptions {
  const { config } = loadCliConfig(rawOpts.config);

  const adapter = isCliSource(cmd, 'adapter')
    ? parseAdapter(rawOpts.adapter ?? 'auto')
    : (config.adapter ?? 'auto');
  const provider = isCliSource(cmd, 'provider')
    ? parseProvider(rawOpts.provider ?? 'auto')
    : (config.provider ?? 'auto');
  const format = isCliSource(cmd, 'format')
    ? parseFormat(rawOpts.format ?? 'terminal')
    : (config.format ?? 'terminal');
  const maxDisplay = isCliSource(cmd, 'maxDisplay')
    ? parseIntRange(rawOpts.maxDisplay ?? String(DEFAULT_MAX_DISPLAY), '--max-display')
    : (config.maxDisplay ?? DEFAULT_MAX_DISPLAY);
  const maxInputMb = isCliSource(cmd, 'maxInputMb')
    ? parseFiniteNumber(rawOpts.maxInputMb ?? '100', '--max-input-mb', 0.001, MAX_INPUT_MB_CEILING)
    : (config.maxInputMb ?? 100);
  const redact = isCliSource(cmd, 'redact') ? rawOpts.redact !== false : (config.redact ?? true);
  const color = isCliSource(cmd, 'color') ? rawOpts.color !== false : (config.color ?? true);
  const quiet = isCliSource(cmd, 'quiet') ? Boolean(rawOpts.quiet) : (config.quiet ?? false);

  const qualityGate: QualityGateConfig = {};
  if (rawOpts.failOn429) {
    qualityGate.max429Count = 0;
  } else if (rawOpts.max429Count !== undefined) {
    qualityGate.max429Count = parseIntRange(rawOpts.max429Count, '--max-429-count');
  } else if (config.max429Count !== undefined) {
    qualityGate.max429Count = config.max429Count;
  }

  if (rawOpts.max429Rate !== undefined) {
    qualityGate.max429Rate = parseFiniteNumber(rawOpts.max429Rate, '--max-429-rate', 0, 100);
  } else if (config.max429Rate !== undefined) {
    qualityGate.max429Rate = config.max429Rate;
  }

  const failSuspected = isCliSource(cmd, 'failOnSuspectedThrottle')
    ? Boolean(rawOpts.failOnSuspectedThrottle)
    : (config.failOnSuspectedThrottle ?? false);
  if (failSuspected) {
    qualityGate.failOnSuspectedThrottle = true;
  }

  const customHeaderRules: CustomHeaderRule[] | undefined = config.customHeaderRules?.map((r) => ({
    header: r.header,
    role: r.role,
    ...(r.resetUnit !== undefined ? { resetUnit: r.resetUnit } : {}),
  }));

  const scopeRules: RateLimitScopeRule[] | undefined = config.scopeRules?.map((s) => ({
    name: s.name,
    bucketName: s.bucketName,
    ...(s.hostPattern !== undefined ? { hostPattern: s.hostPattern } : {}),
    ...(s.method !== undefined ? { method: s.method } : {}),
    ...(s.pathPattern !== undefined ? { pathPattern: s.pathPattern } : {}),
    ...(s.identityLabel !== undefined ? { identityLabel: s.identityLabel } : {}),
  }));

  const resolved: ResolvedCommonOptions = {
    adapter,
    provider,
    format,
    overwrite: Boolean(rawOpts.overwrite),
    maxDisplay,
    maxInputMb,
    redact,
    color,
    quiet,
    qualityGate,
  };

  if (typeof rawOpts.output === 'string') {
    resolved.output = rawOpts.output;
  }
  if (customHeaderRules !== undefined) {
    resolved.customHeaderRules = customHeaderRules;
  }
  if (scopeRules !== undefined) {
    resolved.scopeRules = scopeRules;
  }

  return resolved;
}

function writeFormattedOutput(
  rendered: string,
  options: { output?: string; overwrite: boolean; quiet: boolean },
  protectedInputPaths: Array<string | null | undefined>,
  io: CliIo,
): void {
  if (options.output !== undefined) {
    const writtenPath = writeOutputFile(options.output, rendered, {
      protectedInputPaths,
      overwrite: options.overwrite,
    });
    if (!options.quiet) {
      io.stderr(`Report written to ${writtenPath}\n`);
    }
  } else {
    io.stdout(rendered);
  }
}

export function createCliProgram(io: CliIo): {
  program: Command;
  getExitCode: () => number;
} {
  let commandExitCode: number = EXIT_CODES.SUCCESS;

  const program = new Command();
  program
    .name('rate-inspect')
    .description(
      'Analyze Postman CLI and Newman JSON execution reports for HTTP 429 rate limiting, Retry-After headers, endpoint buckets, and pacing trade-offs.',
    )
    .version(TOOL_VERSION, '-v, --version', 'Display tool version')
    .showHelpAfterError('(Run "rate-inspect --help" for usage information)')
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
    })
    .exitOverride();

  function addSharedOptions(cmd: Command): Command {
    return cmd
      .option('-c, --config <path>', 'Path to .rateinspectrc.json or rate-inspect.config.json')
      .option(
        '--adapter <type>',
        'Report adapter: auto, newman, postman-cli, har, or bruno',
        'auto',
      )
      .option(
        '--provider <profile>',
        'Header provider profile: auto, github, openai, cloudflare, shopify, custom',
        'auto',
      )
      .option('-o, --output <path>', 'Write output to file instead of stdout')
      .option('--overwrite', 'Allow overwriting an existing output file', false)
      .option(
        '--max-display <count>',
        'Maximum table rows in terminal/markdown output (0 = unlimited)',
        String(DEFAULT_MAX_DISPLAY),
      )
      .option(
        '--max-input-mb <mb>',
        `Maximum input JSON file size in MB (0.001-${String(MAX_INPUT_MB_CEILING)})`,
        String(DEFAULT_MAX_INPUT_BYTES / (1024 * 1024)),
      )
      .option('--no-redact', 'Disable conservative redaction of sensitive headers and tokens')
      .option('--no-color', 'Disable ANSI colors in terminal output')
      .option('-q, --quiet', 'Suppress banners and footer summaries', false);
  }

  const analyzeCmd = addSharedOptions(
    program
      .command('analyze', { isDefault: true })
      .description('Inspect a Newman or Postman CLI JSON execution report (or "-" for stdin)')
      .argument('<report-path>', 'Path to JSON report file, or "-" for stdin')
      .option(
        '-f, --format <format>',
        'Output format: terminal, json, markdown, or html',
        'terminal',
      )
      .option('--max-429-count <count>', 'Fail with exit code 2 if HTTP 429 count exceeds integer')
      .option(
        '--max-429-rate <percent>',
        'Fail with exit code 2 if HTTP 429 rate (0-100) exceeds limit',
      )
      .option('--fail-on-429', 'Fail with exit code 2 if any HTTP 429 response occurred', false)
      .option(
        '--fail-on-suspected-throttle',
        'Fail with exit code 2 if any 403/503 had rate-limit exhaustion headers',
        false,
      ),
  ).action((reportPath: string, rawOpts: RawCommanderOptions) => {
    const opts = resolveOptions(analyzeCmd, rawOpts);
    const maxBytes = Math.round(opts.maxInputMb * 1024 * 1024);
    const loaded = readJsonReportFile(reportPath, maxBytes);

    if (opts.output !== undefined) {
      validateOutputPath(opts.output, {
        protectedInputPaths: [loaded.resolvedPath],
        overwrite: opts.overwrite,
      });
    }

    const report = analyzeExecutionReport(loaded.data, {
      adapter: opts.adapter,
      provider: opts.provider,
      redact: opts.redact,
      inputFileName: loaded.fileName,
      qualityGate: opts.qualityGate,
      ...(opts.customHeaderRules !== undefined
        ? { customHeaderRules: opts.customHeaderRules }
        : {}),
      ...(opts.scopeRules !== undefined ? { scopeRules: opts.scopeRules } : {}),
    });

    let rendered: string;
    switch (opts.format) {
      case 'json':
        rendered = renderJsonReport(report);
        break;
      case 'markdown':
        rendered = renderMarkdownReport(report, { maxDisplay: opts.maxDisplay });
        break;
      case 'html':
        rendered = renderHtmlReport(report, { maxDisplay: opts.maxDisplay });
        break;
      case 'terminal': {
        const useColor =
          opts.output === undefined && opts.color && io.isStdoutTty && !io.noColorEnv;
        rendered = renderTerminalReport(report, {
          useColor,
          quiet: opts.quiet,
          maxDisplay: opts.maxDisplay,
        });
        break;
      }
    }

    writeFormattedOutput(
      rendered,
      {
        ...(opts.output !== undefined ? { output: opts.output } : {}),
        overwrite: opts.overwrite,
        quiet: opts.quiet,
      },
      [loaded.resolvedPath],
      io,
    );

    if (report.qualityGate.configured && !report.qualityGate.passed) {
      if (opts.output !== undefined) {
        for (const c of report.qualityGate.checks) {
          if (!c.passed) {
            io.stderr(`Quality gate failed [${c.rule}]: ${c.message}\n`);
          }
        }
      }
      commandExitCode = EXIT_CODES.QUALITY_GATE_FAILED;
      return;
    }

    commandExitCode = EXIT_CODES.SUCCESS;
  });

  const explainCmd = addSharedOptions(
    program
      .command('explain')
      .description('Print a concise evidence-grounded diagnostic breakdown for a JSON report')
      .argument('<report-path>', 'Path to JSON report file, or "-" for stdin'),
  ).action((reportPath: string, rawOpts: RawCommanderOptions) => {
    const opts = resolveOptions(explainCmd, rawOpts);
    const maxBytes = Math.round(opts.maxInputMb * 1024 * 1024);
    const loaded = readJsonReportFile(reportPath, maxBytes);

    if (opts.output !== undefined) {
      validateOutputPath(opts.output, {
        protectedInputPaths: [loaded.resolvedPath],
        overwrite: opts.overwrite,
      });
    }

    const report = analyzeExecutionReport(loaded.data, {
      adapter: opts.adapter,
      provider: opts.provider,
      redact: opts.redact,
      inputFileName: loaded.fileName,
      ...(opts.customHeaderRules !== undefined
        ? { customHeaderRules: opts.customHeaderRules }
        : {}),
      ...(opts.scopeRules !== undefined ? { scopeRules: opts.scopeRules } : {}),
    });

    const useColor = opts.output === undefined && opts.color && io.isStdoutTty && !io.noColorEnv;
    const rendered = renderExplainTerminalReport(report, { useColor, quiet: opts.quiet });
    writeFormattedOutput(
      rendered,
      {
        ...(opts.output !== undefined ? { output: opts.output } : {}),
        overwrite: opts.overwrite,
        quiet: opts.quiet,
      },
      [loaded.resolvedPath],
      io,
    );
    commandExitCode = EXIT_CODES.SUCCESS;
  });

  const compareCmd = addSharedOptions(
    program
      .command('compare')
      .description('Compare multiple execution reports across pacing configurations')
      .argument('[report-paths...]', 'Paths to 2+ JSON reports to compare')
      .option(
        '-f, --format <format>',
        'Output format: terminal, json, markdown, or html',
        'terminal',
      )
      .option(
        '--profile <spec>',
        'Attach metadata (<indexOrFile>:delay=<ms>,label=<name>,env=<env>,concurrency=<n>)',
        collectOption,
        [],
      )
      .option('--profiles-file <path>', 'JSON file listing reports and profile metadata')
      .option(
        '--strict-compare',
        'Fail with exit code 3 if compared reports executed different collections',
        false,
      ),
  ).action((reportPaths: string[], rawOpts: RawCommanderOptions) => {
    const opts = resolveOptions(compareCmd, rawOpts);
    const maxBytes = Math.round(opts.maxInputMb * 1024 * 1024);

    const parsedSpecs = (rawOpts.profile ?? []).map(parseProfileSpec);
    const profileInputs: PacingProfileInput[] = [];
    const protectedPaths: Array<string | null> = [];

    if (rawOpts.profilesFile !== undefined) {
      const loadedManifest = readJsonReportFile(rawOpts.profilesFile, 1024 * 1024);
      const manifestParsed = z.array(ProfilesFileEntrySchema).safeParse(loadedManifest.data);
      if (!manifestParsed.success) {
        throw new CliUsageError(
          `Invalid --profiles-file schema: ${manifestParsed.error.issues[0]?.message ?? 'expected JSON array of { report, label?, delayRequestMs?, ... }'}.`,
        );
      }
      const baseDir = loadedManifest.resolvedPath
        ? path.dirname(loadedManifest.resolvedPath)
        : process.cwd();
      for (const entry of manifestParsed.data) {
        const target = path.resolve(baseDir, entry.report);
        const loaded = readJsonReportFile(target, maxBytes);
        protectedPaths.push(loaded.resolvedPath);
        profileInputs.push({
          label: entry.label ?? loaded.fileName,
          fileName: loaded.fileName,
          rawData: loaded.data,
          ...(entry.delayRequestMs !== undefined ? { delayRequestMs: entry.delayRequestMs } : {}),
          ...(entry.concurrency !== undefined ? { concurrency: entry.concurrency } : {}),
          ...(entry.environmentName !== undefined
            ? { environmentName: entry.environmentName }
            : {}),
          ...(entry.identityLabel !== undefined ? { identityLabel: entry.identityLabel } : {}),
          ...(entry.runnerType !== undefined ? { runnerType: entry.runnerType } : {}),
        });
      }
    }

    reportPaths.forEach((rawPath, idx) => {
      if (rawPath.trim() === '-') {
        throw new CliUsageError('Compare inputs cannot use "-" (stdin). Provide file paths.');
      }
      const loaded = readJsonReportFile(rawPath, maxBytes);
      protectedPaths.push(loaded.resolvedPath);

      const specMatch = parsedSpecs.find(
        (s) =>
          s.target === String(idx) ||
          s.target === rawPath ||
          s.target === loaded.fileName ||
          (loaded.resolvedPath !== null && path.resolve(s.target) === loaded.resolvedPath),
      );

      profileInputs.push({
        label: specMatch?.label ?? loaded.fileName,
        fileName: loaded.fileName,
        rawData: loaded.data,
        ...(specMatch?.delayRequestMs !== undefined
          ? { delayRequestMs: specMatch.delayRequestMs }
          : {}),
        ...(specMatch?.concurrency !== undefined ? { concurrency: specMatch.concurrency } : {}),
        ...(specMatch?.environmentName !== undefined
          ? { environmentName: specMatch.environmentName }
          : {}),
        ...(specMatch?.identityLabel !== undefined
          ? { identityLabel: specMatch.identityLabel }
          : {}),
      });
    });

    if (profileInputs.length < 2) {
      throw new CliUsageError(
        'compare requires at least 2 report files (via positional args or --profiles-file).',
      );
    }

    if (opts.output !== undefined) {
      validateOutputPath(opts.output, {
        protectedInputPaths: protectedPaths,
        overwrite: opts.overwrite,
      });
    }

    const comparison = compareExecutionReports(profileInputs, {
      adapter: opts.adapter,
      provider: opts.provider,
      redact: opts.redact,
      strictCompare: Boolean(rawOpts.strictCompare),
      ...(opts.customHeaderRules !== undefined
        ? { customHeaderRules: opts.customHeaderRules }
        : {}),
      ...(opts.scopeRules !== undefined ? { scopeRules: opts.scopeRules } : {}),
    });

    let rendered: string;
    switch (opts.format) {
      case 'json':
        rendered = renderJsonReport(comparison);
        break;
      case 'markdown':
        rendered = renderComparisonMarkdownReport(comparison);
        break;
      case 'html':
        rendered = renderComparisonHtmlReport(comparison);
        break;
      case 'terminal': {
        const useColor =
          opts.output === undefined && opts.color && io.isStdoutTty && !io.noColorEnv;
        rendered = renderComparisonTerminalReport(comparison, {
          useColor,
          quiet: opts.quiet,
        });
        break;
      }
    }

    writeFormattedOutput(
      rendered,
      {
        ...(opts.output !== undefined ? { output: opts.output } : {}),
        overwrite: opts.overwrite,
        quiet: opts.quiet,
      },
      protectedPaths,
      io,
    );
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

    if (err instanceof InspectorError) {
      io.stderr(`Error: ${err.message}\n`);
      return err.exitCode;
    }

    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Unexpected error: ${message}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
