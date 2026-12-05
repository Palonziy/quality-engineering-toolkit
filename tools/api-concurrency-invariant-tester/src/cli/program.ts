import fs from 'node:fs/promises';
import path from 'node:path';
import { Command, CommanderError } from 'commander';
import YAML from 'yaml';
import { compareRaceReports } from '../compare/baseline-comparator.js';
import { generateRacePolicyYamlFromOpenApi } from '../config/openapi-generator.js';
import { loadRacePolicyFile, parseRacePolicyContent } from '../config/policy-loader.js';
import {
  CliUsageError,
  InputFileError,
  OutputFileError,
  RaceGuardError,
} from '../domain/errors.js';
import {
  TOOL_VERSION,
  type AllowedEnvironment,
  type HttpVerb,
  type RaceReport,
  type ReleaseMode,
} from '../domain/types.js';
import {
  DEFAULT_BASELINE_MAX_BYTES,
  readBoundedTextFile,
  resolveContainedFilePath,
} from '../input/file-reader.js';
import { validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import {
  formatRaceGitHubAnnotations,
  formatSuiteGitHubAnnotations,
} from '../reporters/github-reporter.js';
import { formatRaceHtmlReport } from '../reporters/html-reporter.js';
import {
  formatComparisonJsonReport,
  formatRaceJsonReport,
  formatSuiteJsonReport,
} from '../reporters/json-reporter.js';
import {
  formatComparisonMarkdownReport,
  formatRaceMarkdownReport,
  formatSuiteMarkdownReport,
} from '../reporters/markdown-reporter.js';
import {
  formatComparisonTerminalReport,
  formatRaceTerminalReport,
  formatSuiteTerminalReport,
} from '../reporters/terminal-reporter.js';
import { executeRacePolicySuite } from '../scheduler/suite-runner.js';
import { executeRaceSuite } from '../scheduler/trial-runner.js';
import { sanitizeText } from '../security/redaction.js';
import { loadCliDefaults } from './config-loader.js';
import { EXIT_CODES, type ExitCode } from './exit-codes.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env?: Record<string, string | undefined>;
}

function defaultIo(): CliIo {
  return {
    stdout: (text) => {
      process.stdout.write(text);
    },
    stderr: (text) => {
      process.stderr.write(text);
    },
    env: process.env,
  };
}

function parsePositiveInt(raw: string, flagName: string): number {
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new CliUsageError(`Option ${flagName} must be a positive integer, got "${raw}".`);
  }
  return n;
}

function parseNonNegativeNumber(raw: string, flagName: string): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) {
    throw new CliUsageError(`Option ${flagName} must be a non-negative number, got "${raw}".`);
  }
  return n;
}

function parseStatusList(raw: string, flagName: string): number[] {
  const parts = raw
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0) {
    throw new CliUsageError(`Option ${flagName} must contain at least one HTTP status code.`);
  }
  return parts.map((p) => {
    const code = Number(p);
    if (!Number.isInteger(code) || code < 100 || code > 599) {
      throw new CliUsageError(`Invalid HTTP status code "${p}" in ${flagName}.`);
    }
    return code;
  });
}

function buildStarterPolicyYaml(options: {
  baseUrl: string;
  environment: AllowedEnvironment;
}): string {
  let host: string;
  try {
    host = new URL(options.baseUrl).hostname;
  } catch {
    host = '127.0.0.1';
  }
  const isLocal =
    options.environment === 'local' ||
    options.environment === 'dev' ||
    options.environment === 'development';

  return YAML.stringify({
    version: 1,
    target: {
      baseUrl: options.baseUrl,
      environment: options.environment,
    },
    safety: {
      allowedHosts: [host],
      allowPrivateNetworkHosts: isLocal,
      allowHttpInsecure: options.baseUrl.startsWith('http://'),
      followRedirects: 'never',
      maxWorkers: 20,
      maxTotalRequests: 250,
    },
    scenario: {
      id: 'inventory-reservation-race',
      description: 'Verify shared stock is never oversold under concurrent checkout requests',
      concurrency: {
        workers: 10,
        iterationsPerWorker: 1,
        releaseMode: 'barrier',
        synchronizedStart: true,
        trials: 5,
      },
      initialState: {
        request: {
          method: 'GET',
          path: '/api/inventory/sku-1',
        },
        expectedStatus: [200],
        assertions: [
          {
            path: '$.available',
            equals: 1,
          },
        ],
      },
      operation: {
        method: 'POST',
        path: '/api/orders',
        headers: {
          'Content-Type': 'application/json',
        },
        body: {
          productId: 'sku-1',
          quantity: 1,
        },
        expectedSuccessStatuses: [201],
        expectedConflictStatuses: [409],
      },
      finalState: {
        request: {
          method: 'GET',
          path: '/api/inventory/sku-1',
        },
        expectedStatus: [200],
        assertions: [],
      },
      invariants: [
        {
          name: 'inventory-never-negative',
          type: 'numeric-minimum',
          source: 'finalState',
          path: '$.available',
          minimum: 0,
        },
        {
          name: 'accepted-orders-within-stock',
          type: 'max-successful-operations',
          maximum: 1,
        },
      ],
    },
    qualityGate: {
      maxViolationTrials: 0,
      maxServerErrors: 0,
      failOnPreconditionFailure: true,
      failOnUnknownOutcomes: true,
      failOnIncompleteTrials: true,
    },
  });
}

async function resolveSuitePaths(patterns: string[]): Promise<string[]> {
  const collected = new Set<string>();
  for (const pattern of patterns) {
    if (pattern.includes('*') || pattern.includes('?')) {
      for await (const match of fs.glob(pattern, { cwd: process.cwd() })) {
        collected.add(path.resolve(process.cwd(), match));
      }
    } else {
      collected.add(resolveContainedFilePath(pattern, process.cwd(), 'suite policy'));
    }
  }
  return Array.from(collected).sort();
}

export async function runCli(argv: string[], io: CliIo = defaultIo()): Promise<ExitCode> {
  const defaults = await loadCliDefaults();
  let exitCode: ExitCode = EXIT_CODES.SUCCESS;

  const program = new Command();
  program
    .name('raceguard')
    .description('API Concurrency Invariant Tester (RaceGuard CLI)')
    .version(TOOL_VERSION)
    .exitOverride()
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
    });

  program
    .command('init')
    .description('Scaffold a starter raceguard YAML policy (optionally from an OpenAPI file)')
    .option('--out <path>', 'Output policy path', 'raceguard.yaml')
    .option('--from-openapi <file>', 'Generate starter policy from OpenAPI 3.x YAML/JSON')
    .option('--base-url <url>', 'Target base URL', 'http://127.0.0.1:3000')
    .option('--environment <env>', 'Target environment', defaults.environment ?? 'local')
    .option('--force', 'Overwrite existing file', false)
    .action(
      async (opts: {
        out: string;
        fromOpenapi?: string;
        baseUrl: string;
        environment: AllowedEnvironment;
        force: boolean;
      }) => {
        const outPath = validateOutputPath(opts.out);
        if (!opts.force) {
          let exists = false;
          try {
            await fs.access(outPath);
            exists = true;
          } catch {
            // File does not exist yet
          }
          if (exists) {
            throw new OutputFileError(
              `File already exists at "${opts.out}". Pass --force to overwrite.`,
            );
          }
        }

        let yamlContent: string;
        if (opts.fromOpenapi) {
          const rawSpec = readBoundedTextFile(
            opts.fromOpenapi,
            'OpenAPI specification',
            DEFAULT_BASELINE_MAX_BYTES,
          ).content;
          yamlContent = generateRacePolicyYamlFromOpenApi(rawSpec, {
            baseUrl: opts.baseUrl,
            environment: opts.environment,
          });
        } else {
          yamlContent = buildStarterPolicyYaml({
            baseUrl: opts.baseUrl,
            environment: opts.environment,
          });
        }

        writeOutputFile(outPath, yamlContent);
        io.stdout(`Created starter policy at ${outPath}\n`);
      },
    );

  program
    .command('validate')
    .description('Validate a raceguard policy file without sending HTTP traffic')
    .argument('<config>', 'Path to YAML/JSON raceguard policy')
    .action((configPath: string) => {
      const loaded = loadRacePolicyFile(configPath, io.env);
      const { policy } = loaded;
      io.stdout(
        `Valid policy: scenario="${policy.scenario.id}" target="${policy.target.baseUrl}" (${policy.target.environment}) workers=${String(policy.scenario.concurrency.workers)} trials=${String(policy.scenario.concurrency.trials)} invariants=${String(policy.scenario.invariants.length)}\n`,
      );
    });

  program
    .command('run')
    .description('Execute a concurrency invariant policy against a target API')
    .requiredOption('-c, --config <path>', 'Path to raceguard policy YAML/JSON')
    .option('--allow-writes', 'Explicitly authorize state-mutating concurrent requests', false)
    .option('--workers <n>', 'Override concurrent workers count')
    .option('--trials <n>', 'Override trial count')
    .option(
      '--release-mode <mode>',
      'Override release mode (barrier|http2-single-packet|http1-last-byte)',
    )
    .option(
      '--format <format>',
      'Output format (terminal|json|markdown|html|github)',
      defaults.format ?? 'terminal',
    )
    .option('--out <path>', 'Write formatted report to file')
    .action(
      async (opts: {
        config: string;
        allowWrites: boolean;
        workers?: string;
        trials?: string;
        releaseMode?: string;
        format: string;
        out?: string;
      }) => {
        const loaded = loadRacePolicyFile(opts.config, io.env);
        const policy = loaded.policy;

        if (opts.workers) {
          policy.scenario.concurrency.workers = parsePositiveInt(opts.workers, '--workers');
        }
        if (opts.trials) {
          policy.scenario.concurrency.trials = parsePositiveInt(opts.trials, '--trials');
        }
        if (opts.releaseMode) {
          if (
            opts.releaseMode !== 'barrier' &&
            opts.releaseMode !== 'http2-single-packet' &&
            opts.releaseMode !== 'http1-last-byte'
          ) {
            throw new CliUsageError(`Invalid --release-mode "${opts.releaseMode}".`);
          }
          policy.scenario.concurrency.releaseMode = opts.releaseMode;
        }

        const report = await executeRaceSuite(policy, {
          allowWrites: opts.allowWrites,
          ...(io.env ? { env: io.env } : {}),
        });

        let rendered: string;
        switch (opts.format) {
          case 'terminal':
            rendered = formatRaceTerminalReport(report);
            break;
          case 'json':
            rendered = formatRaceJsonReport(report);
            break;
          case 'markdown':
            rendered = formatRaceMarkdownReport(report);
            break;
          case 'html':
            rendered = formatRaceHtmlReport(report);
            break;
          case 'github':
            rendered = formatRaceGitHubAnnotations(report) + formatRaceTerminalReport(report);
            break;
          default:
            throw new CliUsageError(`Unsupported --format "${opts.format}".`);
        }

        if (opts.out) {
          writeOutputFile(opts.out, rendered);
        }
        io.stdout(rendered);

        if (!report.qualityGate.passed) {
          exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
        }
      },
    );

  program
    .command('quick')
    .description('Run an ad-hoc concurrency check against an endpoint without writing a YAML file')
    .argument('<url>', 'Target URL (e.g. http://127.0.0.1:3000/api/orders)')
    .option('-m, --method <verb>', 'HTTP verb', 'POST')
    .option('--workers <n>', 'Concurrent workers', '10')
    .option('--trials <n>', 'Repeated trials', '3')
    .option('--max-success <n>', 'Maximum accepted operations per trial', '1')
    .option('--release-mode <mode>', 'Release mode', defaults.releaseMode ?? 'barrier')
    .option('--expected-status <csv>', 'Expected success statuses', '200,201')
    .option('--conflict-status <csv>', 'Expected conflict statuses', '409,422,429')
    .option('--body <json>', 'JSON request body string')
    .option('--header <k:v...>', 'Additional request headers')
    .option('--allow-writes', 'Explicitly authorize state-mutating requests', false)
    .option('--allow-private', 'Allow private/loopback target hosts', false)
    .option('--allow-insecure-http', 'Allow plain HTTP target URL', false)
    .option('--environment <env>', 'Target environment', defaults.environment ?? 'local')
    .option(
      '--format <format>',
      'Output format (terminal|json|markdown|html|github)',
      defaults.format ?? 'terminal',
    )
    .option('--out <path>', 'Write report to file')
    .action(
      async (
        targetUrl: string,
        opts: {
          method: string;
          workers: string;
          trials: string;
          maxSuccess: string;
          releaseMode: ReleaseMode;
          expectedStatus: string;
          conflictStatus: string;
          body?: string;
          header?: string[];
          allowWrites: boolean;
          allowPrivate: boolean;
          allowInsecureHttp: boolean;
          environment: AllowedEnvironment;
          format: string;
          out?: string;
        },
      ) => {
        let parsedUrl: URL;
        try {
          parsedUrl = new URL(targetUrl);
        } catch {
          throw new CliUsageError(`Invalid target URL "${targetUrl}".`);
        }

        const headers: Record<string, string> = {};
        if (opts.header) {
          for (const entry of opts.header) {
            const idx = entry.indexOf(':');
            if (idx <= 0) {
              throw new CliUsageError(`Invalid --header "${entry}". Expected "Name: Value".`);
            }
            headers[entry.slice(0, idx).trim()] = entry.slice(idx + 1).trim();
          }
        }

        let parsedBody: unknown = undefined;
        if (opts.body !== undefined) {
          try {
            parsedBody = JSON.parse(opts.body) as unknown;
          } catch {
            parsedBody = opts.body;
          }
        }

        const method = opts.method.toUpperCase() as HttpVerb;
        const workers = parsePositiveInt(opts.workers, '--workers');
        const trials = parsePositiveInt(opts.trials, '--trials');
        const maxSuccess = parsePositiveInt(opts.maxSuccess, '--max-success');

        const rawPolicy = {
          version: 1,
          target: {
            baseUrl: parsedUrl.origin,
            environment: opts.environment,
          },
          safety: {
            allowedHosts: [parsedUrl.hostname],
            allowPrivateNetworkHosts:
              opts.allowPrivate ||
              parsedUrl.hostname === '127.0.0.1' ||
              parsedUrl.hostname === 'localhost',
            allowHttpInsecure: opts.allowInsecureHttp || parsedUrl.protocol === 'http:',
            followRedirects: 'never',
            maxWorkers: Math.max(20, workers),
            maxTotalRequests: Math.max(250, workers * trials + 10),
          },
          scenario: {
            id: `quick-${method.toLowerCase()}`,
            concurrency: {
              workers,
              iterationsPerWorker: 1,
              releaseMode: opts.releaseMode,
              synchronizedStart: true,
              trials,
            },
            operation: {
              method,
              path: `${parsedUrl.pathname}${parsedUrl.search}`,
              headers,
              ...(parsedBody !== undefined ? { body: parsedBody } : {}),
              expectedSuccessStatuses: parseStatusList(opts.expectedStatus, '--expected-status'),
              expectedConflictStatuses: parseStatusList(opts.conflictStatus, '--conflict-status'),
            },
            invariants: [
              {
                name: 'max-successful-operations',
                type: 'max-successful-operations',
                maximum: maxSuccess,
              },
            ],
          },
        };

        const loaded = parseRacePolicyContent(
          JSON.stringify(rawPolicy),
          'quick-mode',
          io.env ?? process.env,
        );
        const report = await executeRaceSuite(loaded.policy, {
          allowWrites: opts.allowWrites,
          ...(io.env ? { env: io.env } : {}),
        });

        let rendered: string;
        if (opts.format === 'json') {
          rendered = formatRaceJsonReport(report);
        } else if (opts.format === 'markdown') {
          rendered = formatRaceMarkdownReport(report);
        } else if (opts.format === 'html') {
          rendered = formatRaceHtmlReport(report);
        } else if (opts.format === 'github') {
          rendered = formatRaceGitHubAnnotations(report) + formatRaceTerminalReport(report);
        } else if (opts.format === 'terminal') {
          rendered = formatRaceTerminalReport(report);
        } else {
          throw new CliUsageError(`Unsupported --format "${opts.format}".`);
        }

        if (opts.out) {
          writeOutputFile(opts.out, rendered);
        }
        io.stdout(rendered);

        if (!report.qualityGate.passed) {
          exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
        }
      },
    );

  program
    .command('suite')
    .description('Run multiple raceguard policy files or globs and aggregate results')
    .argument('<patterns...>', 'Policy file paths or glob patterns')
    .option('--allow-writes', 'Explicitly authorize state-mutating requests', false)
    .option(
      '--format <format>',
      'Output format (terminal|json|markdown|github)',
      defaults.format ?? 'terminal',
    )
    .option('--out <path>', 'Write suite report to file')
    .action(
      async (patterns: string[], opts: { allowWrites: boolean; format: string; out?: string }) => {
        const paths = await resolveSuitePaths(patterns);
        if (paths.length === 0) {
          throw new InputFileError('No policy files matched the provided suite pattern(s).');
        }

        const suiteReport = await executeRacePolicySuite(paths, {
          allowWrites: opts.allowWrites,
          ...(io.env ? { env: io.env } : {}),
        });

        let rendered: string;
        switch (opts.format) {
          case 'terminal':
            rendered = formatSuiteTerminalReport(suiteReport);
            break;
          case 'json':
            rendered = formatSuiteJsonReport(suiteReport);
            break;
          case 'markdown':
            rendered = formatSuiteMarkdownReport(suiteReport);
            break;
          case 'github':
            rendered =
              formatSuiteGitHubAnnotations(suiteReport) + formatSuiteTerminalReport(suiteReport);
            break;
          default:
            throw new CliUsageError(`Unsupported --format "${opts.format}".`);
        }

        if (opts.out) {
          writeOutputFile(opts.out, rendered);
        }
        io.stdout(rendered);

        if (!suiteReport.qualityGate.passed) {
          exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
        }
      },
    );

  program
    .command('compare')
    .description('Compare a current raceguard JSON report against a saved baseline JSON report')
    .requiredOption('--baseline <file>', 'Baseline RaceReport JSON path')
    .requiredOption('--current <file>', 'Current RaceReport JSON path')
    .option('--max-violation-increase <n>', 'Max allowed violation rate increase %', '0')
    .option('--max-server-error-increase <n>', 'Max allowed server error rate increase %', '0')
    .option('--max-p95-regression-ms <n>', 'Max allowed p95 latency regression in ms')
    .option('--format <format>', 'Output format (terminal|json|markdown)', 'terminal')
    .option('--out <path>', 'Write comparison report to file')
    .action(
      (opts: {
        baseline: string;
        current: string;
        maxViolationIncrease: string;
        maxServerErrorIncrease: string;
        maxP95RegressionMs?: string;
        format: string;
        out?: string;
      }) => {
        const baseRaw = readBoundedTextFile(
          opts.baseline,
          'baseline report',
          DEFAULT_BASELINE_MAX_BYTES,
        ).content;
        const currRaw = readBoundedTextFile(
          opts.current,
          'current report',
          DEFAULT_BASELINE_MAX_BYTES,
        ).content;

        let baseline: RaceReport;
        let current: RaceReport;
        try {
          baseline = JSON.parse(baseRaw) as RaceReport;
          current = JSON.parse(currRaw) as RaceReport;
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Invalid JSON';
          throw new InputFileError(`Failed to parse report JSON: ${msg}`);
        }

        const comparison = compareRaceReports({
          baseline,
          current,
          maxViolationRateIncreasePercent: parseNonNegativeNumber(
            opts.maxViolationIncrease,
            '--max-violation-increase',
          ),
          maxServerErrorRateIncreasePercent: parseNonNegativeNumber(
            opts.maxServerErrorIncrease,
            '--max-server-error-increase',
          ),
          ...(opts.maxP95RegressionMs !== undefined
            ? {
                maxP95RegressionMs: parseNonNegativeNumber(
                  opts.maxP95RegressionMs,
                  '--max-p95-regression-ms',
                ),
              }
            : {}),
        });

        let rendered: string;
        switch (opts.format) {
          case 'terminal':
            rendered = formatComparisonTerminalReport(comparison);
            break;
          case 'json':
            rendered = formatComparisonJsonReport(comparison);
            break;
          case 'markdown':
            rendered = formatComparisonMarkdownReport(comparison);
            break;
          default:
            throw new CliUsageError(`Unsupported --format "${opts.format}".`);
        }

        if (opts.out) {
          writeOutputFile(opts.out, rendered);
        }
        io.stdout(rendered);

        if (!comparison.qualityGate.passed) {
          exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
        }
      },
    );

  try {
    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.exitCode === 0) {
        return EXIT_CODES.SUCCESS;
      }
      return EXIT_CODES.INVALID_ARGUMENTS;
    }

    if (err instanceof CliUsageError) {
      io.stderr(`Error: ${sanitizeText(err.message)}\n`);
      return EXIT_CODES.INVALID_ARGUMENTS;
    }
    if (err instanceof InputFileError) {
      io.stderr(`Input Error: ${sanitizeText(err.message)}\n`);
      return EXIT_CODES.INPUT_ERROR;
    }
    if (err instanceof OutputFileError) {
      io.stderr(`Output Error: ${sanitizeText(err.message)}\n`);
      return EXIT_CODES.OUTPUT_ERROR;
    }
    if (err instanceof RaceGuardError) {
      io.stderr(`Error: ${sanitizeText(err.message)}\n`);
      return err.exitCode;
    }

    const msg = err instanceof Error ? err.message : 'Unknown error';
    io.stderr(`Internal Error: ${sanitizeText(msg)}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
