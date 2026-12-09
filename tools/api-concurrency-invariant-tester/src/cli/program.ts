import fs from 'node:fs/promises';
import { Command, CommanderError } from 'commander';
import YAML from 'yaml';
import { z } from 'zod';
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
import { maskSecretValues, sanitizeText } from '../security/redaction.js';
import { assertPolicySafetyPreFlight, isLoopbackAddress } from '../security/safety-guards.js';
import { loadCliDefaults } from './config-loader.js';
import { EXIT_CODES, type ExitCode } from './exit-codes.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env?: Record<string, string | undefined>;
}

const RaceReportComparableSchema = z.object({
  schemaVersion: z.string().min(1),
  target: z.object({
    baseUrl: z.string(),
    environment: z.enum(['local', 'dev', 'development', 'test', 'ci', 'staging', 'sandbox']),
  }),
  scenario: z.object({
    id: z.string().min(1),
    executedTrials: z.number().int().min(0),
  }),
  correctness: z.object({
    totalOperations: z.number().int().min(0),
    serverErrors: z.number().int().min(0),
    invariantViolations: z.number().int().min(0),
  }),
  timing: z.object({
    operationLatencyMs: z.object({
      p95: z.number().nullable(),
    }),
  }),
});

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

function renderRaceOutput(report: RaceReport, format: string): string {
  switch (format) {
    case 'terminal':
      return formatRaceTerminalReport(report);
    case 'json':
      return formatRaceJsonReport(report);
    case 'markdown':
      return formatRaceMarkdownReport(report);
    case 'html':
      return formatRaceHtmlReport(report);
    case 'github':
      return formatRaceGitHubAnnotations(report) + formatRaceTerminalReport(report);
    default:
      throw new CliUsageError(`Unsupported --format "${format}".`);
  }
}

function deliverOutput(params: {
  rendered: string;
  outPath?: string | undefined;
  overwrite: boolean;
  protectedInputPaths?: string[];
  io: CliIo;
}): void {
  const { rendered, outPath, overwrite, protectedInputPaths, io } = params;
  if (outPath) {
    const written = writeOutputFile(outPath, rendered, {
      overwrite,
      ...(protectedInputPaths ? { protectedInputPaths } : {}),
    });
    io.stdout(`Wrote report to ${written}\n`);
  } else {
    io.stdout(rendered);
  }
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
      setup: [
        {
          name: 'reset-fixture',
          method: 'POST',
          path: '/api/reset',
          expectedStatus: [200],
        },
      ],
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
        collected.add(resolveContainedFilePath(match, process.cwd(), 'suite policy'));
      }
    } else {
      collected.add(resolveContainedFilePath(pattern, process.cwd(), 'suite policy'));
    }
  }
  return Array.from(collected).sort();
}

export async function runCli(argv: string[], io: CliIo = defaultIo()): Promise<ExitCode> {
  let exitCode: ExitCode = EXIT_CODES.SUCCESS;
  const trackedSecrets: string[] = [];

  try {
    const defaults = await loadCliDefaults();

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
        (opts: {
          out: string;
          fromOpenapi?: string;
          baseUrl: string;
          environment: AllowedEnvironment;
          force: boolean;
        }) => {
          const outPath = validateOutputPath(opts.out, { overwrite: opts.force });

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

          writeOutputFile(outPath, yamlContent, { overwrite: opts.force });
          io.stdout(`Created starter policy at ${outPath}\n`);
        },
      );

    program
      .command('validate')
      .description('Validate a raceguard policy file and safety rules without sending HTTP traffic')
      .argument('<config>', 'Path to YAML/JSON raceguard policy')
      .action((configPath: string) => {
        const loaded = loadRacePolicyFile(configPath, io.env);
        for (const s of loaded.secretValues) trackedSecrets.push(s);
        const { policy } = loaded;
        assertPolicySafetyPreFlight(policy, { allowWrites: true });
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
      .option('--overwrite', 'Allow overwriting existing output report file', false)
      .action(
        async (opts: {
          config: string;
          allowWrites: boolean;
          workers?: string;
          trials?: string;
          releaseMode?: string;
          format: string;
          out?: string;
          overwrite: boolean;
        }) => {
          const loaded = loadRacePolicyFile(opts.config, io.env);
          for (const s of loaded.secretValues) trackedSecrets.push(s);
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

          if (opts.out) {
            validateOutputPath(opts.out, {
              overwrite: opts.overwrite,
              protectedInputPaths: loaded.protectedPaths,
            });
          }

          const report = await executeRaceSuite(policy, {
            allowWrites: opts.allowWrites,
            policyBaseDir: loaded.policyBaseDir,
            initialSecretValues: loaded.secretValues,
            ...(io.env ? { env: io.env } : {}),
          });

          const rendered = renderRaceOutput(report, opts.format);
          deliverOutput({
            rendered,
            outPath: opts.out,
            overwrite: opts.overwrite,
            protectedInputPaths: loaded.protectedPaths,
            io,
          });

          if (!report.qualityGate.passed) {
            exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
          }
        },
      );

    program
      .command('quick')
      .description(
        'Run an ad-hoc concurrency check against an endpoint without writing a YAML file',
      )
      .argument('<url>', 'Target URL (e.g. http://127.0.0.1:3000/api/orders)')
      .option('-m, --method <verb>', 'HTTP verb', 'POST')
      .option('--workers <n>', 'Concurrent workers', '10')
      .option('--trials <n>', 'Repeated trials', '3')
      .option('--max-success <n>', 'Maximum accepted operations per trial', '1')
      .option('--release-mode <mode>', 'Release mode', defaults.releaseMode ?? 'barrier')
      .option('--expected-status <csv>', 'Expected success statuses', '200,201')
      .option('--conflict-status <csv>', 'Expected conflict statuses', '409,422,429')
      .option('--body <json>', 'JSON request body string')
      .option('--header <k:v...>', 'Additional non-sensitive request headers')
      .option('--auth-bearer-env <envVar>', 'Environment variable holding a Bearer token')
      .option('--auth-header <name=ENV_VAR...>', 'Sensitive header backed by environment variable')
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
      .option('--overwrite', 'Allow overwriting existing output report file', false)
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
            authBearerEnv?: string;
            authHeader?: string[];
            allowWrites: boolean;
            allowPrivate: boolean;
            allowInsecureHttp: boolean;
            environment: AllowedEnvironment;
            format: string;
            out?: string;
            overwrite: boolean;
          },
        ) => {
          let parsedUrl: URL;
          try {
            parsedUrl = new URL(targetUrl);
          } catch {
            throw new CliUsageError(`Invalid target URL "${targetUrl}".`);
          }

          if (opts.out) {
            validateOutputPath(opts.out, { overwrite: opts.overwrite });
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

          const authConfig: Record<string, unknown> = {};
          let operationAuth: string | undefined;
          if (opts.authBearerEnv) {
            authConfig['cliAuth'] = { type: 'bearer', tokenEnv: opts.authBearerEnv };
            operationAuth = 'cliAuth';
          } else if (opts.authHeader && opts.authHeader.length > 0) {
            const headersEnv: Record<string, string> = {};
            for (const spec of opts.authHeader) {
              const eqIdx = spec.indexOf('=');
              if (eqIdx <= 0 || eqIdx === spec.length - 1) {
                throw new CliUsageError(
                  `Invalid --auth-header "${spec}". Expected "Header-Name=ENV_VAR".`,
                );
              }
              headersEnv[spec.slice(0, eqIdx).trim()] = spec.slice(eqIdx + 1).trim();
            }
            authConfig['cliAuth'] = { type: 'customHeaders', headersEnv };
            operationAuth = 'cliAuth';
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
          const isLoopback = isLoopbackAddress(parsedUrl.hostname);

          const rawPolicy = {
            version: 1,
            target: {
              baseUrl: parsedUrl.origin,
              environment: opts.environment,
            },
            safety: {
              allowedHosts: [parsedUrl.hostname],
              allowPrivateNetworkHosts: opts.allowPrivate || isLoopback,
              allowHttpInsecure:
                opts.allowInsecureHttp || (isLoopback && parsedUrl.protocol === 'http:'),
              followRedirects: 'never',
              maxWorkers: Math.max(20, workers),
              maxTotalRequests: Math.max(250, workers * trials + 10),
            },
            ...(Object.keys(authConfig).length > 0 ? { auth: authConfig } : {}),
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
                ...(operationAuth ? { auth: operationAuth } : {}),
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
          for (const s of loaded.secretValues) trackedSecrets.push(s);

          const report = await executeRaceSuite(loaded.policy, {
            allowWrites: opts.allowWrites,
            policyBaseDir: loaded.policyBaseDir,
            initialSecretValues: loaded.secretValues,
            ...(io.env ? { env: io.env } : {}),
          });

          const rendered = renderRaceOutput(report, opts.format);
          deliverOutput({
            rendered,
            outPath: opts.out,
            overwrite: opts.overwrite,
            io,
          });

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
      .option('--overwrite', 'Allow overwriting existing output report file', false)
      .action(
        async (
          patterns: string[],
          opts: { allowWrites: boolean; format: string; out?: string; overwrite: boolean },
        ) => {
          const paths = await resolveSuitePaths(patterns);
          if (paths.length === 0) {
            throw new InputFileError('No policy files matched the provided suite pattern(s).');
          }

          if (opts.out) {
            validateOutputPath(opts.out, {
              overwrite: opts.overwrite,
              protectedInputPaths: paths,
            });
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

          deliverOutput({
            rendered,
            outPath: opts.out,
            overwrite: opts.overwrite,
            protectedInputPaths: paths,
            io,
          });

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
      .option('--overwrite', 'Allow overwriting existing output report file', false)
      .action(
        (opts: {
          baseline: string;
          current: string;
          maxViolationIncrease: string;
          maxServerErrorIncrease: string;
          maxP95RegressionMs?: string;
          format: string;
          out?: string;
          overwrite: boolean;
        }) => {
          const baseLoaded = readBoundedTextFile(
            opts.baseline,
            'baseline report',
            DEFAULT_BASELINE_MAX_BYTES,
          );
          const currLoaded = readBoundedTextFile(
            opts.current,
            'current report',
            DEFAULT_BASELINE_MAX_BYTES,
          );

          if (opts.out) {
            validateOutputPath(opts.out, {
              overwrite: opts.overwrite,
              protectedInputPaths: [baseLoaded.resolvedPath, currLoaded.resolvedPath],
            });
          }

          let rawBase: unknown;
          let rawCurr: unknown;
          try {
            rawBase = JSON.parse(baseLoaded.content);
            rawCurr = JSON.parse(currLoaded.content);
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Invalid JSON';
            throw new InputFileError(`Failed to parse report JSON: ${msg}`);
          }

          const baseValidated = RaceReportComparableSchema.safeParse(rawBase);
          if (!baseValidated.success) {
            throw new InputFileError(
              `Invalid baseline RaceReport schema (${baseValidated.error.issues[0]?.path.join('.') || 'root'}: ${baseValidated.error.issues[0]?.message ?? 'invalid'}).`,
            );
          }
          const currValidated = RaceReportComparableSchema.safeParse(rawCurr);
          if (!currValidated.success) {
            throw new InputFileError(
              `Invalid current RaceReport schema (${currValidated.error.issues[0]?.path.join('.') || 'root'}: ${currValidated.error.issues[0]?.message ?? 'invalid'}).`,
            );
          }

          const comparison = compareRaceReports({
            baseline: rawBase as RaceReport,
            current: rawCurr as RaceReport,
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

          deliverOutput({
            rendered,
            outPath: opts.out,
            overwrite: opts.overwrite,
            protectedInputPaths: [baseLoaded.resolvedPath, currLoaded.resolvedPath],
            io,
          });

          if (!comparison.qualityGate.passed) {
            exitCode = EXIT_CODES.QUALITY_GATE_FAILED;
          }
        },
      );

    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.exitCode === 0) {
        return EXIT_CODES.SUCCESS;
      }
      return EXIT_CODES.INVALID_ARGUMENTS;
    }

    const maskErr = (text: string): string => maskSecretValues(sanitizeText(text), trackedSecrets);

    if (err instanceof CliUsageError) {
      io.stderr(`Error: ${maskErr(err.message)}\n`);
      return EXIT_CODES.INVALID_ARGUMENTS;
    }
    if (err instanceof InputFileError) {
      io.stderr(`Input Error: ${maskErr(err.message)}\n`);
      return EXIT_CODES.INPUT_ERROR;
    }
    if (err instanceof OutputFileError) {
      io.stderr(`Output Error: ${maskErr(err.message)}\n`);
      return EXIT_CODES.OUTPUT_ERROR;
    }
    if (err instanceof RaceGuardError) {
      io.stderr(`Error: ${maskErr(err.message)}\n`);
      return err.exitCode;
    }

    const msg = err instanceof Error ? err.message : 'Unknown error';
    io.stderr(`Internal Error: ${maskErr(msg)}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
