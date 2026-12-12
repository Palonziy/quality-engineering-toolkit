import { Command, CommanderError } from 'commander';
import { buildDisplayUrl, resolveAllActorAuthMaterial } from '../auth/auth-provider.js';
import { loadPolicyFile, type LoadedPolicyResult } from '../config/policy-loader.js';
import { AllowedEnvironmentSchema } from '../config/policy-schema.js';
import { AuthzError, CliUsageError } from '../domain/errors.js';
import {
  TOOL_VERSION,
  type AuthzPolicyDocument,
  type QualityGateConfig,
  type ResolvedTestCase,
} from '../domain/types.js';
import { validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import { buildAuthorizationMatrix, type MatrixBuildResult } from '../matrix/matrix-builder.js';
import { computeOpenApiCoverage } from '../openapi/coverage.js';
import { loadOpenApiFile } from '../openapi/openapi-loader.js';
import { generateStarterPolicyYaml } from '../openapi/policy-generator.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderHtmlReport } from '../reporters/html-reporter.js';
import { renderJsonReport } from '../reporters/json-reporter.js';
import { renderMarkdownReport, renderPlanMarkdown } from '../reporters/markdown-reporter.js';
import { renderPlanTerminal, renderTerminalReport } from '../reporters/terminal-reporter.js';
import { destroyHttpAgents, resolveTlsFilePaths } from '../runner/http-client.js';
import { executeAuthorizationSuite } from '../runner/http-executor.js';
import { buildAuthzReport } from '../runner/report-builder.js';
import { sanitizeText, stripUrlCredentials } from '../security/redaction.js';
import {
  assertTargetSafetyPreFlight,
  collectSafetyWarnings,
  looksLikeProductionHostname,
} from '../security/safety-guards.js';
import { loadCliConfig } from './config-loader.js';
import { EXIT_CODES } from './exit-codes.js';

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'html';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isStdoutTty: boolean;
  noColorEnv: boolean;
}

interface RawOptions {
  policy?: string;
  openapi?: string;
  config?: string;
  format?: string;
  output?: string;
  overwrite?: boolean;
  allowMutations?: boolean;
  failOnRegression?: boolean;
  failOnUncoveredOperations?: boolean;
  failOnError?: boolean;
  allowUnmatchedRules?: boolean;
  maxRequests?: string;
  concurrency?: string;
  rateLimitRps?: string;
  timeoutMs?: string;
  maxDisplay?: string;
  redact?: boolean;
  color?: boolean;
  quiet?: boolean;
}

function isCliSource(cmd: Command, optName: string): boolean {
  return cmd.getOptionValueSource(optName) === 'cli';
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

function parseIntBound(raw: string, flagName: string, min: number, max: number): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new CliUsageError(`Invalid value "${raw}" for ${flagName}: expected an integer.`);
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function parseFloatBound(raw: string, flagName: string, min: number, max: number): number {
  const num = Number(raw.trim());
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function applySafetyCliOverrides(
  policy: AuthzPolicyDocument,
  rawOpts: RawOptions,
): AuthzPolicyDocument {
  const safety = { ...policy.safety };
  if (rawOpts.maxRequests !== undefined) {
    safety.maxRequests = parseIntBound(rawOpts.maxRequests, '--max-requests', 1, 20000);
  }
  if (rawOpts.concurrency !== undefined) {
    safety.concurrency = parseIntBound(rawOpts.concurrency, '--concurrency', 1, 16);
  }
  if (rawOpts.rateLimitRps !== undefined) {
    safety.rateLimitRps = parseFloatBound(rawOpts.rateLimitRps, '--rate-limit-rps', 0.5, 500);
  }
  if (rawOpts.timeoutMs !== undefined) {
    safety.timeoutMs = parseIntBound(rawOpts.timeoutMs, '--timeout-ms', 500, 60000);
  }
  return { ...policy, safety };
}

/**
 * Fails closed when the policy would test nothing: a matrix with zero cases can never be a
 * passing authorization regression run, and a rule that matches no actor silently tests nothing.
 */
function assertMatrixIsMeaningful(
  matrix: MatrixBuildResult,
  allowUnmatchedRules: boolean,
  commandName: string,
): void {
  if (matrix.cases.length === 0) {
    const detail = matrix.unmatchedRules
      .map((rule) => `"${rule.policyId}": ${rule.reason}`)
      .join('; ');
    throw new CliUsageError(
      `The policy expands to 0 test cases, so "${commandName}" would verify nothing.${detail ? ` Unmatched rule(s): ${detail}.` : ' Add at least one rule under "policies".'}`,
    );
  }
  if (matrix.unmatchedRules.length > 0 && !allowUnmatchedRules) {
    const detail = matrix.unmatchedRules
      .map((rule) => `"${rule.policyId}": ${rule.reason}`)
      .join('; ');
    throw new CliUsageError(
      `${String(matrix.unmatchedRules.length)} policy rule(s) match no actor and would silently test nothing: ${detail}. Fix the rule(s), or pass --allow-unmatched-rules (config: "allowUnmatchedRules": true) to continue with a warning.`,
    );
  }
}

/** Plan view of a case: placeholder (${VAR}) forms instead of resolved environment values. */
function toPlanDisplayCase(tc: ResolvedTestCase): Record<string, unknown> {
  const { templateQueryParams, templateHeaders, templateBody, ...rest } = tc;
  return {
    ...rest,
    fullUrl: buildDisplayUrl(tc),
    queryParams: templateQueryParams ?? tc.queryParams,
    extraHeaders: templateHeaders ?? tc.extraHeaders,
    ...(tc.requestBody !== undefined
      ? { requestBody: templateBody !== undefined ? templateBody : tc.requestBody }
      : {}),
  };
}

function collectProtectedInputPaths(
  loadedPolicy: LoadedPolicyResult,
  loadedOpenApi: { resolvedPath: string; referencedPaths: string[] } | undefined,
  configPath: string | null,
): Array<string | null | undefined> {
  return [
    loadedPolicy.resolvedPath,
    ...loadedPolicy.includedPaths,
    loadedOpenApi?.resolvedPath,
    ...(loadedOpenApi?.referencedPaths ?? []),
    configPath,
    ...resolveTlsFilePaths(loadedPolicy.policy.safety.tls),
  ];
}

function writeFormatted(
  rendered: string,
  options: { output?: string; overwrite: boolean; quiet: boolean },
  protectedInputs: Array<string | null | undefined>,
  io: CliIo,
): void {
  if (options.output !== undefined) {
    const written = writeOutputFile(options.output, rendered, {
      protectedInputPaths: protectedInputs,
      overwrite: options.overwrite,
    });
    if (!options.quiet) {
      io.stderr(`Report written to ${written}\n`);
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
    .name('authz-check')
    .description(
      'Configuration-driven CLI and CI gate for deterministic API authorization regression testing (BOLA, BFLA, tenant isolation).',
    )
    .version(TOOL_VERSION, '-v, --version', 'Display tool version')
    .showHelpAfterError('(Run "authz-check --help" for usage information)')
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
    })
    .exitOverride();

  function addCommonOptions(cmd: Command): Command {
    return cmd
      .option('-p, --policy <path>', 'Path to authorization policy YAML/JSON file')
      .option(
        '--openapi <path>',
        'Optional path to OpenAPI 3.0/3.1 (or Swagger 2.0) YAML/JSON specification',
      )
      .option('-c, --config <path>', 'Optional path to .authzcheckrc.json')
      .option(
        '--no-redact',
        'Disable heuristic redaction of response snippets (credentials configured for the run are always masked)',
      )
      .option(
        '--allow-unmatched-rules',
        'Continue (with a warning) when a policy rule matches no actor instead of failing',
        false,
      )
      .option('--no-color', 'Disable ANSI colors in terminal output')
      .option('-q, --quiet', 'Suppress banners and footer summaries', false);
  }

  function resolveBaseInputs(cmd: Command, rawOpts: RawOptions) {
    const { config, configPath } = loadCliConfig(rawOpts.config);
    const policyPath = rawOpts.policy ?? config.policy ?? 'authz-policy.yaml';
    const openApiPath = rawOpts.openapi ?? config.openapi;
    const format = isCliSource(cmd, 'format')
      ? parseFormat(rawOpts.format ?? 'terminal')
      : (config.format ?? 'terminal');
    const maxDisplay = isCliSource(cmd, 'maxDisplay')
      ? parseIntBound(
          rawOpts.maxDisplay ?? String(DEFAULT_MAX_DISPLAY),
          '--max-display',
          0,
          1_000_000,
        )
      : (config.maxDisplay ?? DEFAULT_MAX_DISPLAY);
    const redact = isCliSource(cmd, 'redact') ? rawOpts.redact !== false : (config.redact ?? true);
    const color = isCliSource(cmd, 'color') ? rawOpts.color !== false : (config.color ?? true);
    const quiet = isCliSource(cmd, 'quiet') ? Boolean(rawOpts.quiet) : (config.quiet ?? false);
    const allowUnmatchedRules = isCliSource(cmd, 'allowUnmatchedRules')
      ? Boolean(rawOpts.allowUnmatchedRules)
      : (config.allowUnmatchedRules ?? false);

    return {
      config,
      configPath,
      policyPath,
      openApiPath,
      format,
      maxDisplay,
      redact,
      color,
      quiet,
      allowUnmatchedRules,
    };
  }

  const validateCmd = addCommonOptions(
    program
      .command('validate')
      .description('Validate policy YAML/JSON, env vars, safety rules, and OpenAPI mapping offline')
      .option(
        '--fail-on-uncovered-operations',
        'Exit 2 if OpenAPI operations lack authorization policy coverage',
        false,
      )
      .option(
        '--no-fail-on-uncovered-operations',
        'Do not fail on uncovered OpenAPI operations (overrides the config file)',
      ),
  ).action(async (rawOpts: RawOptions) => {
    const base = resolveBaseInputs(validateCmd, rawOpts);
    const loadedPolicy = loadPolicyFile(base.policyPath);
    const loadedOpenApi = base.openApiPath ? await loadOpenApiFile(base.openApiPath) : undefined;
    const matrix = buildAuthorizationMatrix(loadedPolicy.policy, loadedOpenApi?.index);

    if (!base.quiet) {
      for (const w of [...matrix.warnings, ...collectSafetyWarnings(loadedPolicy.policy)]) {
        io.stderr(`Warning: ${sanitizeText(w)}\n`);
      }
    }
    assertMatrixIsMeaningful(matrix, base.allowUnmatchedRules, 'validate');

    assertTargetSafetyPreFlight(loadedPolicy.policy, matrix.cases, {
      allowMutations: loadedPolicy.policy.safety.allowMutations,
      cliFlagAvailable: false,
    });

    const coverage = loadedOpenApi
      ? computeOpenApiCoverage(loadedOpenApi.index, matrix.cases)
      : null;
    const failUncovered = isCliSource(validateCmd, 'failOnUncoveredOperations')
      ? Boolean(rawOpts.failOnUncoveredOperations)
      : (base.config.failOnUncoveredOperations ?? false);

    if (!base.quiet) {
      io.stdout(
        `Policy valid: ${String(matrix.cases.length)} matrix case(s) across target ${sanitizeText(stripUrlCredentials(loadedPolicy.policy.target.baseUrl))} (${loadedPolicy.policy.target.environment}).\n`,
      );
      if (coverage) {
        io.stdout(
          `OpenAPI coverage: ${String(coverage.coveredOperations)}/${String(coverage.totalOperations)} operations (${coverage.coveragePercent.toFixed(2)}%).\n`,
        );
      }
    }

    if (failUncovered && coverage && coverage.uncoveredOperations.length > 0) {
      io.stderr(
        `Quality gate failed [failOnUncoveredOperations]: ${String(coverage.uncoveredOperations.length)} OpenAPI operation(s) lack policy coverage.\n`,
      );
      commandExitCode = EXIT_CODES.QUALITY_GATE_FAILED;
      return;
    }

    commandExitCode = EXIT_CODES.SUCCESS;
  });

  const planCmd = addCommonOptions(
    program
      .command('plan')
      .description('Expand and display the resolved Actor-Resource-Action matrix offline')
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown', 'terminal')
      .option('-o, --output <path>', 'Write output to file')
      .option('--overwrite', 'Allow replacing existing output file', false)
      .option(
        '--max-display <n>',
        'Max rows in terminal/markdown output',
        String(DEFAULT_MAX_DISPLAY),
      ),
  ).action(async (rawOpts: RawOptions) => {
    const base = resolveBaseInputs(planCmd, rawOpts);
    if (base.format === 'html') {
      throw new CliUsageError('plan command supports terminal, json, or markdown formats.');
    }
    const loadedPolicy = loadPolicyFile(base.policyPath);
    const loadedOpenApi = base.openApiPath ? await loadOpenApiFile(base.openApiPath) : undefined;
    const matrix = buildAuthorizationMatrix(loadedPolicy.policy, loadedOpenApi?.index);

    const protectedPaths = collectProtectedInputPaths(loadedPolicy, loadedOpenApi, base.configPath);
    if (rawOpts.output !== undefined) {
      validateOutputPath(rawOpts.output, {
        protectedInputPaths: protectedPaths,
        overwrite: Boolean(rawOpts.overwrite),
      });
    }

    let rendered: string;
    if (base.format === 'json') {
      // Resolved environment values (query/header/body parameters) are never written to a plan.
      rendered = `${JSON.stringify({ plannedCases: matrix.cases.map(toPlanDisplayCase), warnings: matrix.warnings }, null, 2)}\n`;
    } else if (base.format === 'markdown') {
      rendered = renderPlanMarkdown(matrix.cases, matrix.warnings);
    } else {
      const useColor =
        rawOpts.output === undefined && base.color && io.isStdoutTty && !io.noColorEnv;
      rendered = renderPlanTerminal(matrix.cases, matrix.warnings, {
        useColor,
        quiet: base.quiet,
        maxDisplay: base.maxDisplay,
      });
    }

    writeFormatted(
      rendered,
      {
        ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
        overwrite: Boolean(rawOpts.overwrite),
        quiet: base.quiet,
      },
      protectedPaths,
      io,
    );
    commandExitCode = EXIT_CODES.SUCCESS;
  });

  const runCmd = addCommonOptions(
    program
      .command('run')
      .description('Execute authorized authorization regression tests and evaluate CI gates')
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown, html', 'terminal')
      .option('-o, --output <path>', 'Write formatted report to file')
      .option('--overwrite', 'Allow overwriting existing output file', false)
      .option(
        '--allow-mutations',
        'Required together with safety.allowMutations=true to execute POST/PUT/PATCH/DELETE',
        false,
      )
      .option('--fail-on-regression', 'Fail with exit code 2 on any policy assertion failure', true)
      .option('--no-fail-on-regression', 'Exit 0 even when policy assertion failures occur')
      .option(
        '--fail-on-uncovered-operations',
        'Fail with exit code 2 if OpenAPI operations lack policy coverage',
        false,
      )
      .option(
        '--no-fail-on-uncovered-operations',
        'Do not fail on uncovered OpenAPI operations (overrides the config file)',
      )
      .option('--fail-on-error', 'Fail with exit code 2 on network/timeout/safety errors', true)
      .option('--no-fail-on-error', 'Ignore runtime/network errors in exit code')
      .option('--max-requests <n>', 'Override safety.maxRequests (1-20000)')
      .option('--concurrency <n>', 'Override safety.concurrency (1-16)')
      .option('--rate-limit-rps <n>', 'Override safety.rateLimitRps (0.5-500)')
      .option('--timeout-ms <ms>', 'Override safety.timeoutMs (500-60000)')
      .option(
        '--max-display <n>',
        'Max rows in terminal/markdown/html tables',
        String(DEFAULT_MAX_DISPLAY),
      ),
  ).action(async (rawOpts: RawOptions) => {
    const startTimeMs = Date.now();
    const base = resolveBaseInputs(runCmd, rawOpts);
    const loadedPolicy = loadPolicyFile(base.policyPath);
    const effectivePolicy = applySafetyCliOverrides(loadedPolicy.policy, rawOpts);
    const loadedOpenApi = base.openApiPath ? await loadOpenApiFile(base.openApiPath) : undefined;
    const matrix = buildAuthorizationMatrix(effectivePolicy, loadedOpenApi?.index);

    const protectedPaths = collectProtectedInputPaths(loadedPolicy, loadedOpenApi, base.configPath);
    if (rawOpts.output !== undefined) {
      validateOutputPath(rawOpts.output, {
        protectedInputPaths: protectedPaths,
        overwrite: Boolean(rawOpts.overwrite),
      });
    }

    const emitWarnings = (list: readonly string[]): void => {
      if (base.quiet) return;
      for (const w of list) {
        io.stderr(`Warning: ${sanitizeText(w)}\n`);
      }
    };

    try {
      assertMatrixIsMeaningful(matrix, base.allowUnmatchedRules, 'run');
    } catch (err) {
      emitWarnings(matrix.warnings);
      throw err;
    }

    const mutationsEnabled =
      effectivePolicy.safety.allowMutations && Boolean(rawOpts.allowMutations);
    assertTargetSafetyPreFlight(effectivePolicy, matrix.cases, {
      allowMutations: Boolean(rawOpts.allowMutations),
    });

    const safetyWarnings = collectSafetyWarnings(effectivePolicy);
    const runtimeWarnings: string[] = [];
    let results;
    try {
      const secretsMap = await resolveAllActorAuthMaterial(effectivePolicy.actors, effectivePolicy);
      results = await executeAuthorizationSuite(matrix.cases, secretsMap, effectivePolicy, {
        redact: base.redact,
        extraSecretValues: loadedPolicy.sensitiveValues,
        onWarning: (message) => runtimeWarnings.push(message),
        ...(loadedOpenApi?.index ? { openApiIndex: loadedOpenApi.index } : {}),
      });
    } catch (err) {
      // The run is aborted without a report; make sure nothing that was noticed gets lost.
      emitWarnings([...safetyWarnings, ...runtimeWarnings]);
      throw err;
    } finally {
      destroyHttpAgents();
    }

    const qualityGate: QualityGateConfig = {
      failOnRegression: isCliSource(runCmd, 'failOnRegression')
        ? Boolean(rawOpts.failOnRegression)
        : (base.config.failOnRegression ?? true),
      failOnUncoveredOperations: isCliSource(runCmd, 'failOnUncoveredOperations')
        ? Boolean(rawOpts.failOnUncoveredOperations)
        : (base.config.failOnUncoveredOperations ?? false),
      failOnError: isCliSource(runCmd, 'failOnError')
        ? Boolean(rawOpts.failOnError)
        : (base.config.failOnError ?? true),
    };

    const report = buildAuthzReport({
      policy: effectivePolicy,
      plannedCases: matrix.cases,
      results,
      warnings: [...matrix.warnings, ...safetyWarnings, ...runtimeWarnings],
      durationMs: Date.now() - startTimeMs,
      ...(loadedOpenApi ? { openApiIndex: loadedOpenApi.index } : {}),
      mutationsEnabled,
      qualityGate,
    });

    let rendered: string;
    switch (base.format) {
      case 'json':
        rendered = renderJsonReport(report);
        break;
      case 'markdown':
        rendered = renderMarkdownReport(report, { maxDisplay: base.maxDisplay });
        break;
      case 'html':
        rendered = renderHtmlReport(report, { maxDisplay: base.maxDisplay });
        break;
      case 'terminal': {
        const useColor =
          rawOpts.output === undefined && base.color && io.isStdoutTty && !io.noColorEnv;
        rendered = renderTerminalReport(report, {
          useColor,
          quiet: base.quiet,
          maxDisplay: base.maxDisplay,
        });
        break;
      }
    }

    writeFormatted(
      rendered,
      {
        ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
        overwrite: Boolean(rawOpts.overwrite),
        quiet: base.quiet,
      },
      protectedPaths,
      io,
    );

    if (report.qualityGate.configured && !report.qualityGate.passed) {
      if (rawOpts.output !== undefined) {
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

  program
    .command('init')
    .description(
      'Generate a starter authz-policy.yaml (optionally scaffolded from OpenAPI 3.x / Swagger 2.0)',
    )
    .option(
      '--openapi <path>',
      'Optional path to OpenAPI 3.0/3.1 (or Swagger 2.0) YAML/JSON specification',
    )
    .option('-o, --output <path>', 'Output policy file path', 'authz-policy.yaml')
    .option('--overwrite', 'Allow overwriting an existing policy file', false)
    .option('--base-url <url>', 'Target baseUrl placeholder or URL', '${API_BASE_URL}')
    .option(
      '--environment <env>',
      'Target environment (local/dev/development/test/ci/staging/sandbox)',
      'local',
    )
    .action(
      async (opts: {
        openapi?: string;
        output?: string;
        overwrite?: boolean;
        baseUrl?: string;
        environment?: string;
      }) => {
        if (opts.environment !== undefined) {
          const envCheck = AllowedEnvironmentSchema.safeParse(opts.environment);
          if (!envCheck.success) {
            throw new CliUsageError(
              `Invalid --environment "${sanitizeText(opts.environment)}". Supported: ${AllowedEnvironmentSchema.options.join(', ')} (production targets are refused by design).`,
            );
          }
        }
        if (opts.baseUrl !== undefined && !/\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(opts.baseUrl)) {
          let parsedBase: URL;
          try {
            parsedBase = new URL(opts.baseUrl);
          } catch {
            throw new CliUsageError(
              'Invalid --base-url: expected an http(s) URL or a ${PLACEHOLDER} such as ${API_BASE_URL}.',
            );
          }
          if (parsedBase.protocol !== 'http:' && parsedBase.protocol !== 'https:') {
            throw new CliUsageError(
              'Invalid --base-url: only http: and https: URLs are supported.',
            );
          }
          if (parsedBase.username !== '' || parsedBase.password !== '') {
            throw new CliUsageError(
              'Invalid --base-url: the URL must not embed credentials (user:password@host).',
            );
          }
          if (looksLikeProductionHostname(parsedBase.hostname)) {
            throw new CliUsageError(
              `Safety refusal: --base-url hostname "${parsedBase.hostname}" matches production naming pattern.`,
            );
          }
        }
        const loadedOpenApi = opts.openapi ? await loadOpenApiFile(opts.openapi) : undefined;
        const yamlContent = generateStarterPolicyYaml(loadedOpenApi?.index, {
          ...(opts.baseUrl !== undefined ? { baseUrl: opts.baseUrl } : {}),
          ...(opts.environment !== undefined ? { environment: opts.environment } : {}),
        });
        const outputPath = opts.output ?? 'authz-policy.yaml';
        const written = writeOutputFile(outputPath, yamlContent, {
          protectedInputPaths: [
            loadedOpenApi?.resolvedPath,
            ...(loadedOpenApi?.referencedPaths ?? []),
          ],
          overwrite: Boolean(opts.overwrite),
        });
        io.stdout(`Generated starter authorization policy at ${written}\n`);
        commandExitCode = EXIT_CODES.SUCCESS;
      },
    );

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

    if (err instanceof AuthzError) {
      io.stderr(`Error: ${sanitizeText(err.message)}\n`);
      return err.exitCode;
    }

    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Unexpected error: ${sanitizeText(message)}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
