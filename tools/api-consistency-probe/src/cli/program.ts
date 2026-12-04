import { Command, CommanderError } from 'commander';
import yaml from 'yaml';
import { resolveAllAuthMaterial } from '../auth/auth-provider.js';
import {
  compareConsistencyReports,
  loadConsistencyReportFile,
} from '../compare/baseline-comparator.js';
import { generatePolicyYamlFromOpenApi } from '../config/openapi-generator.js';
import { loadConsistencyPolicyFile } from '../config/policy-loader.js';
import { CliUsageError, ProbeError } from '../domain/errors.js';
import {
  TOOL_VERSION,
  type AllowedEnvironment,
  type ConsistencyPolicyDocument,
  type HttpVerb,
  type ProbeAssertionRule,
  type ReadProbeConfig,
} from '../domain/types.js';
import { validateOutputPath, writeOutputFile } from '../input/file-writer.js';
import { buildConsistencyReport } from '../metrics/stats-aggregator.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderConsistencyHtmlReport, renderSuiteHtmlReport } from '../reporters/html-reporter.js';
import {
  renderComparisonJsonReport,
  renderConsistencyJsonReport,
  renderSuiteJsonReport,
} from '../reporters/json-reporter.js';
import {
  renderComparisonMarkdownReport,
  renderConsistencyMarkdownReport,
  renderSuiteMarkdownReport,
} from '../reporters/markdown-reporter.js';
import {
  renderComparisonTerminalReport,
  renderConsistencyTerminalReport,
  renderSuiteTerminalReport,
} from '../reporters/terminal-reporter.js';
import { executeConsistencySuite } from '../runner/sample-executor.js';
import { runConsistencySuiteFiles } from '../runner/suite-runner.js';
import {
  assertPolicySafetyPreFlight,
  estimateWorstCaseRequests,
  isLoopbackAddress,
} from '../security/safety-guards.js';
import { loadCliRcConfig } from './config-loader.js';
import { EXIT_CODES } from './exit-codes.js';

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'html';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isStdoutTty: boolean;
  noColorEnv: boolean;
}

interface RawOptions {
  rc?: string;
  format?: string;
  output?: string;
  overwrite?: boolean;
  allowWrites?: boolean;
  samples?: string;
  forcePercentiles?: boolean;
  maxDisplay?: string;
  redact?: boolean;
  color?: boolean;
  quiet?: boolean;
  maxP50DeltaMs?: string;
  maxP95DeltaMs?: string;
  maxTimeoutRateDelta?: string;
  maxSloBreachDelta?: string;
  minSamples?: string;
  failOnEnvMismatch?: boolean;
}

function isCliSource(cmd: Command, optName: string): boolean {
  return cmd.getOptionValueSource(optName) === 'cli';
}

function parseFormat(raw: string, allowHtml = true): OutputFormat {
  const norm = raw.trim().toLowerCase();
  if (
    norm === 'terminal' ||
    norm === 'json' ||
    norm === 'markdown' ||
    (allowHtml && norm === 'html')
  ) {
    return norm;
  }
  throw new CliUsageError(
    `Invalid format "${raw}". Supported formats: ${allowHtml ? 'terminal, json, markdown, html' : 'terminal, json, markdown'}.`,
  );
}

function parseIntBound(raw: string, flagName: string, min: number, max: number): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new CliUsageError(`Invalid value "${raw}" for ${flagName}: expected integer.`);
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: must be between ${String(min)} and ${String(max)}.`,
    );
  }
  return num;
}

function parseNonNegFloat(raw: string, flagName: string): number {
  const num = Number(raw.trim());
  if (!Number.isFinite(num) || num < 0) {
    throw new CliUsageError(
      `Invalid value "${raw}" for ${flagName}: expected non-negative number.`,
    );
  }
  return num;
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

function generateStarterYaml(baseUrl: string, environment: string): string {
  let allowedHosts: string[] = ['127.0.0.1', 'localhost'];
  try {
    if (/^https?:\/\//i.test(baseUrl.trim())) {
      const parsedHost = new URL(baseUrl.trim()).hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (parsedHost) {
        allowedHosts = [parsedHost];
      }
    }
  } catch {
    // Keep default loopback allowlist when baseUrl is a template placeholder like ${API_BASE_URL}
  }

  const doc = {
    version: 1,
    target: { baseUrl, environment },
    safety: {
      allowedHosts,
      allowHttpInsecure: false,
      followRedirects: 'never',
      maxTotalRequests: 5000,
    },
    auth: {
      default: {
        type: 'bearer',
        tokenEnv: 'API_TOKEN',
      },
    },
    scenario: {
      id: 'order-read-consistency',
      samples: 20,
      write: {
        enabled: false,
        method: 'POST',
        path: '/api/orders',
        body: { clientOrderId: 'ord-${SAMPLE_UUID}', status: 'CREATED' },
        expectedStatus: [201, 202],
        extract: { orderId: '$.id' },
      },
      probes: [
        {
          name: 'order-detail',
          method: 'GET',
          path: '/api/orders/${orderId}',
          consistency: {
            maxStalenessMs: 1000,
            pollIntervalMs: 100,
            requestTimeoutMs: 500,
            overallTimeoutMs: 1500,
            transientStatuses: [404],
          },
          assertions: [{ path: '$.status', equals: 'CREATED' }],
        },
        {
          name: 'order-search',
          method: 'GET',
          path: '/api/orders/search?q=${orderId}',
          consistency: {
            maxStalenessMs: 3000,
            pollIntervalMs: 200,
            requestTimeoutMs: 1000,
            overallTimeoutMs: 3500,
          },
          assertions: [
            {
              path: '$.items',
              containsItem: { fields: { id: '${orderId}' } },
            },
          ],
        },
      ],
    },
    qualityGate: {
      maxTimeoutRatePercent: 2,
      failOnWriteErrors: true,
      failOnMonotonicityRegression: true,
    },
  };
  return `# Generated by consistency-probe init\n${yaml.stringify(doc)}`;
}

export function createCliProgram(io: CliIo): {
  program: Command;
  getExitCode: () => number;
} {
  let commandExitCode: number = EXIT_CODES.SUCCESS;

  const program = new Command();
  program
    .name('consistency-probe')
    .description(
      'Local-first CLI and CI quality gate for measuring API read-after-write consistency, multi-surface convergence latencies, monotonicity regressions, and freshness SLOs.',
    )
    .version(TOOL_VERSION, '-v, --version', 'Display tool version')
    .showHelpAfterError('(Run "consistency-probe --help" for usage information)')
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
    })
    .exitOverride();

  function addCommonOptions(cmd: Command): Command {
    return cmd
      .option('--rc <path>', 'Optional path to .consistencyproberc.json')
      .option('--no-redact', 'Disable conservative secret/token redaction')
      .option('--no-color', 'Disable ANSI colors in terminal output')
      .option('-q, --quiet', 'Suppress banners and summary headers', false);
  }

  function resolveCommon(cmd: Command, rawOpts: RawOptions, allowHtml: boolean) {
    const { config: rc, configPath } = loadCliRcConfig(rawOpts.rc);
    const format = isCliSource(cmd, 'format')
      ? parseFormat(rawOpts.format ?? 'terminal', allowHtml)
      : parseFormat(rc.format ?? 'terminal', allowHtml);
    const maxDisplay = isCliSource(cmd, 'maxDisplay')
      ? parseIntBound(
          rawOpts.maxDisplay ?? String(DEFAULT_MAX_DISPLAY),
          '--max-display',
          0,
          1_000_000,
        )
      : (rc.maxDisplay ?? DEFAULT_MAX_DISPLAY);
    const redact = isCliSource(cmd, 'redact') ? rawOpts.redact !== false : (rc.redact ?? true);
    const color = isCliSource(cmd, 'color') ? rawOpts.color !== false : (rc.color ?? true);
    const quiet = isCliSource(cmd, 'quiet') ? Boolean(rawOpts.quiet) : (rc.quiet ?? false);

    return { rc, rcPath: configPath, format, maxDisplay, redact, color, quiet };
  }

  program
    .command('init')
    .description(
      'Generate a starter consistency.yaml scenario file (or derive from OpenAPI 3.x spec)',
    )
    .option('-o, --output <path>', 'Output YAML file path', 'consistency.yaml')
    .option('--overwrite', 'Allow overwriting an existing config file', false)
    .option('--base-url <url>', 'Target baseUrl placeholder or URL', '${API_BASE_URL}')
    .option('--environment <env>', 'Target environment (local/dev/test/ci/staging)', 'local')
    .option(
      '--from-openapi <spec>',
      'Derive scenario YAML automatically from a local OpenAPI 3.x spec',
    )
    .option('--path-filter <prefix>', 'Optional path filter when generating from --from-openapi')
    .action(
      (opts: {
        output?: string;
        overwrite?: boolean;
        baseUrl?: string;
        environment?: string;
        fromOpenapi?: string;
        pathFilter?: string;
      }) => {
        const content = opts.fromOpenapi
          ? generatePolicyYamlFromOpenApi({
              specPath: opts.fromOpenapi,
              ...(opts.baseUrl && opts.baseUrl !== '${API_BASE_URL}'
                ? { baseUrlOverride: opts.baseUrl }
                : {}),
              ...(opts.environment ? { environment: opts.environment } : {}),
              ...(opts.pathFilter ? { pathFilter: opts.pathFilter } : {}),
            })
          : generateStarterYaml(opts.baseUrl ?? '${API_BASE_URL}', opts.environment ?? 'local');
        const written = writeOutputFile(opts.output ?? 'consistency.yaml', content, {
          protectedInputPaths: opts.fromOpenapi ? [opts.fromOpenapi] : [],
          overwrite: Boolean(opts.overwrite),
        });
        io.stdout(`Generated consistency config at ${written}\n`);
        commandExitCode = EXIT_CODES.SUCCESS;
      },
    );

  const validateCmd = addCommonOptions(
    program
      .command('validate')
      .description(
        'Validate consistency YAML/JSON config, env vars, dependencies, and safety guards offline',
      )
      .argument('[config]', 'Path to consistency.yaml / .json')
      .option('--config <path>', 'Alternative flag path to consistency.yaml / .json'),
  ).action((configArg: string | undefined, rawOpts: RawOptions & { config?: string }) => {
    const common = resolveCommon(validateCmd, rawOpts, false);
    const configPath = configArg ?? rawOpts.config ?? common.rc.config ?? 'consistency.yaml';
    const loaded = loadConsistencyPolicyFile(configPath);
    assertPolicySafetyPreFlight(loaded.policy, {
      allowWrites:
        Boolean(loaded.policy.scenario.write?.enabled) ||
        Boolean(loaded.policy.scenario.cleanup?.enabled) ||
        loaded.policy.scenario.probes.some(
          (p) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(p.method) && !p.readOnly,
        ),
    });

    const worstReqs = estimateWorstCaseRequests(loaded.policy);
    if (!common.quiet) {
      io.stdout(
        `Validation passed: ${loaded.fileName} | scenario="${loaded.policy.scenario.id}" | probes=${String(loaded.policy.scenario.probes.length)} | samples=${String(loaded.policy.scenario.samples)} | worstCaseRequests=${String(worstReqs)}\n`,
      );
    }
    commandExitCode = EXIT_CODES.SUCCESS;
  });

  const runCmd = addCommonOptions(
    program
      .command('run')
      .description('Execute read-after-write consistency probes and enforce freshness SLOs')
      .argument('[config]', 'Path to consistency.yaml / .json')
      .option('--config <path>', 'Alternative flag path to consistency.yaml / .json')
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown, html', 'terminal')
      .option('-o, --output <path>', 'Write report to file')
      .option('--overwrite', 'Allow overwriting an existing output file', false)
      .option(
        '--allow-writes',
        'Required together with scenario.write.enabled=true (or cleanup.enabled=true)',
        false,
      )
      .option('--samples <n>', 'Override scenario.samples (1-500)')
      .option('--force-percentiles', 'Compute P90/P95/P99 even with small sample counts', false)
      .option('--max-display <n>', 'Max observations shown in tables', String(DEFAULT_MAX_DISPLAY)),
  ).action(async (configArg: string | undefined, rawOpts: RawOptions & { config?: string }) => {
    const common = resolveCommon(runCmd, rawOpts, true);
    const configPath = configArg ?? rawOpts.config ?? common.rc.config ?? 'consistency.yaml';
    const loaded = loadConsistencyPolicyFile(configPath);
    const policy = loaded.policy;

    if (rawOpts.samples !== undefined) {
      policy.scenario.samples = parseIntBound(rawOpts.samples, '--samples', 1, 500);
    }

    const protectedPaths = [...loaded.protectedPaths, common.rcPath];
    if (rawOpts.output !== undefined) {
      validateOutputPath(rawOpts.output, {
        protectedInputPaths: protectedPaths,
        overwrite: Boolean(rawOpts.overwrite),
      });
    }

    assertPolicySafetyPreFlight(policy, { allowWrites: Boolean(rawOpts.allowWrites) });

    const abortController = new AbortController();
    const onSigInt = () => {
      if (!abortController.signal.aborted) abortController.abort(new Error('SIGINT'));
    };
    const onSigTerm = () => {
      if (!abortController.signal.aborted) abortController.abort(new Error('SIGTERM'));
    };
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    try {
      const authMap = await resolveAllAuthMaterial(policy);
      const suiteRes = await executeConsistencySuite(policy, authMap, {
        redact: common.redact,
        abortSignal: abortController.signal,
      });

      const writesEnabled = Boolean(
        (policy.scenario.write?.enabled || (policy.scenario.setup?.length ?? 0) > 0) &&
        rawOpts.allowWrites,
      );
      const report = buildConsistencyReport({
        policy,
        samples: suiteRes.samples,
        totalHttpRequests: suiteRes.totalHttpRequests,
        durationMs: suiteRes.durationMs,
        writesEnabled,
        forcePercentiles: Boolean(rawOpts.forcePercentiles),
        redact: common.redact,
        cacheTelemetryByProbe: suiteRes.cacheTelemetryByProbe,
      });

      let rendered: string;
      if (common.format === 'json') {
        rendered = renderConsistencyJsonReport(report);
      } else if (common.format === 'markdown') {
        rendered = renderConsistencyMarkdownReport(report);
      } else if (common.format === 'html') {
        rendered = renderConsistencyHtmlReport(report, { maxDisplay: common.maxDisplay });
      } else {
        const useColor =
          rawOpts.output === undefined && common.color && io.isStdoutTty && !io.noColorEnv;
        rendered = renderConsistencyTerminalReport(report, {
          useColor,
          quiet: common.quiet,
          maxDisplay: common.maxDisplay,
        });
      }

      writeFormatted(
        rendered,
        {
          ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
          overwrite: Boolean(rawOpts.overwrite),
          quiet: common.quiet,
        },
        protectedPaths,
        io,
      );

      if (report.qualityGate.configured && !report.qualityGate.passed) {
        if (rawOpts.output !== undefined) {
          for (const c of report.qualityGate.checks) {
            if (!c.passed) io.stderr(`Quality gate failed [${c.rule}]: ${c.message}\n`);
          }
        }
        commandExitCode = EXIT_CODES.QUALITY_GATE_FAILED;
        return;
      }

      commandExitCode = EXIT_CODES.SUCCESS;
    } finally {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    }
  });

  const compareCmd = addCommonOptions(
    program
      .command('compare')
      .description('Compare baseline.json vs current.json consistency reports across releases')
      .argument('<baseline>', 'Path to baseline JSON report')
      .argument('<current>', 'Path to current JSON report')
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown', 'terminal')
      .option('-o, --output <path>', 'Write comparison report to file')
      .option('--overwrite', 'Allow overwriting an existing output file', false)
      .option('--max-p50-delta-ms <ms>', 'Fail gate if probe P50 degrades more than ms')
      .option('--max-p95-delta-ms <ms>', 'Fail gate if probe P95 degrades more than ms')
      .option('--max-timeout-rate-delta <pct>', 'Fail gate if timeout rate increases more than pct')
      .option(
        '--max-slo-breach-delta <pct>',
        'Fail gate if SLO breach rate increases more than pct',
      )
      .option('--min-samples <n>', 'Warn when sample count is below n')
      .option('--fail-on-env-mismatch', 'Fail gate if environments differ between runs', false)
      .option('--max-display <n>', 'Max rows in output', String(DEFAULT_MAX_DISPLAY)),
  ).action((baselineArg: string, currentArg: string, rawOpts: RawOptions) => {
    const common = resolveCommon(compareCmd, rawOpts, false);
    const baseline = loadConsistencyReportFile(baselineArg);
    const current = loadConsistencyReportFile(currentArg);

    const protectedPaths = [baseline.resolvedPath, current.resolvedPath, common.rcPath];
    if (rawOpts.output !== undefined) {
      validateOutputPath(rawOpts.output, {
        protectedInputPaths: protectedPaths,
        overwrite: Boolean(rawOpts.overwrite),
      });
    }

    const comparison = compareConsistencyReports(baseline.report, current.report, {
      ...(rawOpts.maxP50DeltaMs !== undefined
        ? { maxP50DeltaMs: parseNonNegFloat(rawOpts.maxP50DeltaMs, '--max-p50-delta-ms') }
        : {}),
      ...(rawOpts.maxP95DeltaMs !== undefined
        ? { maxP95DeltaMs: parseNonNegFloat(rawOpts.maxP95DeltaMs, '--max-p95-delta-ms') }
        : {}),
      ...(rawOpts.maxTimeoutRateDelta !== undefined
        ? {
            maxTimeoutRateDelta: parseNonNegFloat(
              rawOpts.maxTimeoutRateDelta,
              '--max-timeout-rate-delta',
            ),
          }
        : {}),
      ...(rawOpts.maxSloBreachDelta !== undefined
        ? {
            maxSloBreachDelta: parseNonNegFloat(
              rawOpts.maxSloBreachDelta,
              '--max-slo-breach-delta',
            ),
          }
        : {}),
      ...(rawOpts.minSamples !== undefined
        ? { minSamples: parseIntBound(rawOpts.minSamples, '--min-samples', 1, 10_000) }
        : {}),
      failOnEnvMismatch: Boolean(rawOpts.failOnEnvMismatch),
    });

    let rendered: string;
    if (common.format === 'json') {
      rendered = renderComparisonJsonReport(comparison);
    } else if (common.format === 'markdown') {
      rendered = renderComparisonMarkdownReport(comparison);
    } else {
      const useColor =
        rawOpts.output === undefined && common.color && io.isStdoutTty && !io.noColorEnv;
      rendered = renderComparisonTerminalReport(comparison, {
        useColor,
        quiet: common.quiet,
        maxDisplay: common.maxDisplay,
      });
    }

    writeFormatted(
      rendered,
      {
        ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
        overwrite: Boolean(rawOpts.overwrite),
        quiet: common.quiet,
      },
      protectedPaths,
      io,
    );

    if (comparison.qualityGate.configured && !comparison.qualityGate.passed) {
      if (rawOpts.output !== undefined) {
        for (const c of comparison.qualityGate.checks) {
          if (!c.passed) io.stderr(`Comparison gate failed [${c.rule}]: ${c.message}\n`);
        }
      }
      commandExitCode = EXIT_CODES.QUALITY_GATE_FAILED;
      return;
    }
    commandExitCode = EXIT_CODES.SUCCESS;
  });

  function collectRepeated(val: string, prev: string[]): string[] {
    return [...prev, val];
  }

  function coerceCompactLiteral(raw: string): unknown {
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    if (/^-?\d+(?:\.\d+)?$/.test(raw)) return Number(raw);
    return raw;
  }

  function parseQuickReadSpec(
    rawSpec: string,
    index: number,
    defaultSloMs: number,
    defaultTimeoutMs: number,
    defaultPollMs: number,
  ): ReadProbeConfig {
    const parts = rawSpec.split(/@(?=(?:expect|slo|timeout|transient|readonly)\b)/);
    let head = (parts[0] ?? '').trim();
    if (!head) {
      throw new CliUsageError(`Empty --read specification at index ${String(index + 1)}.`);
    }

    let name = `probe-${String(index + 1)}`;
    const eqPos = head.indexOf('=');
    const slashPos = head.indexOf('/');
    const qPos = head.indexOf('?');
    if (eqPos > 0 && (slashPos < 0 || eqPos < slashPos) && (qPos < 0 || eqPos < qPos)) {
      name = head.slice(0, eqPos).trim() || name;
      head = head.slice(eqPos + 1).trim();
    }

    let method: HttpVerb = 'GET';
    const verbMatch = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE):(.*)$/i.exec(head);
    if (verbMatch?.[1] && verbMatch[2]) {
      method = verbMatch[1].toUpperCase() as HttpVerb;
      head = verbMatch[2].trim();
    }

    let maxStalenessMs = defaultSloMs;
    let overallTimeoutMs = Math.max(defaultSloMs, defaultTimeoutMs);
    let transientStatuses: number[] = [];
    let readOnly: boolean | undefined;
    const assertions: ProbeAssertionRule[] = [];

    for (let i = 1; i < parts.length; i += 1) {
      const dir = (parts[i] ?? '').trim();
      if (dir === 'readonly') {
        readOnly = true;
      } else if (dir.startsWith('slo:')) {
        maxStalenessMs = parseIntBound(dir.slice(4), '--read @slo', 1, 300_000);
        if (overallTimeoutMs < maxStalenessMs) overallTimeoutMs = maxStalenessMs;
      } else if (dir.startsWith('timeout:')) {
        overallTimeoutMs = parseIntBound(dir.slice(8), '--read @timeout', 10, 600_000);
      } else if (dir.startsWith('transient:')) {
        transientStatuses = dir
          .slice(10)
          .split(',')
          .filter(Boolean)
          .map((c) => parseIntBound(c, '--read @transient', 100, 599));
      } else if (dir.startsWith('expect:')) {
        const expr = dir.slice(7);
        const eq = expr.indexOf('=');
        if (eq <= 0) {
          throw new CliUsageError(
            `Invalid --read @expect expression "${expr}". Expected @expect:$.field=value.`,
          );
        }
        const pathExpr = expr.slice(0, eq).trim();
        const rawVal = expr.slice(eq + 1);
        assertions.push({ path: pathExpr, equals: coerceCompactLiteral(rawVal) });
      }
    }

    if (overallTimeoutMs < maxStalenessMs) {
      overallTimeoutMs = maxStalenessMs;
    }

    return {
      name,
      method,
      path: head,
      ...(readOnly !== undefined ? { readOnly } : {}),
      expectedStatus: [200],
      consistency: {
        maxStalenessMs,
        pollIntervalMs: Math.min(defaultPollMs, overallTimeoutMs),
        backoffFactor: 1,
        requestTimeoutMs: Math.min(5000, overallTimeoutMs),
        overallTimeoutMs,
        initialDelayMs: 0,
        transientStatuses,
        stopOn5xx: true,
        stopOnRequestTimeout: false,
        allowHtml: false,
        honorRetryAfter: true,
        useConditionalEtag: false,
        stabilityWindowChecks: 0,
        stabilityCheckIntervalMs: 100,
      },
      assertions,
    };
  }

  const quickCmd = addCommonOptions(
    program
      .command('quick')
      .description('Zero-YAML 1-line consistency probe against a live endpoint')
      .argument('<method>', 'Trigger HTTP method (POST, PUT, PATCH, DELETE, GET)')
      .argument('<url>', 'Full http(s):// target URL')
      .option('--read <spec>', 'Read probe spec (repeatable)', collectRepeated, [])
      .option('--body <json>', 'Request body JSON or string for write trigger')
      .option(
        '--extract <kv>',
        'Extract variable k=$.path from write (repeatable)',
        collectRepeated,
        [],
      )
      .option('--token-env <var>', 'Optional env var name containing Bearer token')
      .option('--environment <env>', 'Target environment (local/dev/test/ci/staging/sandbox)')
      .option('--samples <n>', 'Sample count (1-500)', '10')
      .option('--slo <ms>', 'Default maxStalenessMs SLO (ms)', '1000')
      .option('--timeout <ms>', 'Default overallTimeoutMs (ms)', '3000')
      .option('--poll-interval <ms>', 'Polling interval (ms)', '100')
      .option('--allow-insecure-http', 'Allow plain HTTP for non-loopback targets', false)
      .option('--allow-writes', 'Authorize mutating requests', false)
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown, html', 'terminal')
      .option('-o, --output <path>', 'Write report to file')
      .option('--overwrite', 'Allow overwriting an existing output file', false)
      .option('--force-percentiles', 'Compute P90/P95/P99 even with small sample counts', false)
      .option('--max-display <n>', 'Max observations shown in tables', String(DEFAULT_MAX_DISPLAY)),
  ).action(
    async (
      rawMethod: string,
      rawUrl: string,
      rawOpts: RawOptions & {
        read: string[];
        body?: string;
        extract: string[];
        tokenEnv?: string;
        environment?: string;
        slo?: string;
        timeout?: string;
        pollInterval?: string;
        allowInsecureHttp?: boolean;
      },
    ) => {
      const common = resolveCommon(quickCmd, rawOpts, true);
      const method = rawMethod.trim().toUpperCase();
      if (!['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        throw new CliUsageError(`Unsupported HTTP method "${rawMethod}".`);
      }

      let targetUrl: URL;
      try {
        targetUrl = new URL(rawUrl);
      } catch {
        throw new CliUsageError(`Invalid URL "${rawUrl}". Expected full http(s):// URL.`);
      }

      const host = targetUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      const samples = parseIntBound(rawOpts.samples ?? '10', '--samples', 1, 500);
      const defaultSloMs = parseIntBound(rawOpts.slo ?? '1000', '--slo', 1, 300_000);
      const defaultTimeoutMs = parseIntBound(rawOpts.timeout ?? '3000', '--timeout', 10, 600_000);
      const defaultPollMs = parseIntBound(
        rawOpts.pollInterval ?? '100',
        '--poll-interval',
        5,
        60_000,
      );
      const envName = (
        rawOpts.environment ?? (isLoopbackAddress(host) ? 'local' : 'staging')
      ).toLowerCase() as AllowedEnvironment;

      const extractMap: Record<string, string> = {};
      for (const kv of rawOpts.extract) {
        const eq = kv.indexOf('=');
        if (eq <= 0) {
          throw new CliUsageError(`Invalid --extract "${kv}". Expected varName=$.jsonPath.`);
        }
        const k = kv.slice(0, eq).trim();
        const v = kv.slice(eq + 1).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || !v) {
          throw new CliUsageError(`Invalid --extract "${kv}".`);
        }
        extractMap[k] = v;
      }

      let parsedBody: unknown;
      if (rawOpts.body !== undefined) {
        try {
          parsedBody = JSON.parse(rawOpts.body);
        } catch {
          parsedBody = rawOpts.body;
        }
      }

      const probes: ReadProbeConfig[] =
        rawOpts.read.length > 0
          ? rawOpts.read.map((spec, idx) =>
              parseQuickReadSpec(spec, idx, defaultSloMs, defaultTimeoutMs, defaultPollMs),
            )
          : [
              parseQuickReadSpec(
                `${method}:${targetUrl.pathname}${targetUrl.search}@readonly`,
                0,
                defaultSloMs,
                defaultTimeoutMs,
                defaultPollMs,
              ),
            ];

      const isWriteTrigger =
        ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || rawOpts.read.length > 0;
      const policy: ConsistencyPolicyDocument = {
        version: 1,
        target: {
          baseUrl: targetUrl.origin,
          environment: envName,
        },
        safety: {
          allowedHosts: [host],
          allowPrivateNetworkHosts: false,
          allowHttpInsecure: Boolean(rawOpts.allowInsecureHttp),
          followRedirects: 'never',
          maxTotalRequests: 5000,
          maxResponseBytes: 1_048_576,
          requestConcurrency: 4,
        },
        auth: rawOpts.tokenEnv
          ? { default: { type: 'bearer', tokenEnv: rawOpts.tokenEnv } }
          : { default: { type: 'none' } },
        scenario: {
          id: 'quick-probe',
          samples,
          sampleDelayMs: 0,
          sampleConcurrency: 1,
          ...(isWriteTrigger
            ? {
                write: {
                  enabled: true,
                  method: method as HttpVerb,
                  path: `${targetUrl.pathname}${targetUrl.search}`,
                  timeoutMs: 5000,
                  ...(parsedBody !== undefined ? { body: parsedBody } : {}),
                  expectedStatus: [200, 201, 202, 204],
                  ...(Object.keys(extractMap).length > 0 ? { extract: extractMap } : {}),
                },
              }
            : {}),
          probes,
        },
        qualityGate: {
          maxTimeoutRatePercent: 0,
          failOnWriteErrors: true,
          failOnMonotonicityRegression: true,
          failOnTerminalErrors: true,
        },
      };

      const protectedPaths = [common.rcPath];
      if (rawOpts.output !== undefined) {
        validateOutputPath(rawOpts.output, {
          protectedInputPaths: protectedPaths,
          overwrite: Boolean(rawOpts.overwrite),
        });
      }

      assertPolicySafetyPreFlight(policy, { allowWrites: Boolean(rawOpts.allowWrites) });
      const authMap = await resolveAllAuthMaterial(policy);
      const suiteRes = await executeConsistencySuite(policy, authMap, { redact: common.redact });
      const report = buildConsistencyReport({
        policy,
        samples: suiteRes.samples,
        totalHttpRequests: suiteRes.totalHttpRequests,
        durationMs: suiteRes.durationMs,
        writesEnabled: Boolean(isWriteTrigger && rawOpts.allowWrites),
        forcePercentiles: Boolean(rawOpts.forcePercentiles),
        redact: common.redact,
        cacheTelemetryByProbe: suiteRes.cacheTelemetryByProbe,
      });

      const rendered =
        common.format === 'json'
          ? renderConsistencyJsonReport(report)
          : common.format === 'markdown'
            ? renderConsistencyMarkdownReport(report)
            : common.format === 'html'
              ? renderConsistencyHtmlReport(report, { maxDisplay: common.maxDisplay })
              : renderConsistencyTerminalReport(report, {
                  useColor:
                    rawOpts.output === undefined &&
                    common.color &&
                    io.isStdoutTty &&
                    !io.noColorEnv,
                  quiet: common.quiet,
                  maxDisplay: common.maxDisplay,
                });

      writeFormatted(
        rendered,
        {
          ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
          overwrite: Boolean(rawOpts.overwrite),
          quiet: common.quiet,
        },
        protectedPaths,
        io,
      );

      commandExitCode =
        report.qualityGate.configured && !report.qualityGate.passed
          ? EXIT_CODES.QUALITY_GATE_FAILED
          : EXIT_CODES.SUCCESS;
    },
  );

  const suiteCmd = addCommonOptions(
    program
      .command('suite')
      .description(
        'Execute multiple consistency scenario YAML/JSON files or glob patterns as one gated suite',
      )
      .argument('<patterns...>', 'Scenario file paths, directories, or glob patterns')
      .option('-f, --format <fmt>', 'Output format: terminal, json, markdown, html', 'terminal')
      .option('-o, --output <path>', 'Write suite report to file')
      .option('--overwrite', 'Allow overwriting an existing output file', false)
      .option('--allow-writes', 'Authorize mutating scenario write/setup/cleanup calls', false)
      .option('--samples <n>', 'Override scenario.samples across all scenarios (1-500)')
      .option('--force-percentiles', 'Compute P90/P95/P99 even with small sample counts', false)
      .option('--fail-fast', 'Stop executing remaining scenarios after first gate failure', false),
  ).action(async (patterns: string[], rawOpts: RawOptions & { failFast?: boolean }) => {
    const common = resolveCommon(suiteCmd, rawOpts, true);
    const samplesOverride =
      rawOpts.samples !== undefined
        ? parseIntBound(rawOpts.samples, '--samples', 1, 500)
        : undefined;

    if (rawOpts.output !== undefined) {
      validateOutputPath(rawOpts.output, {
        protectedInputPaths: [common.rcPath],
        overwrite: Boolean(rawOpts.overwrite),
      });
    }

    const abortController = new AbortController();
    const onSigInt = () => {
      if (!abortController.signal.aborted) abortController.abort(new Error('SIGINT'));
    };
    const onSigTerm = () => {
      if (!abortController.signal.aborted) abortController.abort(new Error('SIGTERM'));
    };
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    try {
      const { suiteReport, protectedPaths } = await runConsistencySuiteFiles({
        patterns,
        allowWrites: Boolean(rawOpts.allowWrites),
        ...(samplesOverride !== undefined ? { samplesOverride } : {}),
        forcePercentiles: Boolean(rawOpts.forcePercentiles),
        redact: common.redact,
        failFast: Boolean(rawOpts.failFast),
        abortSignal: abortController.signal,
      });

      const rendered =
        common.format === 'json'
          ? renderSuiteJsonReport(suiteReport)
          : common.format === 'markdown'
            ? renderSuiteMarkdownReport(suiteReport)
            : common.format === 'html'
              ? renderSuiteHtmlReport(suiteReport)
              : renderSuiteTerminalReport(suiteReport, {
                  useColor:
                    rawOpts.output === undefined &&
                    common.color &&
                    io.isStdoutTty &&
                    !io.noColorEnv,
                  quiet: common.quiet,
                });

      writeFormatted(
        rendered,
        {
          ...(rawOpts.output !== undefined ? { output: rawOpts.output } : {}),
          overwrite: Boolean(rawOpts.overwrite),
          quiet: common.quiet,
        },
        [...protectedPaths, common.rcPath],
        io,
      );

      commandExitCode =
        suiteReport.qualityGate.configured && !suiteReport.qualityGate.passed
          ? EXIT_CODES.QUALITY_GATE_FAILED
          : EXIT_CODES.SUCCESS;
    } finally {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    }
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

    if (err instanceof ProbeError) {
      io.stderr(`Error: ${err.message}\n`);
      return err.exitCode;
    }

    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Unexpected error: ${message}\n`);
    return EXIT_CODES.INTERNAL_ERROR;
  }
}
