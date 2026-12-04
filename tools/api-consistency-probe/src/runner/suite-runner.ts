import fs from 'node:fs';
import path from 'node:path';
import { resolveAllAuthMaterial } from '../auth/auth-provider.js';
import { loadConsistencyPolicyFile } from '../config/policy-loader.js';
import { CliUsageError } from '../domain/errors.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type QualityGateCheck,
  type SuiteConsistencyReport,
  type SuiteScenarioReportEntry,
} from '../domain/types.js';
import { buildConsistencyReport } from '../metrics/stats-aggregator.js';
import { assertPolicySafetyPreFlight } from '../security/safety-guards.js';
import { executeConsistencySuite } from './sample-executor.js';

function wildcardMatch(segment: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`).test(segment);
}

function expandSimpleGlob(pattern: string, cwd: string): string[] {
  if (!/[*?]/.test(pattern)) {
    return [path.resolve(cwd, pattern)];
  }
  const normalized = pattern.replace(/\\/g, '/');
  const parts = normalized.split('/').filter(Boolean);
  let baseDir = path.isAbsolute(pattern) ? path.parse(pattern).root : cwd;
  let idx = 0;

  if (path.isAbsolute(pattern) && parts.length > 0 && /^[A-Za-z]:$/.test(parts[0] ?? '')) {
    baseDir = `${parts[0] ?? ''}\\`;
    idx = 1;
  }

  let currentDirs = [baseDir];
  while (idx < parts.length) {
    const seg = parts[idx] ?? '';
    const isLast = idx === parts.length - 1;
    const nextTargets: string[] = [];

    if (seg === '**') {
      const visited = new Set<string>();
      const queue = [...currentDirs];
      while (queue.length > 0) {
        const dir = queue.shift();
        if (!dir || visited.has(dir)) continue;
        visited.add(dir);
        nextTargets.push(dir);
        try {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (
              entry.isDirectory() &&
              entry.name !== 'node_modules' &&
              !entry.name.startsWith('.git')
            ) {
              queue.push(path.join(dir, entry.name));
            }
          }
        } catch {
          // Ignore unreadable dirs
        }
      }
      currentDirs = nextTargets;
    } else {
      for (const dir of currentDirs) {
        if (!fs.existsSync(dir)) continue;
        try {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (!wildcardMatch(entry.name, seg)) continue;
            if (isLast ? entry.isFile() : entry.isDirectory()) {
              nextTargets.push(path.join(dir, entry.name));
            }
          }
        } catch {
          // Ignore unreadable dirs
        }
      }
      currentDirs = nextTargets;
    }
    idx += 1;
  }

  return currentDirs.sort();
}

export function resolveSuiteConfigPaths(
  rawPatterns: ReadonlyArray<string>,
  cwd: string = process.cwd(),
): string[] {
  const resolved = new Set<string>();
  for (const pat of rawPatterns) {
    const trimmed = pat.trim();
    if (!trimmed) continue;
    const full = path.resolve(cwd, trimmed);
    if (!/[*?]/.test(trimmed) && fs.existsSync(full) && fs.statSync(full).isDirectory()) {
      for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
        if (entry.isFile() && /\.(?:ya?ml|json)$/i.test(entry.name)) {
          resolved.add(path.join(full, entry.name));
        }
      }
      continue;
    }
    for (const match of expandSimpleGlob(trimmed, cwd)) {
      resolved.add(match);
    }
  }
  const files = Array.from(resolved).sort();
  if (files.length === 0) {
    throw new CliUsageError(
      `No consistency configuration files matched patterns: ${rawPatterns.join(', ')}.`,
    );
  }
  return files;
}

export async function runConsistencySuiteFiles(options: {
  patterns: ReadonlyArray<string>;
  allowWrites: boolean;
  samplesOverride?: number;
  forcePercentiles?: boolean;
  redact?: boolean;
  failFast?: boolean;
  abortSignal?: AbortSignal;
  cwd?: string;
}): Promise<{
  suiteReport: SuiteConsistencyReport;
  protectedPaths: string[];
}> {
  const files = resolveSuiteConfigPaths(options.patterns, options.cwd);
  const loadedPolicies = files.map((f) => loadConsistencyPolicyFile(f));
  const protectedPaths = loadedPolicies.flatMap((lp) => lp.protectedPaths);

  for (const lp of loadedPolicies) {
    if (options.samplesOverride !== undefined) {
      lp.policy.scenario.samples = options.samplesOverride;
    }
    assertPolicySafetyPreFlight(lp.policy, { allowWrites: options.allowWrites });
  }

  const startNs = process.hrtime.bigint();
  const entries: SuiteScenarioReportEntry[] = [];
  let totalHttpRequests = 0;
  let totalSamplesExecuted = 0;

  for (let i = 0; i < loadedPolicies.length; i += 1) {
    const lp = loadedPolicies[i];
    if (!lp) continue;
    if (options.abortSignal?.aborted) break;

    const policy = lp.policy;
    const authMap = await resolveAllAuthMaterial(policy);
    const suiteRes = await executeConsistencySuite(policy, authMap, {
      redact: options.redact ?? true,
      ...(options.abortSignal ? { abortSignal: options.abortSignal } : {}),
    });

    const writesEnabled =
      ((policy.scenario.write?.enabled ?? false) || (policy.scenario.setup?.length ?? 0) > 0) &&
      options.allowWrites;
    const report = buildConsistencyReport({
      policy,
      samples: suiteRes.samples,
      totalHttpRequests: suiteRes.totalHttpRequests,
      durationMs: suiteRes.durationMs,
      writesEnabled,
      forcePercentiles: Boolean(options.forcePercentiles),
      redact: options.redact ?? true,
      cacheTelemetryByProbe: suiteRes.cacheTelemetryByProbe,
    });

    const passed = !report.qualityGate.configured || report.qualityGate.passed;
    entries.push({
      configPath: files[i] ?? lp.fileName,
      scenarioId: policy.scenario.id,
      passed,
      durationMs: report.scenario.durationMs,
      totalHttpRequests: report.scenario.totalHttpRequests,
      report,
    });
    totalHttpRequests += report.scenario.totalHttpRequests;
    totalSamplesExecuted += report.scenario.executedSamples;

    if (!passed && options.failFast) {
      break;
    }
  }

  const totalDurationMs = Math.round(Number(process.hrtime.bigint() - startNs) / 1_000_000);
  const passedScenarios = entries.filter((e) => e.passed).length;
  const failedScenarios = entries.length - passedScenarios;

  const checks: QualityGateCheck[] = entries.map((e) => ({
    rule: `scenario.${e.scenarioId}`,
    passed: e.passed,
    actual: e.passed,
    threshold: true,
    message: e.passed
      ? `Scenario "${e.scenarioId}" passed all quality gates (${String(e.report.scenario.executedSamples)} samples, ${String(e.totalHttpRequests)} HTTP requests).`
      : `Scenario "${e.scenarioId}" failed quality gate: ${
          e.report.qualityGate.checks
            .filter((c) => !c.passed)
            .map((c) => c.message)
            .join('; ') || 'failed'
        }.`,
  }));

  return {
    protectedPaths,
    suiteReport: {
      schemaVersion: REPORT_SCHEMA_VERSION,
      generatedAtIso: new Date().toISOString(),
      tool: {
        name: TOOL_NAME,
        version: TOOL_VERSION,
      },
      summary: {
        totalScenarios: entries.length,
        passedScenarios,
        failedScenarios,
        totalSamplesExecuted,
        totalHttpRequests,
        totalDurationMs,
      },
      scenarios: entries,
      qualityGate: {
        configured: checks.length > 0,
        passed: failedScenarios === 0,
        checks,
      },
    },
  };
}
