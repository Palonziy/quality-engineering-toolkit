import path from 'node:path';
import { loadRacePolicyFile } from '../config/policy-loader.js';
import {
  REPORT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type QualityGateCheck,
  type SuiteRaceReport,
  type SuiteScenarioReportEntry,
} from '../domain/types.js';
import { executeRaceSuite, type RunRaceOptions } from './trial-runner.js';

export async function executeRacePolicySuite(
  configPaths: string[],
  options: RunRaceOptions = {},
): Promise<SuiteRaceReport> {
  const suiteStartMs = performance.now();
  const entries: SuiteScenarioReportEntry[] = [];

  let passedScenarios = 0;
  let failedScenarios = 0;
  let totalTrialsExecuted = 0;
  let totalInvariantViolations = 0;
  let totalHttpRequests = 0;

  for (const configPath of configPaths) {
    if (options.signal?.aborted) {
      break;
    }
    const loaded = loadRacePolicyFile(configPath, options.env);
    const report = await executeRaceSuite(loaded.policy, {
      ...options,
      policyBaseDir: loaded.policyBaseDir,
      initialSecretValues: loaded.secretValues,
    });
    const passed = report.qualityGate.passed;
    if (passed) {
      passedScenarios += 1;
    } else {
      failedScenarios += 1;
    }

    totalTrialsExecuted += report.scenario.executedTrials;
    totalInvariantViolations += report.correctness.invariantViolations;
    totalHttpRequests += report.scenario.totalHttpRequests;

    entries.push({
      configPath: path.relative(process.cwd(), path.resolve(configPath)) || configPath,
      scenarioId: report.scenario.id,
      passed,
      durationMs: report.scenario.durationMs,
      totalHttpRequests: report.scenario.totalHttpRequests,
      report,
    });
  }

  const totalDurationMs = Math.round((performance.now() - suiteStartMs) * 100) / 100;
  const checks: QualityGateCheck[] = [
    {
      rule: 'allScenariosPassed',
      passed: failedScenarios === 0,
      actual: failedScenarios,
      threshold: 0,
      message: `Failed scenarios (${String(failedScenarios)}) == 0`,
    },
  ];

  return {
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
      totalTrialsExecuted,
      totalInvariantViolations,
      totalHttpRequests,
      totalDurationMs,
    },
    scenarios: entries,
    qualityGate: {
      configured: true,
      passed: failedScenarios === 0,
      checks,
    },
  };
}
