import type {
  OpenApiOperationIndex,
  ResolvedTestCase,
  UncoveredOperationEntry,
} from '../domain/types.js';

export interface OpenApiCoverageSummary {
  totalOperations: number;
  coveredOperations: number;
  coveragePercent: number;
  depthCoveredOperations: number;
  depthCoveragePercent: number;
  shallowOperations: number;
  uncoveredOperations: UncoveredOperationEntry[];
}

export function computeOpenApiCoverage(
  index: OpenApiOperationIndex,
  cases: ResolvedTestCase[],
): OpenApiCoverageSummary {
  const casesByOpKey = new Map<string, ResolvedTestCase[]>();
  for (const tc of cases) {
    const key = `${tc.method} ${tc.pathTemplate}`;
    const list = casesByOpKey.get(key) ?? [];
    list.push(tc);
    casesByOpKey.set(key, list);
  }

  const uncoveredOperations: UncoveredOperationEntry[] = [];
  let coveredOperations = 0;
  let depthCoveredOperations = 0;
  let shallowOperations = 0;

  for (const op of index.operations) {
    const key = `${op.method} ${op.pathTemplate}`;
    const opCases = casesByOpKey.get(key);
    if (opCases && opCases.length > 0) {
      coveredOperations += 1;
      const hasAllow = opCases.some((c) => c.expectedDecision === 'allow');
      const hasDeny = opCases.some((c) => c.expectedDecision === 'deny');
      const hasDepth = op.allowsAnonymous ? hasAllow || hasDeny : hasAllow && hasDeny;
      if (hasDepth) {
        depthCoveredOperations += 1;
      } else {
        shallowOperations += 1;
      }
    } else {
      const schemeNames = Array.from(
        new Set(op.securityRequirements.flatMap((reqObj) => Object.keys(reqObj))),
      ).sort();
      uncoveredOperations.push({
        method: op.method,
        pathTemplate: op.pathTemplate,
        operationId: op.operationId,
        securitySchemes: schemeNames,
        tags: op.tags,
      });
    }
  }

  uncoveredOperations.sort((a, b) =>
    `${a.method} ${a.pathTemplate}`.localeCompare(`${b.method} ${b.pathTemplate}`),
  );

  const totalOperations = index.operations.length;
  const coveragePercent =
    totalOperations > 0 ? Math.round((coveredOperations / totalOperations) * 10000) / 100 : 100;
  const depthCoveragePercent =
    totalOperations > 0
      ? Math.round((depthCoveredOperations / totalOperations) * 10000) / 100
      : 100;

  return {
    totalOperations,
    coveredOperations,
    coveragePercent,
    depthCoveredOperations,
    depthCoveragePercent,
    shallowOperations,
    uncoveredOperations,
  };
}
