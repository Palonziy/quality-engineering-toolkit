import type {
  OpenApiOperationIndex,
  ResolvedTestCase,
  UncoveredOperationEntry,
} from '../domain/types.js';

export interface OpenApiCoverageSummary {
  totalOperations: number;
  coveredOperations: number;
  coveragePercent: number;
  uncoveredOperations: UncoveredOperationEntry[];
}

export function computeOpenApiCoverage(
  index: OpenApiOperationIndex,
  cases: ResolvedTestCase[],
): OpenApiCoverageSummary {
  const testedKeys = new Set<string>();
  for (const tc of cases) {
    testedKeys.add(`${tc.method} ${tc.pathTemplate}`);
  }

  const uncoveredOperations: UncoveredOperationEntry[] = [];
  let coveredOperations = 0;

  for (const op of index.operations) {
    const key = `${op.method} ${op.pathTemplate}`;
    if (testedKeys.has(key)) {
      coveredOperations += 1;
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

  return {
    totalOperations,
    coveredOperations,
    coveragePercent,
    uncoveredOperations,
  };
}
