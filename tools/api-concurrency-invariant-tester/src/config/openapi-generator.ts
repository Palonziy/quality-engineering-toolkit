import YAML from 'yaml';
import { InputFileError } from '../domain/errors.js';
import type { AllowedEnvironment, HttpVerb } from '../domain/types.js';

interface OpenApiSpec {
  servers?: Array<{ url?: string }>;
  paths?: Record<string, Record<string, unknown> | undefined>;
}

const MUTATION_METHODS: HttpVerb[] = ['POST', 'PUT', 'PATCH', 'DELETE'];

function normalizePathParams(rawPath: string): string {
  return rawPath.replace(/\{([A-Za-z0-9_.-]+)\}/g, '${$1}');
}

export function generateRacePolicyYamlFromOpenApi(
  openApiContent: string,
  options: {
    baseUrl?: string;
    environment?: AllowedEnvironment;
  } = {},
): string {
  let parsed: unknown;
  try {
    parsed = YAML.parse(openApiContent);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid OpenAPI document';
    throw new InputFileError(`Failed to parse OpenAPI specification: ${message}`);
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InputFileError('OpenAPI specification must be an object.');
  }

  const spec = parsed as OpenApiSpec;
  const baseUrl = options.baseUrl ?? spec.servers?.[0]?.url ?? 'http://127.0.0.1:3000';
  const environment = options.environment ?? 'local';

  let parsedHost: string;
  try {
    parsedHost = new URL(baseUrl).hostname;
  } catch {
    parsedHost = '127.0.0.1';
  }

  const paths = spec.paths ?? {};
  let selectedMutation: { path: string; method: HttpVerb; operationId?: string } | null = null;
  let selectedGetPath: string | null = null;

  for (const [rawPath, methodsObj] of Object.entries(paths)) {
    if (!methodsObj || typeof methodsObj !== 'object') {
      continue;
    }
    for (const [methodKey, opVal] of Object.entries(methodsObj)) {
      const upper = methodKey.toUpperCase() as HttpVerb;
      if (upper === 'GET' && !selectedGetPath) {
        selectedGetPath = normalizePathParams(rawPath);
      }
      if (MUTATION_METHODS.includes(upper) && !selectedMutation) {
        const opObj = opVal && typeof opVal === 'object' ? (opVal as Record<string, unknown>) : {};
        selectedMutation = {
          path: normalizePathParams(rawPath),
          method: upper,
          ...(typeof opObj['operationId'] === 'string'
            ? { operationId: opObj['operationId'] }
            : {}),
        };
      }
    }
  }

  if (!selectedMutation) {
    selectedMutation = {
      path: '/api/orders',
      method: 'POST',
      operationId: 'generated-race-scenario',
    };
  }

  const scenarioId = (selectedMutation.operationId ?? 'openapi-concurrency-check')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-');

  const doc = {
    version: 1,
    target: {
      baseUrl,
      environment,
    },
    safety: {
      allowedHosts: [parsedHost],
      allowPrivateNetworkHosts:
        environment === 'local' || environment === 'dev' || environment === 'development',
      allowHttpInsecure: baseUrl.startsWith('http://'),
      followRedirects: 'never',
      maxWorkers: 20,
      maxTotalRequests: 250,
    },
    scenario: {
      id: scenarioId,
      description: `Generated concurrency invariant check for ${selectedMutation.method} ${selectedMutation.path}`,
      concurrency: {
        workers: 10,
        iterationsPerWorker: 1,
        releaseMode: 'barrier',
        synchronizedStart: true,
        trials: 3,
      },
      ...(selectedGetPath
        ? {
            initialState: {
              request: {
                method: 'GET',
                path: selectedGetPath,
              },
              expectedStatus: [200],
              assertions: [],
            },
          }
        : {}),
      operation: {
        method: selectedMutation.method,
        path: selectedMutation.path,
        headers: {
          'Content-Type': 'application/json',
        },
        body: {},
        expectedSuccessStatuses: [200, 201],
        expectedConflictStatuses: [409, 422],
      },
      ...(selectedGetPath
        ? {
            finalState: {
              request: {
                method: 'GET',
                path: selectedGetPath,
              },
              expectedStatus: [200],
              assertions: [],
            },
          }
        : {}),
      invariants: [
        {
          name: 'max-accepted-operations',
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
  };

  return YAML.stringify(doc);
}
