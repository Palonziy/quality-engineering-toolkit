import yaml from 'yaml';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import { DEFAULT_CONFIG_MAX_BYTES, readBoundedTextFile } from '../input/file-reader.js';

interface OpenApiSpec {
  openapi?: unknown;
  swagger?: unknown;
  servers?: Array<{ url?: unknown }>;
  paths?: Record<string, Record<string, unknown>>;
  components?: {
    schemas?: Record<string, unknown>;
    securitySchemes?: Record<string, Record<string, unknown>>;
  };
}

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function resolveJsonPointerRef(root: unknown, ref: string, visited = new Set<string>()): unknown {
  if (!ref.startsWith('#/') || visited.has(ref)) return undefined;
  visited.add(ref);
  const segments = ref
    .slice(2)
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
  let curr: unknown = root;
  for (const seg of segments) {
    if (!isPlainObj(curr) || !Object.hasOwn(curr, seg)) return undefined;
    curr = curr[seg];
  }
  if (isPlainObj(curr) && typeof curr['$ref'] === 'string') {
    return resolveJsonPointerRef(root, curr['$ref'], visited);
  }
  return curr;
}

function derefSchema(root: unknown, node: unknown, visited = new Set<string>()): unknown {
  if (!isPlainObj(node)) return node;
  if (typeof node['$ref'] === 'string') {
    const resolved = resolveJsonPointerRef(root, node['$ref'], visited);
    return resolved !== undefined ? derefSchema(root, resolved, visited) : node;
  }
  return node;
}

function buildSamplePayloadFromSchema(root: unknown, rawSchema: unknown, depth = 0): unknown {
  if (depth > 4) return {};
  const schema = derefSchema(root, rawSchema);
  if (!isPlainObj(schema)) return { clientRequestId: 'req-${SAMPLE_UUID}' };

  if (schema['example'] !== undefined) return schema['example'];
  if (Array.isArray(schema['enum']) && schema['enum'].length > 0) return schema['enum'][0];

  const typ = schema['type'];
  if (typ === 'object' || isPlainObj(schema['properties'])) {
    const out: Record<string, unknown> = {};
    const props = isPlainObj(schema['properties']) ? schema['properties'] : {};
    for (const [k, v] of Object.entries(props)) {
      if (k.toLowerCase().includes('id') && depth === 0 && Object.keys(props).length <= 4) {
        out[k] = 'id-${SAMPLE_UUID}';
      } else {
        out[k] = buildSamplePayloadFromSchema(root, v, depth + 1);
      }
    }
    return Object.keys(out).length > 0 ? out : { clientRequestId: 'req-${SAMPLE_UUID}' };
  }
  if (typ === 'array') {
    return [buildSamplePayloadFromSchema(root, schema['items'], depth + 1)];
  }
  if (typ === 'integer' || typ === 'number') return 1;
  if (typ === 'boolean') return true;
  if (schema['format'] === 'uuid') return '${SAMPLE_UUID}';
  if (schema['format'] === 'date-time') return '${SAMPLE_ISO}';
  return 'sample-${SAMPLE_INDEX}';
}

function extractFirst2xxResponseSchema(
  root: unknown,
  operation: Record<string, unknown>,
): { statusCodes: number[]; schema: unknown } {
  const responses = isPlainObj(operation['responses']) ? operation['responses'] : {};
  const codes: number[] = [];
  let chosenSchema: unknown;

  for (const [codeStr, rawResp] of Object.entries(responses)) {
    const code = Number(codeStr);
    if (!Number.isInteger(code) || code < 200 || code >= 300) continue;
    codes.push(code);
    if (chosenSchema === undefined) {
      const resp = derefSchema(root, rawResp);
      if (isPlainObj(resp) && isPlainObj(resp['content'])) {
        const jsonMedia = resp['content']['application/json'] ?? Object.values(resp['content'])[0];
        if (isPlainObj(jsonMedia) && jsonMedia['schema'] !== undefined) {
          chosenSchema = derefSchema(root, jsonMedia['schema']);
        }
      }
    }
  }
  return {
    statusCodes: codes.length > 0 ? codes.sort((a, b) => a - b) : [200, 201],
    schema: chosenSchema,
  };
}

function detectAuthProfileFromSpec(spec: OpenApiSpec): Record<string, unknown> {
  const schemes = spec.components?.securitySchemes;
  if (!isPlainObj(schemes)) {
    return { default: { type: 'bearer', tokenEnv: 'API_TOKEN' } };
  }
  for (const rawScheme of Object.values(schemes)) {
    if (!isPlainObj(rawScheme)) continue;
    const t = typeof rawScheme['type'] === 'string' ? rawScheme['type'].toLowerCase() : '';
    const s = typeof rawScheme['scheme'] === 'string' ? rawScheme['scheme'].toLowerCase() : '';
    if (t === 'http' && s === 'bearer') {
      return { default: { type: 'bearer', tokenEnv: 'API_TOKEN' } };
    }
    if (t === 'http' && s === 'basic') {
      return {
        default: { type: 'basic', usernameEnv: 'API_USERNAME', passwordEnv: 'API_PASSWORD' },
      };
    }
    if (t === 'apikey') {
      const loc = rawScheme['in'] === 'query' ? 'query' : 'header';
      const name =
        typeof rawScheme['name'] === 'string' && rawScheme['name']
          ? rawScheme['name']
          : 'X-API-Key';
      return { default: { type: 'apiKey', keyEnv: 'API_KEY', in: loc, name } };
    }
    if (t === 'oauth2') {
      const flows = isPlainObj(rawScheme['flows']) ? rawScheme['flows'] : undefined;
      const cc =
        flows && isPlainObj(flows['clientCredentials']) ? flows['clientCredentials'] : undefined;
      if (cc && typeof cc['tokenUrl'] === 'string') {
        return {
          default: {
            type: 'oauth2ClientCredentials',
            tokenUrl: cc['tokenUrl'],
            clientIdEnv: 'OAUTH_CLIENT_ID',
            clientSecretEnv: 'OAUTH_CLIENT_SECRET',
          },
        };
      }
    }
  }
  return { default: { type: 'bearer', tokenEnv: 'API_TOKEN' } };
}

function findPropertyCaseInsensitive(
  schema: unknown,
  root: unknown,
  candidates: string[],
): string | null {
  const derefed = derefSchema(root, schema);
  if (!isPlainObj(derefed) || !isPlainObj(derefed['properties'])) return null;
  const keys = Object.keys(derefed['properties']);
  for (const cand of candidates) {
    const exact = keys.find((k) => k === cand);
    if (exact) return exact;
    const insensitive = keys.find((k) => k.toLowerCase() === cand.toLowerCase());
    if (insensitive) return insensitive;
  }
  return null;
}

function findArrayFieldInSchema(schema: unknown, root: unknown): string | null {
  const derefed = derefSchema(root, schema);
  if (!isPlainObj(derefed)) return null;
  if (derefed['type'] === 'array') return '$';
  if (!isPlainObj(derefed['properties'])) return null;
  for (const cand of ['items', 'data', 'results', 'records', 'orders']) {
    const field = derefSchema(root, derefed['properties'][cand]);
    if (isPlainObj(field) && field['type'] === 'array') {
      return `$.${cand}`;
    }
  }
  for (const [k, rawProp] of Object.entries(derefed['properties'])) {
    const prop = derefSchema(root, rawProp);
    if (isPlainObj(prop) && prop['type'] === 'array') {
      return `$.${k}`;
    }
  }
  return null;
}

export interface OpenApiGenerationOptions {
  specPath: string;
  baseUrlOverride?: string;
  environment?: string;
  pathFilter?: string;
}

export function generatePolicyYamlFromOpenApi(options: OpenApiGenerationOptions): string {
  const loaded = readBoundedTextFile(options.specPath, 'OpenAPI spec', DEFAULT_CONFIG_MAX_BYTES);
  let parsed: unknown;
  try {
    parsed = yaml.parse(loaded.content, { maxAliasCount: 500, uniqueKeys: true });
  } catch (err) {
    throw new InputFileError(
      `Malformed OpenAPI YAML/JSON "${options.specPath}": ${(err as Error).message}`,
    );
  }
  if (
    !isPlainObj(parsed) ||
    (!parsed['openapi'] && !parsed['swagger']) ||
    !isPlainObj(parsed['paths'])
  ) {
    throw new InputFileError(
      `File "${options.specPath}" does not look like a valid OpenAPI 3.x/Swagger document with "paths".`,
    );
  }

  const spec = parsed as OpenApiSpec;
  let serverUrl = options.baseUrlOverride?.trim();
  if (!serverUrl && Array.isArray(spec.servers) && spec.servers.length > 0) {
    const rawSrv = spec.servers[0]?.url;
    if (typeof rawSrv === 'string' && /^https?:\/\//i.test(rawSrv.trim())) {
      serverUrl = rawSrv.trim();
    }
  }
  const baseUrl = serverUrl || '${API_BASE_URL}';
  const envName = options.environment ?? 'staging';

  let allowedHosts = ['127.0.0.1', 'localhost'];
  try {
    if (/^https?:\/\//i.test(baseUrl)) {
      const host = new URL(baseUrl).hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (host) allowedHosts = [host];
    }
  } catch {
    // Keep placeholder defaults
  }

  const pathsObj = spec.paths ?? {};
  const pathEntries = Object.entries(pathsObj).filter(
    ([p]) => !options.pathFilter || p.includes(options.pathFilter),
  );
  if (pathEntries.length === 0) {
    throw new CliUsageError(
      `No OpenAPI paths matched filter "${options.pathFilter ?? ''}" in "${options.specPath}".`,
    );
  }

  // Locate primary write operation (prefer POST on collection path, then PUT/PATCH)
  let writePath = '';
  let writeMethod = 'POST';
  let writeOp: Record<string, unknown> | undefined;

  for (const verb of ['post', 'put', 'patch']) {
    for (const [p, rawPathItem] of pathEntries) {
      if (!isPlainObj(rawPathItem)) continue;
      const op = rawPathItem[verb];
      if (isPlainObj(op)) {
        writePath = p;
        writeMethod = verb.toUpperCase();
        writeOp = op;
        break;
      }
    }
    if (writeOp) break;
  }

  const probes: Array<Record<string, unknown>> = [];
  let writeBlock: Record<string, unknown> | undefined;

  if (writeOp) {
    const writeResp = extractFirst2xxResponseSchema(spec, writeOp);
    const idField =
      findPropertyCaseInsensitive(writeResp.schema, spec, [
        'id',
        'orderId',
        'resourceId',
        'uuid',
      ]) ?? 'id';
    const verField = findPropertyCaseInsensitive(writeResp.schema, spec, [
      'version',
      'rev',
      'etagVersion',
    ]);
    const statusField = findPropertyCaseInsensitive(writeResp.schema, spec, ['status', 'state']);

    const extract: Record<string, string> = { resourceId: `$.${idField}` };
    if (verField) extract['writeVersion'] = `$.${verField}`;

    let reqBody: unknown;
    const rb = derefSchema(spec, writeOp['requestBody']);
    if (isPlainObj(rb) && isPlainObj(rb['content'])) {
      const jsonRb = rb['content']['application/json'] ?? Object.values(rb['content'])[0];
      if (isPlainObj(jsonRb) && jsonRb['schema'] !== undefined) {
        reqBody = buildSamplePayloadFromSchema(spec, jsonRb['schema']);
      }
    }

    const writePathResolved = writePath.replace(/\{[^}]+\}/g, '${resourceId}');
    writeBlock = {
      enabled: false, // Safety double opt-in: flip to true and pass --allow-writes
      method: writeMethod,
      path: writePathResolved,
      ...(reqBody !== undefined ? { body: reqBody } : {}),
      expectedStatus: writeResp.statusCodes,
      extract,
    };

    const collectionPrefix = writePath.replace(/\/+$/, '');
    for (const [p, rawItem] of pathEntries) {
      if (!isPlainObj(rawItem) || !isPlainObj(rawItem['get'])) continue;
      const getOp = rawItem['get'];
      const getResp = extractFirst2xxResponseSchema(spec, getOp);
      const cleanName =
        p
          .replace(/^\/+/, '')
          .replace(/[^A-Za-z0-9]+/g, '-')
          .replace(/^-|-$/g, '') || 'read';

      if (/\{[^}]+\}/.test(p) && p.startsWith(collectionPrefix)) {
        const detailPath = p.replace(/\{[^}]+\}/g, '${resourceId}');
        const assertions: Array<Record<string, unknown>> = [
          { path: `$.${idField}`, equals: '${resourceId}' },
        ];
        if (verField) {
          assertions.push({ path: `$.${verField}`, monotonicIncrease: 'integer' });
        } else if (statusField) {
          assertions.push({ path: `$.${statusField}`, exists: true });
        }
        probes.push({
          name: `${cleanName}-detail`,
          method: 'GET',
          path: detailPath,
          consistency: {
            maxStalenessMs: 500,
            pollIntervalMs: 50,
            requestTimeoutMs: 400,
            overallTimeoutMs: 1500,
            transientStatuses: [404],
          },
          assertions,
        });
      } else if (p === collectionPrefix || p.startsWith(`${collectionPrefix}/search`)) {
        const arrPath = findArrayFieldInSchema(getResp.schema, spec) ?? '$.items';
        const isSearch = p.includes('search');
        probes.push({
          name: isSearch ? `${cleanName}-search` : `${cleanName}-list`,
          method: 'GET',
          path: isSearch ? `${p}?q=\${resourceId}` : p,
          consistency: {
            maxStalenessMs: isSearch ? 2500 : 1000,
            pollIntervalMs: isSearch ? 150 : 75,
            requestTimeoutMs: 600,
            overallTimeoutMs: isSearch ? 4000 : 2000,
          },
          assertions: [
            {
              path: arrPath,
              containsItem: { fields: { [idField]: '${resourceId}' } },
            },
          ],
        });
      }
    }
  }

  // Fallback read-only probes if no paired write+GET routes were discovered
  if (probes.length === 0) {
    let fallbackAdded = 0;
    for (const [p, rawItem] of pathEntries) {
      if (!isPlainObj(rawItem) || !isPlainObj(rawItem['get'])) continue;
      if (/\{[^}]+\}/.test(p)) continue;
      const cleanName =
        p
          .replace(/^\/+/, '')
          .replace(/[^A-Za-z0-9]+/g, '-')
          .replace(/^-|-$/g, '') || 'read';
      probes.push({
        name: cleanName,
        method: 'GET',
        path: p,
        consistency: {
          maxStalenessMs: 1000,
          pollIntervalMs: 100,
          requestTimeoutMs: 500,
          overallTimeoutMs: 2000,
        },
        assertions: [{ path: '$', exists: true }],
      });
      fallbackAdded += 1;
      if (fallbackAdded >= 4) break;
    }
  }

  if (probes.length === 0) {
    throw new CliUsageError(
      `Could not synthesize any GET read probes from OpenAPI spec "${options.specPath}".`,
    );
  }

  const scenarioIdBase = (writePath || pathEntries[0]?.[0] || 'openapi-consistency')
    .replace(/^\/+/, '')
    .replace(/[^A-Za-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

  const doc = {
    version: 1,
    target: { baseUrl, environment: envName },
    safety: {
      allowedHosts,
      allowHttpInsecure: false,
      followRedirects: 'never',
      maxTotalRequests: 5000,
    },
    auth: detectAuthProfileFromSpec(spec),
    scenario: {
      id: `${scenarioIdBase || 'api'}-consistency`,
      samples: 20,
      ...(writeBlock ? { write: writeBlock } : {}),
      probes,
    },
    qualityGate: {
      maxTimeoutRatePercent: 2,
      failOnWriteErrors: true,
      failOnMonotonicityRegression: true,
    },
  };

  return `# Generated by consistency-probe init --from-openapi (${loaded.fileName})\n${yaml.stringify(doc)}`;
}
