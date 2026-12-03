import { dereference, validate } from '@scalar/openapi-parser';
import yaml from 'yaml';
import { InputFileError } from '../domain/errors.js';
import type {
  HttpVerb,
  OpenApiOperationIndex,
  OpenApiOperationInfo,
  OpenApiSecuritySchemeInfo,
} from '../domain/types.js';
import { DEFAULT_OPENAPI_MAX_BYTES, readBoundedTextFile } from '../input/file-reader.js';

const SUPPORTED_HTTP_VERBS: ReadonlyArray<{ lower: string; upper: HttpVerb }> = [
  { lower: 'get', upper: 'GET' },
  { lower: 'head', upper: 'HEAD' },
  { lower: 'options', upper: 'OPTIONS' },
  { lower: 'post', upper: 'POST' },
  { lower: 'put', upper: 'PUT' },
  { lower: 'patch', upper: 'PATCH' },
  { lower: 'delete', upper: 'DELETE' },
];

function assertNoExternalRefs(root: unknown): void {
  const visited = new WeakSet<object>();
  function walk(node: unknown, pointer: string): void {
    if (!node || typeof node !== 'object') return;
    if (visited.has(node)) return;
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${pointer}[${String(i)}]`);
      }
      return;
    }

    const rec = node as Record<string, unknown>;
    if (typeof rec['$ref'] === 'string') {
      const ref = rec['$ref'].trim();
      if (!ref.startsWith('#')) {
        throw new InputFileError(
          `Disallowed external OpenAPI $ref "${ref}" at ${pointer}. Only local internal "#/" $ref pointers are supported offline.`,
        );
      }
    }
    for (const [k, v] of Object.entries(rec)) {
      walk(v, `${pointer}.${k}`);
    }
  }
  walk(root, '$');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizeSecurityArray(rawSecurity: unknown): Array<Record<string, string[]>> {
  if (!Array.isArray(rawSecurity)) {
    return [];
  }
  const out: Array<Record<string, string[]>> = [];
  for (const item of rawSecurity) {
    if (!isRecord(item)) continue;
    const reqObj: Record<string, string[]> = {};
    for (const [scheme, scopes] of Object.entries(item)) {
      reqObj[scheme] = Array.isArray(scopes)
        ? scopes.filter((s): s is string => typeof s === 'string')
        : [];
    }
    out.push(reqObj);
  }
  return out;
}

export async function parseOpenApiContent(
  rawText: string,
  sourceLabel: string,
): Promise<OpenApiOperationIndex> {
  let rawDoc: unknown;
  try {
    rawDoc = yaml.parse(rawText, { maxAliasCount: 100 });
  } catch (err) {
    throw new InputFileError(
      `Malformed YAML/JSON in OpenAPI ${sourceLabel}: ${(err as Error).message}`,
    );
  }

  if (!isRecord(rawDoc)) {
    throw new InputFileError(`Invalid OpenAPI ${sourceLabel}: expected a top-level object.`);
  }

  assertNoExternalRefs(rawDoc);

  const valRes = await validate(rawDoc);
  if (!valRes.valid) {
    const firstErr = valRes.errors[0];
    const detail = firstErr ? firstErr.message : 'OpenAPI validation error';
    throw new InputFileError(`Invalid OpenAPI specification (${detail}).`);
  }

  const derefRes = dereference(rawDoc);
  if (derefRes.errors && derefRes.errors.length > 0) {
    throw new InputFileError(
      `Failed to resolve OpenAPI $ref pointers: ${derefRes.errors[0]?.message ?? 'unknown error'}.`,
    );
  }

  const spec = derefRes.schema ?? derefRes.specification ?? rawDoc;
  const specVersion =
    typeof spec['openapi'] === 'string'
      ? spec['openapi']
      : typeof spec['swagger'] === 'string'
        ? spec['swagger']
        : 'unknown';
  const info = isRecord(spec['info']) ? spec['info'] : null;
  const title = info && typeof info['title'] === 'string' ? info['title'] : null;

  const warnings: string[] = [];
  if (isRecord(spec['webhooks']) && Object.keys(spec['webhooks']).length > 0) {
    warnings.push(
      'OpenAPI document declares webhooks; webhooks are informational only and skipped by HTTP endpoint mapping.',
    );
  }

  const schemes: Record<string, OpenApiSecuritySchemeInfo> = {};
  const components = isRecord(spec['components']) ? spec['components'] : null;
  const rawSchemes =
    components && isRecord(components['securitySchemes']) ? components['securitySchemes'] : null;
  if (rawSchemes) {
    for (const [name, def] of Object.entries(rawSchemes)) {
      if (!isRecord(def)) continue;
      const schemeType = typeof def['type'] === 'string' ? def['type'] : 'unknown';
      const entry: OpenApiSecuritySchemeInfo = { name, type: schemeType };
      if (typeof def['scheme'] === 'string') entry.scheme = def['scheme'];
      if (typeof def['in'] === 'string') entry.in = def['in'];
      if (typeof def['name'] === 'string') entry.headerOrQueryName = def['name'];
      schemes[name] = entry;
    }
  }

  const globalSecurity = normalizeSecurityArray(spec['security']);
  const hasGlobalSecurity = Array.isArray(spec['security']);

  const operations: OpenApiOperationInfo[] = [];
  const byOperationId = new Map<string, OpenApiOperationInfo>();
  const byMethodPath = new Map<string, OpenApiOperationInfo>();
  const missingOpIds: string[] = [];

  const paths = isRecord(spec['paths']) ? spec['paths'] : {};
  for (const [pathTemplate, pathItemRaw] of Object.entries(paths)) {
    if (!isRecord(pathItemRaw)) continue;
    const sharedParams: unknown[] = Array.isArray(pathItemRaw['parameters'])
      ? (pathItemRaw['parameters'] as unknown[])
      : [];

    for (const { lower, upper } of SUPPORTED_HTTP_VERBS) {
      const opRaw = pathItemRaw[lower];
      if (!isRecord(opRaw)) continue;

      const operationId =
        typeof opRaw['operationId'] === 'string' && opRaw['operationId'].trim().length > 0
          ? opRaw['operationId'].trim()
          : null;

      if (!operationId) {
        missingOpIds.push(`${upper} ${pathTemplate}`);
      } else if (byOperationId.has(operationId)) {
        const prev = byOperationId.get(operationId);
        throw new InputFileError(
          `Duplicate OpenAPI operationId "${operationId}" found on ${prev?.method ?? ''} ${prev?.pathTemplate ?? ''} and ${upper} ${pathTemplate}.`,
        );
      }

      const opParams: unknown[] = Array.isArray(opRaw['parameters'])
        ? (opRaw['parameters'] as unknown[])
        : [];
      const mergedParams = new Map<string, { in: string; required: boolean; name: string }>();
      for (const rawP of [...sharedParams, ...opParams]) {
        if (!isRecord(rawP)) continue;
        const pName = typeof rawP['name'] === 'string' ? rawP['name'] : '';
        const pIn = typeof rawP['in'] === 'string' ? rawP['in'] : '';
        if (!pName || !pIn) continue;
        const required = pIn === 'path' || rawP['required'] === true;
        mergedParams.set(`${pIn}:${pName}`, { in: pIn, required, name: pName });
      }

      const requiredPathParams: string[] = [];
      const requiredQueryParams: string[] = [];
      for (const p of mergedParams.values()) {
        if (p.in === 'path' && p.required) requiredPathParams.push(p.name);
        if (p.in === 'query' && p.required) requiredQueryParams.push(p.name);
      }

      const hasExplicitOverride = Array.isArray(opRaw['security']);
      const effectiveSecurity = hasExplicitOverride
        ? normalizeSecurityArray(opRaw['security'])
        : hasGlobalSecurity
          ? globalSecurity
          : [];
      const allowsAnonymous =
        effectiveSecurity.length === 0 ||
        effectiveSecurity.some((reqObj) => Object.keys(reqObj).length === 0);

      const tags = Array.isArray(opRaw['tags'])
        ? opRaw['tags'].filter((t): t is string => typeof t === 'string')
        : [];

      const opInfo: OpenApiOperationInfo = {
        method: upper,
        pathTemplate,
        operationId,
        tags,
        requiredPathParams: requiredPathParams.sort(),
        requiredQueryParams: requiredQueryParams.sort(),
        securityRequirements: effectiveSecurity,
        hasExplicitSecurityOverride: hasExplicitOverride,
        allowsAnonymous,
      };

      operations.push(opInfo);
      if (operationId) {
        byOperationId.set(operationId, opInfo);
      }
      byMethodPath.set(`${upper} ${pathTemplate}`, opInfo);
    }
  }

  if (missingOpIds.length > 0) {
    warnings.push(
      `${String(missingOpIds.length)} OpenAPI operation(s) lack an operationId (e.g. ${missingOpIds.slice(0, 3).join(', ')}); policies can reference them via explicit method + path.`,
    );
  }

  return {
    specVersion,
    title,
    schemes,
    operations,
    byOperationId,
    byMethodPath,
    warnings,
  };
}

export async function loadOpenApiFile(rawPath: string): Promise<{
  resolvedPath: string;
  fileName: string;
  index: OpenApiOperationIndex;
}> {
  const loaded = readBoundedTextFile(rawPath, 'OpenAPI', DEFAULT_OPENAPI_MAX_BYTES);
  const index = await parseOpenApiContent(loaded.content, `"${rawPath}"`);
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    index,
  };
}
