import fs from 'node:fs';
import path from 'node:path';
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

function extractServerBasePath(rawServers: unknown): string | null {
  if (!Array.isArray(rawServers) || rawServers.length === 0) {
    return null;
  }
  const first: unknown = (rawServers as unknown[])[0];
  if (!isRecord(first) || typeof first['url'] !== 'string') {
    return null;
  }
  const rawUrl = first['url'].trim();
  if (!rawUrl || rawUrl === '/') {
    return null;
  }
  if (rawUrl.startsWith('/')) {
    const clean = rawUrl.replace(/\/+$/, '');
    return clean || null;
  }
  try {
    // Handle templated hosts like https://{env}.example.com/api/v1 safely
    const sanitized = rawUrl.replace(/\{[^}]+\}/g, 'placeholder');
    const parsed = new URL(sanitized);
    const clean = parsed.pathname.replace(/\/+$/, '');
    return clean && clean !== '/' ? clean : null;
  } catch {
    return null;
  }
}

function resolvePointerInDoc(doc: unknown, jsonPointer: string): unknown {
  if (!jsonPointer || jsonPointer === '#') return doc;
  const trimmed = jsonPointer.replace(/^#\/?/, '');
  if (!trimmed) return doc;
  const segments = trimmed.split('/').map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur: unknown = doc;
  for (const seg of segments) {
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) {
        return undefined;
      }
      cur = cur[idx];
    } else if (isRecord(cur) && seg in cur) {
      cur = cur[seg];
    } else {
      return undefined;
    }
  }
  return cur;
}

const MAX_BUNDLED_NODES = 400_000;

interface BundleContext {
  /** Directory of the root specification; every referenced file must live inside it. */
  rootDir: string;
  fileCache: Map<string, unknown>;
  referencedFiles: Set<string>;
  remainingNodes: number;
}

function realPathOrSelf(target: string): string {
  try {
    return fs.realpathSync.native(target);
  } catch {
    return path.resolve(target);
  }
}

function isInsideDirectory(candidate: string, directory: string): boolean {
  const rel = path.relative(directory, candidate);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Inlines `$ref`s that point into sibling files. Internal `#/...` pointers found inside a
 * referenced file are resolved against *that* file (not the root document), relative file refs
 * are resolved against the referencing file's directory, and reference cycles are cut with an
 * empty schema. `#/...` pointers of the root document are left for the OpenAPI parser.
 */
function inlineLocalFileRefs(
  node: unknown,
  ctx: BundleContext,
  fileDir: string,
  currentFile: string | null,
  currentDoc: unknown,
  stack: readonly string[],
): unknown {
  if (!node || typeof node !== 'object') return node;
  ctx.remainingNodes -= 1;
  if (ctx.remainingNodes < 0) {
    throw new InputFileError(
      `OpenAPI local $ref bundling exceeded ${String(MAX_BUNDLED_NODES)} nodes; flatten the specification or reduce cross-file references.`,
    );
  }
  if (Array.isArray(node)) {
    return node.map((el) => inlineLocalFileRefs(el, ctx, fileDir, currentFile, currentDoc, stack));
  }

  const rec = node as Record<string, unknown>;
  if (typeof rec['$ref'] === 'string') {
    const ref = rec['$ref'].trim();
    if (ref.startsWith('#')) {
      if (currentFile !== null) {
        const key = `${currentFile}${ref}`;
        if (stack.includes(key)) return {};
        const target = resolvePointerInDoc(currentDoc, ref);
        if (target === undefined) {
          throw new InputFileError(
            `Unresolvable OpenAPI $ref "${ref}" inside "${path.basename(currentFile)}".`,
          );
        }
        return inlineLocalFileRefs(target, ctx, fileDir, currentFile, currentDoc, [...stack, key]);
      }
    } else {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(ref) || path.isAbsolute(ref.split('#')[0] ?? '')) {
        throw new InputFileError(
          `Disallowed external OpenAPI $ref "${ref}". Only local internal "#/" or relative sibling file $ref pointers are supported.`,
        );
      }
      const hashIdx = ref.indexOf('#');
      const relFile = hashIdx === -1 ? ref : ref.slice(0, hashIdx);
      const pointer = hashIdx === -1 ? '#' : ref.slice(hashIdx);
      if (!relFile || relFile.includes('\0')) {
        throw new InputFileError(`Invalid local OpenAPI $ref "${ref}".`);
      }
      const resolvedFile = path.resolve(fileDir, relFile);
      if (
        !isInsideDirectory(resolvedFile, ctx.rootDir) ||
        !isInsideDirectory(realPathOrSelf(resolvedFile), realPathOrSelf(ctx.rootDir))
      ) {
        throw new InputFileError(
          `Disallowed parent-directory OpenAPI $ref "${ref}" escaping spec directory.`,
        );
      }
      let targetDoc = ctx.fileCache.get(resolvedFile);
      if (targetDoc === undefined) {
        const loaded = readBoundedTextFile(resolvedFile, 'OpenAPI $ref', DEFAULT_OPENAPI_MAX_BYTES);
        try {
          targetDoc = yaml.parse(loaded.content, { maxAliasCount: 100 });
        } catch (err) {
          throw new InputFileError(
            `Malformed YAML/JSON in referenced OpenAPI file "${relFile}": ${(err as Error).message}`,
          );
        }
        ctx.fileCache.set(resolvedFile, targetDoc);
        ctx.referencedFiles.add(resolvedFile);
      }
      const key = `${resolvedFile}${pointer}`;
      if (stack.includes(key)) return {};
      const resolvedTarget = resolvePointerInDoc(targetDoc, pointer);
      if (resolvedTarget === undefined) {
        throw new InputFileError(`Unresolvable local OpenAPI $ref "${ref}".`);
      }
      return inlineLocalFileRefs(
        resolvedTarget,
        ctx,
        path.dirname(resolvedFile),
        resolvedFile,
        targetDoc,
        [...stack, key],
      );
    }
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rec)) {
    out[k] = inlineLocalFileRefs(v, ctx, fileDir, currentFile, currentDoc, stack);
  }
  return out;
}

function extractSwagger2BasePath(rawBasePath: unknown): string | null {
  if (typeof rawBasePath !== 'string') return null;
  const clean = rawBasePath.trim().replace(/\/+$/, '');
  if (!clean || clean === '/') return null;
  return clean.startsWith('/') ? clean : `/${clean}`;
}

export async function parseOpenApiContent(
  rawText: string,
  sourceLabel: string,
  options: { localBaseDir?: string; referencedFiles?: Set<string> } = {},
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

  const normalizedDoc = options.localBaseDir
    ? inlineLocalFileRefs(
        rawDoc,
        {
          rootDir: options.localBaseDir,
          fileCache: new Map<string, unknown>(),
          referencedFiles: options.referencedFiles ?? new Set<string>(),
          remainingNodes: MAX_BUNDLED_NODES,
        },
        options.localBaseDir,
        null,
        rawDoc,
        [],
      )
    : rawDoc;
  if (!isRecord(normalizedDoc)) {
    throw new InputFileError(`Invalid OpenAPI ${sourceLabel}: expected a top-level object.`);
  }
  assertNoExternalRefs(normalizedDoc);

  const valRes = await validate(normalizedDoc);
  if (!valRes.valid) {
    const firstErr = valRes.errors[0];
    const detail = firstErr ? firstErr.message : 'OpenAPI validation error';
    throw new InputFileError(`Invalid OpenAPI specification (${detail}).`);
  }

  const derefRes = dereference(normalizedDoc);
  if (derefRes.errors && derefRes.errors.length > 0) {
    throw new InputFileError(
      `Failed to resolve OpenAPI $ref pointers: ${derefRes.errors[0]?.message ?? 'unknown error'}.`,
    );
  }

  const spec = derefRes.schema ?? derefRes.specification ?? normalizedDoc;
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
  const isSwagger2 = typeof spec['swagger'] === 'string' && spec['swagger'].startsWith('2');
  // OpenAPI 3.x: components.securitySchemes; Swagger 2.0: top-level securityDefinitions.
  const rawSchemes =
    components && isRecord(components['securitySchemes'])
      ? components['securitySchemes']
      : isRecord(spec['securityDefinitions'])
        ? spec['securityDefinitions']
        : null;
  if (rawSchemes) {
    for (const [name, def] of Object.entries(rawSchemes)) {
      if (!isRecord(def)) continue;
      const rawType = typeof def['type'] === 'string' ? def['type'] : 'unknown';
      // Swagger 2.0 "basic" is the equivalent of OpenAPI 3 http/basic.
      const schemeType = isSwagger2 && rawType === 'basic' ? 'http' : rawType;
      const entry: OpenApiSecuritySchemeInfo = { name, type: schemeType };
      if (isSwagger2 && rawType === 'basic') entry.scheme = 'basic';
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

  const serverBasePath = isSwagger2
    ? extractSwagger2BasePath(spec['basePath'])
    : extractServerBasePath(spec['servers']);

  return {
    specVersion,
    title,
    serverBasePath,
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
  /** Absolute paths of sibling files pulled in through relative $ref pointers. */
  referencedPaths: string[];
}> {
  const loaded = readBoundedTextFile(rawPath, 'OpenAPI', DEFAULT_OPENAPI_MAX_BYTES);
  const referencedFiles = new Set<string>();
  const index = await parseOpenApiContent(loaded.content, `"${rawPath}"`, {
    localBaseDir: path.dirname(loaded.resolvedPath),
    referencedFiles,
  });
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    index,
    referencedPaths: Array.from(referencedFiles),
  };
}
