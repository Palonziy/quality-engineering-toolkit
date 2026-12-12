import path from 'node:path';
import yaml from 'yaml';
import { collectAuthEnvVars } from '../auth/auth-provider.js';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import type {
  AssertionRule,
  AuthConfig,
  CleanupOperationConfig,
  ConcurrentOperationConfig,
  HttpRequestSpec,
  InvariantRuleConfig,
  RacePolicyDocument,
  ReconcileConfig,
  SetupStepConfig,
  StateCheckConfig,
} from '../domain/types.js';
import {
  DEFAULT_BODY_MAX_BYTES,
  DEFAULT_CONFIG_MAX_BYTES,
  readBoundedTextFile,
  resolveContainedFilePath,
} from '../input/file-reader.js';
import { looksLikeLiteralSecret, SENSITIVE_HEADER_NAMES } from '../security/redaction.js';
import { isProductionHostname } from '../security/safety-guards.js';
import { readOwnEnv, resolveEnvPlaceholders, type EnvResolutionContext } from './env-resolver.js';
import {
  AllowedEnvironmentSchema,
  RawRacePolicySchema,
  type RawAssertionRule,
} from './policy-schema.js';
import { BUILTIN_TEMPLATE_VARS } from './template-vars.js';

export interface LoadedPolicyResult {
  resolvedPath: string;
  fileName: string;
  policyBaseDir: string;
  policy: RacePolicyDocument;
  requiredEnvVars: string[];
  protectedPaths: string[];
  secretValues: string[];
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function deepMergeConfig(
  base: Record<string, unknown>,
  overlay: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [key, val] of Object.entries(overlay)) {
    if (val === undefined) continue;
    const prev = out[key];
    if (isPlainRecord(prev) && isPlainRecord(val)) {
      out[key] = deepMergeConfig(prev, val);
    } else {
      out[key] = val;
    }
  }
  return out;
}

function resolveExtendsLayers(
  rawObj: Record<string, unknown>,
  baseDir: string,
  env: Record<string, string | undefined>,
  protectedPaths: string[],
  visited: Set<string>,
  depth = 0,
): Record<string, unknown> {
  if (depth > 5) {
    throw new CliUsageError('Exceeded maximum "extends" inheritance depth (5).');
  }
  const rawExtends = rawObj['extends'];
  if (rawExtends === undefined) return rawObj;

  const extList =
    typeof rawExtends === 'string'
      ? [rawExtends]
      : Array.isArray(rawExtends)
        ? rawExtends.filter((x): x is string => typeof x === 'string')
        : null;
  if (!extList || extList.length === 0) {
    throw new InputFileError('"extends" must be a non-empty path string or array of path strings.');
  }

  let merged: Record<string, unknown> = {};
  for (const extPath of extList) {
    const resolvedEnvPath = extPath.replace(
      /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
      (_m, k: string) => readOwnEnv(env, k) ?? '',
    );
    let containedExt: string;
    try {
      containedExt = resolveContainedFilePath(resolvedEnvPath, baseDir, 'extends');
    } catch (err) {
      if (err instanceof InputFileError && err.message.startsWith('Disallowed ')) {
        throw new CliUsageError(err.message);
      }
      throw err;
    }
    if (visited.has(containedExt)) {
      throw new CliUsageError(`Cyclic "extends" reference detected: "${extPath}".`);
    }
    visited.add(containedExt);
    protectedPaths.push(containedExt);

    const loadedExt = readBoundedTextFile(
      containedExt,
      'Extended policy',
      DEFAULT_CONFIG_MAX_BYTES,
    );
    let extParsed: unknown;
    try {
      extParsed = yaml.parse(loadedExt.content, { maxAliasCount: 250, uniqueKeys: true });
    } catch (err) {
      throw new InputFileError(
        `Malformed YAML/JSON in extended policy "${extPath}": ${(err as Error).message}`,
      );
    }
    if (!isPlainRecord(extParsed)) {
      throw new InputFileError(`Invalid extended policy "${extPath}": expected YAML/JSON object.`);
    }
    const resolvedExtObj = resolveExtendsLayers(
      extParsed,
      path.dirname(containedExt),
      env,
      protectedPaths,
      new Set(visited),
      depth + 1,
    );
    merged = deepMergeConfig(merged, resolvedExtObj);
  }
  return deepMergeConfig(merged, rawObj);
}

function applyDefaultsToMergedLayer(merged: Record<string, unknown>): Record<string, unknown> {
  const defaults = merged['defaults'];
  if (!isPlainRecord(defaults)) return merged;

  const out: Record<string, unknown> = { ...merged };
  const defConcurrency = defaults['concurrency'];
  if (isPlainRecord(defConcurrency) && isPlainRecord(out['scenario'])) {
    const scenario = { ...out['scenario'] };
    const existingConc = isPlainRecord(scenario['concurrency']) ? scenario['concurrency'] : {};
    scenario['concurrency'] = { ...defConcurrency, ...existingConc };
    out['scenario'] = scenario;
  }

  const defGate = defaults['qualityGate'];
  if (isPlainRecord(defGate)) {
    const existingGate = isPlainRecord(out['qualityGate']) ? out['qualityGate'] : {};
    out['qualityGate'] = { ...defGate, ...existingGate };
  }
  return out;
}

function assertNotProductionEnvironment(
  rawEnv: string,
  baseUrl: string,
  nonProductionHosts: ReadonlyArray<string>,
): void {
  const envLower = rawEnv.trim().toLowerCase();
  if (/^prod(?:uction)?(?:[-_].*)?$/.test(envLower)) {
    throw new CliUsageError(
      `Safety refusal: target.environment="${rawEnv}" looks like production. raceguard refuses to target production environments.`,
    );
  }
  const envCheck = AllowedEnvironmentSchema.safeParse(envLower);
  if (!envCheck.success) {
    throw new CliUsageError(
      `Invalid target.environment "${rawEnv}". Allowed environments: local, dev, development, test, ci, staging, sandbox.`,
    );
  }
  let parsedHost: string;
  try {
    parsedHost = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    throw new CliUsageError(`Invalid target.baseUrl "${baseUrl}". Expected valid http(s) URL.`);
  }
  if (isProductionHostname(parsedHost, nonProductionHosts)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${parsedHost}" matches production naming pattern. If this host is not production, list it under safety.nonProductionHosts.`,
    );
  }
}

function cleanAssertionRule(r: RawAssertionRule): AssertionRule {
  return {
    ...(r.path !== undefined ? { path: r.path } : {}),
    ...(r.header !== undefined ? { header: r.header } : {}),
    ...(r.equals !== undefined ? { equals: r.equals } : {}),
    ...(r.notEquals !== undefined ? { notEquals: r.notEquals } : {}),
    ...(r.in !== undefined ? { in: r.in } : {}),
    ...(r.notIn !== undefined ? { notIn: r.notIn } : {}),
    ...(r.exists !== undefined ? { exists: r.exists } : {}),
    ...(r.absent !== undefined ? { absent: r.absent } : {}),
    ...(r.gt !== undefined ? { gt: r.gt } : {}),
    ...(r.gte !== undefined ? { gte: r.gte } : {}),
    ...(r.lt !== undefined ? { lt: r.lt } : {}),
    ...(r.lte !== undefined ? { lte: r.lte } : {}),
    ...(r.arrayLengthMin !== undefined ? { arrayLengthMin: r.arrayLengthMin } : {}),
    ...(r.arrayLengthMax !== undefined ? { arrayLengthMax: r.arrayLengthMax } : {}),
    ...(r.containsItem !== undefined
      ? {
          containsItem: {
            ...(r.containsItem.path !== undefined ? { path: r.containsItem.path } : {}),
            ...(r.containsItem.equals !== undefined ? { equals: r.containsItem.equals } : {}),
            ...(r.containsItem.fields !== undefined ? { fields: r.containsItem.fields } : {}),
          },
        }
      : {}),
    ...(r.everyItem !== undefined ? { everyItem: r.everyItem } : {}),
  };
}

function resolveHeadersMap(
  raw: Record<string, string> | undefined,
  label: string,
  envCtx: EnvResolutionContext,
  deferred: ReadonlySet<string>,
): Record<string, string> | undefined {
  if (!raw) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const resolved = resolveEnvPlaceholders(v, envCtx, deferred);
    if (looksLikeLiteralSecret(resolved) || SENSITIVE_HEADER_NAMES.has(k.toLowerCase())) {
      throw new CliUsageError(
        `${label}.headers.${k} cannot contain credentials or sensitive auth headers; configure "auth" instead.`,
      );
    }
    out[k] = resolved;
  }
  return out;
}

function resolveQueryMap(
  raw: Record<string, string> | undefined,
  label: string,
  envCtx: EnvResolutionContext,
  deferred: ReadonlySet<string>,
): Record<string, string> | undefined {
  if (!raw) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const resolved = resolveEnvPlaceholders(v, envCtx, deferred);
    if (looksLikeLiteralSecret(resolved)) {
      throw new CliUsageError(`${label}.query.${k} resolved to a literal secret.`);
    }
    out[k] = resolved;
  }
  return out;
}

function resolveAnyEnvPlaceholders(
  val: unknown,
  envCtx: EnvResolutionContext,
  deferred: ReadonlySet<string>,
): unknown {
  if (typeof val === 'string') return resolveEnvPlaceholders(val, envCtx, deferred);
  if (Array.isArray(val))
    return val.map((item) => resolveAnyEnvPlaceholders(item, envCtx, deferred));
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = resolveAnyEnvPlaceholders(v, envCtx, deferred);
    }
    return out;
  }
  return val;
}

function resolveRequestSpec(
  rawSpec: {
    method: HttpRequestSpec['method'];
    path: string;
    timeoutMs?: number | undefined;
    auth?: string | undefined;
    headers?: Record<string, string> | undefined;
    query?: Record<string, string> | undefined;
    body?: unknown;
    bodyFile?: string | undefined;
  },
  defaultTimeoutMs: number,
  label: string,
  cleanAuth: Record<string, AuthConfig>,
  baseDir: string,
  envCtx: EnvResolutionContext,
  deferredVars: ReadonlySet<string>,
  protectedPaths: string[],
): HttpRequestSpec {
  if (rawSpec.auth && !cleanAuth[rawSpec.auth]) {
    throw new CliUsageError(`${label} references unknown auth profile "${rawSpec.auth}".`);
  }
  let body = rawSpec.body;
  if (rawSpec.bodyFile) {
    let containedPath: string;
    try {
      containedPath = resolveContainedFilePath(rawSpec.bodyFile, baseDir, `${label}.bodyFile`);
    } catch (err) {
      if (err instanceof InputFileError && err.message.startsWith('Disallowed ')) {
        throw new CliUsageError(err.message);
      }
      throw err;
    }
    const loadedBody = readBoundedTextFile(
      containedPath,
      `${label} bodyFile`,
      DEFAULT_BODY_MAX_BYTES,
    );
    protectedPaths.push(loadedBody.resolvedPath);
    try {
      body = JSON.parse(loadedBody.content);
    } catch (err) {
      throw new InputFileError(
        `Invalid JSON in ${label}.bodyFile "${rawSpec.bodyFile}": ${(err as Error).message}`,
      );
    }
  }
  const headers = resolveHeadersMap(rawSpec.headers, label, envCtx, deferredVars);
  const query = resolveQueryMap(rawSpec.query, label, envCtx, deferredVars);

  return {
    method: rawSpec.method,
    path: resolveEnvPlaceholders(rawSpec.path, envCtx, deferredVars),
    timeoutMs: rawSpec.timeoutMs ?? defaultTimeoutMs,
    ...(rawSpec.auth !== undefined ? { auth: rawSpec.auth } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(query !== undefined ? { query } : {}),
    ...(body !== undefined ? { body: resolveAnyEnvPlaceholders(body, envCtx, deferredVars) } : {}),
    ...(rawSpec.bodyFile !== undefined ? { bodyFile: rawSpec.bodyFile } : {}),
  };
}

export function parseRacePolicyContent(
  rawText: string,
  sourceLabel: string,
  env: Record<string, string | undefined> = process.env,
  options: { baseDir?: string; protectedPaths?: string[] } = {},
): {
  policyBaseDir: string;
  policy: RacePolicyDocument;
  requiredEnvVars: string[];
  protectedPaths: string[];
  secretValues: string[];
} {
  let rawData: unknown;
  try {
    rawData = yaml.parse(rawText, { maxAliasCount: 250, uniqueKeys: true });
  } catch (err) {
    throw new InputFileError(
      `Malformed YAML/JSON in policy ${sourceLabel}: ${(err as Error).message}`,
    );
  }
  if (!isPlainRecord(rawData)) {
    throw new InputFileError(`Invalid policy ${sourceLabel}: expected a YAML/JSON object.`);
  }

  const baseDir = options.baseDir ?? process.cwd();
  const protectedPaths = [...(options.protectedPaths ?? [])];
  const visitedExtends = new Set<string>(protectedPaths);
  const mergedLayer = applyDefaultsToMergedLayer(
    resolveExtendsLayers(rawData, baseDir, env, protectedPaths, visitedExtends),
  );

  const parsed = RawRacePolicySchema.safeParse(mergedLayer);
  if (!parsed.success) {
    const formattedIssues = parsed.error.issues
      .slice(0, 5)
      .map((iss) => {
        const loc = iss.path.length > 0 ? iss.path.join('.') : 'root';
        return `${loc}: ${iss.message}`;
      })
      .join('; ');
    const msg = formattedIssues || 'schema validation failed';
    if (msg.includes('literal secret') || msg.includes('allowedHosts')) {
      throw new CliUsageError(`Policy validation blocked (${msg}).`);
    }
    throw new InputFileError(`Invalid policy schema (${msg}).`);
  }

  const raw = parsed.data;
  const resolvedValues: string[] = [];
  const envCtx: EnvResolutionContext = {
    env,
    missingVars: new Set<string>(),
    resolvedValues,
  };
  const defaultTimeoutMs = raw.scenario.concurrency.requestTimeoutMs;

  const deferredVars = new Set<string>(BUILTIN_TEMPLATE_VARS);
  for (const step of raw.scenario.setup ?? []) {
    for (const k of Object.keys(step.extract ?? {})) deferredVars.add(k);
  }
  for (const k of Object.keys(raw.scenario.initialState?.extract ?? {})) deferredVars.add(k);
  for (const k of Object.keys(raw.scenario.operation.extract ?? {})) deferredVars.add(k);
  for (const k of Object.keys(raw.scenario.finalState?.extract ?? {})) deferredVars.add(k);
  for (const wd of raw.scenario.operation.workerData ?? []) {
    for (const k of Object.keys(wd)) deferredVars.add(k);
  }

  const resolvedBaseUrl = resolveEnvPlaceholders(raw.target.baseUrl, envCtx).trim();
  const normalizedAllowedHosts = raw.safety.allowedHosts.map((h) =>
    resolveEnvPlaceholders(h, envCtx).trim().toLowerCase(),
  );

  const nonProductionHosts = (raw.safety.nonProductionHosts ?? []).map((h) =>
    resolveEnvPlaceholders(h, envCtx).trim().toLowerCase(),
  );

  const cleanAuth: Record<string, AuthConfig> = {};
  for (const [authName, rawAuth] of Object.entries(raw.auth)) {
    if (rawAuth.type === 'oauth2ClientCredentials') {
      cleanAuth[authName] = {
        type: 'oauth2ClientCredentials',
        tokenUrl: resolveEnvPlaceholders(rawAuth.tokenUrl, envCtx).trim(),
        clientIdEnv: rawAuth.clientIdEnv,
        clientSecretEnv: rawAuth.clientSecretEnv,
        ...(rawAuth.scope !== undefined ? { scope: rawAuth.scope } : {}),
        ...(rawAuth.audience !== undefined ? { audience: rawAuth.audience } : {}),
      };
    } else if (rawAuth.type === 'login') {
      cleanAuth[authName] = {
        type: 'login',
        url: resolveEnvPlaceholders(rawAuth.url, envCtx).trim(),
        ...(rawAuth.method !== undefined ? { method: rawAuth.method } : {}),
        ...(rawAuth.headers !== undefined ? { headers: rawAuth.headers } : {}),
        ...(rawAuth.body !== undefined ? { body: rawAuth.body } : {}),
        ...(rawAuth.tokenJsonPath !== undefined ? { tokenJsonPath: rawAuth.tokenJsonPath } : {}),
        ...(rawAuth.headerName !== undefined ? { headerName: rawAuth.headerName } : {}),
        ...(rawAuth.tokenPrefix !== undefined ? { tokenPrefix: rawAuth.tokenPrefix } : {}),
        ...(rawAuth.captureCookies !== undefined ? { captureCookies: rawAuth.captureCookies } : {}),
      };
    } else {
      cleanAuth[authName] = rawAuth;
    }
  }

  const cleanSetup: SetupStepConfig[] = (raw.scenario.setup ?? []).map((rs, idx) => {
    const label = rs.name ? `scenario.setup[${rs.name}]` : `scenario.setup[${String(idx)}]`;
    const reqSpec = resolveRequestSpec(
      rs,
      defaultTimeoutMs,
      label,
      cleanAuth,
      baseDir,
      envCtx,
      deferredVars,
      protectedPaths,
    );
    return {
      ...(rs.name !== undefined ? { name: rs.name } : {}),
      ...reqSpec,
      expectedStatus: rs.expectedStatus,
      ...(rs.extract !== undefined ? { extract: rs.extract } : {}),
    };
  });

  const cleanInitialState: StateCheckConfig | undefined = raw.scenario.initialState
    ? {
        request: resolveRequestSpec(
          raw.scenario.initialState.request,
          defaultTimeoutMs,
          'scenario.initialState.request',
          cleanAuth,
          baseDir,
          envCtx,
          deferredVars,
          protectedPaths,
        ),
        expectedStatus: raw.scenario.initialState.expectedStatus,
        ...(raw.scenario.initialState.settleDelayMs !== undefined
          ? { settleDelayMs: raw.scenario.initialState.settleDelayMs }
          : {}),
        ...(raw.scenario.initialState.poll !== undefined
          ? { poll: raw.scenario.initialState.poll }
          : {}),
        ...(raw.scenario.initialState.extract !== undefined
          ? { extract: raw.scenario.initialState.extract }
          : {}),
        assertions: raw.scenario.initialState.assertions.map(cleanAssertionRule),
      }
    : undefined;

  for (const poolAuth of raw.scenario.operation.authPool ?? []) {
    if (!cleanAuth[poolAuth]) {
      throw new CliUsageError(
        `scenario.operation.authPool references unknown auth profile "${poolAuth}".`,
      );
    }
  }

  const opReq = resolveRequestSpec(
    raw.scenario.operation,
    defaultTimeoutMs,
    'scenario.operation',
    cleanAuth,
    baseDir,
    envCtx,
    deferredVars,
    protectedPaths,
  );
  const cleanOperation: ConcurrentOperationConfig = {
    ...opReq,
    ...(raw.scenario.operation.readOnly !== undefined
      ? { readOnly: raw.scenario.operation.readOnly }
      : {}),
    ...(raw.scenario.operation.authPool !== undefined
      ? { authPool: raw.scenario.operation.authPool }
      : {}),
    ...(raw.scenario.operation.workerData !== undefined
      ? { workerData: raw.scenario.operation.workerData }
      : {}),
    expectedSuccessStatuses: raw.scenario.operation.expectedSuccessStatuses,
    expectedConflictStatuses: raw.scenario.operation.expectedConflictStatuses,
    ...(raw.scenario.operation.idempotency !== undefined
      ? {
          idempotency: {
            mode: raw.scenario.operation.idempotency.mode,
            headerName: raw.scenario.operation.idempotency.headerName,
            ...(raw.scenario.operation.idempotency.bodyField !== undefined
              ? { bodyField: raw.scenario.operation.idempotency.bodyField }
              : {}),
            ...(raw.scenario.operation.idempotency.mutateField !== undefined
              ? { mutateField: raw.scenario.operation.idempotency.mutateField }
              : {}),
          },
        }
      : {}),
    ...(raw.scenario.operation.extract !== undefined
      ? { extract: raw.scenario.operation.extract }
      : {}),
  };

  const cleanReconcile: ReconcileConfig | undefined = raw.scenario.reconcile
    ? {
        request: resolveRequestSpec(
          raw.scenario.reconcile.request,
          defaultTimeoutMs,
          'scenario.reconcile.request',
          cleanAuth,
          baseDir,
          envCtx,
          deferredVars,
          protectedPaths,
        ),
        expectedStatus: raw.scenario.reconcile.expectedStatus,
        ...(raw.scenario.reconcile.settleDelayMs !== undefined
          ? { settleDelayMs: raw.scenario.reconcile.settleDelayMs }
          : {}),
        ...(raw.scenario.reconcile.poll !== undefined ? { poll: raw.scenario.reconcile.poll } : {}),
        ...(raw.scenario.reconcile.effectCountPath !== undefined
          ? { effectCountPath: raw.scenario.reconcile.effectCountPath }
          : {}),
        ...(raw.scenario.reconcile.expectSingleEffect !== undefined
          ? { expectSingleEffect: raw.scenario.reconcile.expectSingleEffect }
          : {}),
      }
    : undefined;

  const cleanFinalState: StateCheckConfig | undefined = raw.scenario.finalState
    ? {
        request: resolveRequestSpec(
          raw.scenario.finalState.request,
          defaultTimeoutMs,
          'scenario.finalState.request',
          cleanAuth,
          baseDir,
          envCtx,
          deferredVars,
          protectedPaths,
        ),
        expectedStatus: raw.scenario.finalState.expectedStatus,
        ...(raw.scenario.finalState.settleDelayMs !== undefined
          ? { settleDelayMs: raw.scenario.finalState.settleDelayMs }
          : {}),
        ...(raw.scenario.finalState.poll !== undefined
          ? { poll: raw.scenario.finalState.poll }
          : {}),
        ...(raw.scenario.finalState.extract !== undefined
          ? { extract: raw.scenario.finalState.extract }
          : {}),
        assertions: raw.scenario.finalState.assertions.map(cleanAssertionRule),
      }
    : undefined;

  let cleanCleanup: CleanupOperationConfig | undefined;
  if (raw.scenario.cleanup) {
    const rc = raw.scenario.cleanup;
    if (rc.auth && !cleanAuth[rc.auth]) {
      throw new CliUsageError(`scenario.cleanup references unknown auth profile "${rc.auth}".`);
    }
    const headers = resolveHeadersMap(rc.headers, 'scenario.cleanup', envCtx, deferredVars);
    const query = resolveQueryMap(rc.query, 'scenario.cleanup', envCtx, deferredVars);
    cleanCleanup = {
      enabled: rc.enabled,
      method: rc.method,
      path: resolveEnvPlaceholders(rc.path, envCtx, deferredVars),
      timeoutMs: rc.timeoutMs,
      ...(rc.auth !== undefined ? { auth: rc.auth } : {}),
      ...(headers !== undefined ? { headers } : {}),
      ...(query !== undefined ? { query } : {}),
      expectedStatus: rc.expectedStatus,
    };
  }

  const cleanInvariants: InvariantRuleConfig[] = raw.scenario.invariants.map((inv) => {
    if (inv.type === 'json-assertion') {
      return {
        name: inv.name,
        type: 'json-assertion',
        ...(inv.source !== undefined ? { source: inv.source } : {}),
        assertion: cleanAssertionRule(inv.assertion),
      };
    }
    return inv as InvariantRuleConfig;
  });

  const requiredEnvVars = collectAuthEnvVars(cleanAuth);
  for (const v of requiredEnvVars) {
    const value = readOwnEnv(env, v);
    if (value === undefined || value.trim() === '') {
      envCtx.missingVars.add(v);
    }
  }
  if (envCtx.missingVars.size > 0) {
    throw new CliUsageError(
      `Missing required environment variable(s): ${Array.from(envCtx.missingVars).sort().join(', ')}.`,
    );
  }

  assertNotProductionEnvironment(raw.target.environment, resolvedBaseUrl, nonProductionHosts);

  const resolveSafeTlsPath = (
    rawTlsPath: string | undefined,
    tlsField: string,
  ): string | undefined => {
    if (rawTlsPath === undefined) return undefined;
    try {
      const resolvedTls = resolveContainedFilePath(rawTlsPath, baseDir, `safety.tls.${tlsField}`);
      protectedPaths.push(resolvedTls);
      return resolvedTls;
    } catch (err) {
      if (err instanceof InputFileError && err.message.startsWith('Disallowed ')) {
        throw new CliUsageError(err.message);
      }
      throw err;
    }
  };
  const resolvedCaFile = resolveSafeTlsPath(raw.safety.tls?.caFile, 'caFile');
  const resolvedCertFile = resolveSafeTlsPath(raw.safety.tls?.certFile, 'certFile');
  const resolvedKeyFile = resolveSafeTlsPath(raw.safety.tls?.keyFile, 'keyFile');

  const policy: RacePolicyDocument = {
    version: 1,
    target: {
      baseUrl: resolvedBaseUrl,
      environment: raw.target.environment
        .trim()
        .toLowerCase() as RacePolicyDocument['target']['environment'],
    },
    safety: {
      allowedHosts: normalizedAllowedHosts,
      allowPrivateNetworkHosts: raw.safety.allowPrivateNetworkHosts,
      allowHttpInsecure: raw.safety.allowHttpInsecure,
      followRedirects: raw.safety.followRedirects,
      maxWorkers: raw.safety.maxWorkers,
      maxTotalRequests: raw.safety.maxTotalRequests,
      maxResponseBytes: raw.safety.maxResponseBytes,
      ...(nonProductionHosts.length > 0 ? { nonProductionHosts } : {}),
      ...(raw.safety.tls !== undefined
        ? {
            tls: {
              ...(resolvedCaFile !== undefined ? { caFile: resolvedCaFile } : {}),
              ...(resolvedCertFile !== undefined ? { certFile: resolvedCertFile } : {}),
              ...(resolvedKeyFile !== undefined ? { keyFile: resolvedKeyFile } : {}),
              ...(raw.safety.tls.rejectUnauthorized !== undefined
                ? { rejectUnauthorized: raw.safety.tls.rejectUnauthorized }
                : {}),
            },
          }
        : {}),
    },
    auth: cleanAuth,
    scenario: {
      id: raw.scenario.id,
      ...(raw.scenario.description !== undefined ? { description: raw.scenario.description } : {}),
      concurrency: {
        ...raw.scenario.concurrency,
        // The barrier deadline is separate from the request timeout: a participant that
        // cannot be staged is reported as such instead of consuming the request timeout.
        barrierTimeoutMs:
          raw.scenario.concurrency.barrierTimeoutMs ??
          Math.min(5000, raw.scenario.concurrency.requestTimeoutMs),
      },
      ...(cleanSetup.length > 0 ? { setup: cleanSetup } : {}),
      ...(cleanInitialState !== undefined ? { initialState: cleanInitialState } : {}),
      operation: cleanOperation,
      ...(cleanReconcile !== undefined ? { reconcile: cleanReconcile } : {}),
      ...(cleanFinalState !== undefined ? { finalState: cleanFinalState } : {}),
      invariants: cleanInvariants,
      ...(cleanCleanup !== undefined ? { cleanup: cleanCleanup } : {}),
    },
    qualityGate: raw.qualityGate,
  };

  return {
    policyBaseDir: baseDir,
    policy,
    requiredEnvVars,
    protectedPaths,
    secretValues: Array.from(new Set(resolvedValues)),
  };
}

export function loadRacePolicyFile(
  rawPath: string,
  env: Record<string, string | undefined> = process.env,
): LoadedPolicyResult {
  const loaded = readBoundedTextFile(rawPath, 'RaceGuard config', DEFAULT_CONFIG_MAX_BYTES);
  const parsed = parseRacePolicyContent(loaded.content, `"${rawPath}"`, env, {
    baseDir: path.dirname(loaded.resolvedPath),
    protectedPaths: [loaded.resolvedPath],
  });
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    policyBaseDir: parsed.policyBaseDir,
    policy: parsed.policy,
    requiredEnvVars: parsed.requiredEnvVars,
    protectedPaths: parsed.protectedPaths,
    secretValues: parsed.secretValues,
  };
}
