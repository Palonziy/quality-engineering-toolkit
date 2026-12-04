import path from 'node:path';
import yaml from 'yaml';
import { collectAuthEnvVars } from '../auth/auth-provider.js';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import type {
  AuthConfig,
  CleanupOperationConfig,
  ConsistencyPolicyDocument,
  ProbeAssertionRule,
  ReadProbeConfig,
  SetupStepConfig,
  WriteOperationConfig,
} from '../domain/types.js';
import {
  DEFAULT_BODY_MAX_BYTES,
  DEFAULT_CONFIG_MAX_BYTES,
  readBoundedTextFile,
  resolveContainedFilePath,
} from '../input/file-reader.js';
import { looksLikeLiteralSecret, SENSITIVE_HEADER_NAMES } from '../security/redaction.js';
import { resolveEnvPlaceholders, type EnvResolutionContext } from './env-resolver.js';
import {
  AllowedEnvironmentSchema,
  RawConsistencyPolicySchema,
  type RawProbeAssertionRule,
} from './policy-schema.js';
import { BUILTIN_TEMPLATE_VARS } from './template-vars.js';

export interface LoadedPolicyResult {
  resolvedPath: string;
  fileName: string;
  policy: ConsistencyPolicyDocument;
  requiredEnvVars: string[];
  protectedPaths: string[];
}

function assertNotProductionEnvironment(rawEnv: string, baseUrl: string): void {
  const envLower = rawEnv.trim().toLowerCase();
  if (/^prod(?:uction)?(?:[-_].*)?$/.test(envLower)) {
    throw new CliUsageError(
      `Safety refusal: target.environment="${rawEnv}" looks like production. api-consistency-probe refuses to run against production environments.`,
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
  if (/(?:^|\.)(?:prod|production)(?:\.|$)/i.test(parsedHost)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${parsedHost}" matches production naming pattern.`,
    );
  }
}

function cleanAssertionRule(r: RawProbeAssertionRule): ProbeAssertionRule {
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
    ...(r.timestampGte !== undefined ? { timestampGte: r.timestampGte } : {}),
    ...(r.monotonicIncrease !== undefined ? { monotonicIncrease: r.monotonicIncrease } : {}),
    ...(r.etagChanged !== undefined ? { etagChanged: r.etagChanged } : {}),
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
  if (typeof val === 'string') {
    return resolveEnvPlaceholders(val, envCtx, deferred);
  }
  if (Array.isArray(val)) {
    return val.map((item) => resolveAnyEnvPlaceholders(item, envCtx, deferred));
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = resolveAnyEnvPlaceholders(v, envCtx, deferred);
    }
    return out;
  }
  return val;
}

function validateProbeDependencies(probes: ReadProbeConfig[]): void {
  const byName = new Map<string, ReadProbeConfig>();
  for (const p of probes) {
    if (byName.has(p.name)) {
      throw new CliUsageError(`Duplicate probe name "${p.name}" in scenario.probes.`);
    }
    byName.set(p.name, p);
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();

  function dfs(name: string): void {
    if (visited.has(name)) return;
    if (visiting.has(name)) {
      throw new CliUsageError(`Cyclic dependency detected involving probe "${name}".`);
    }
    visiting.add(name);
    const probe = byName.get(name);
    for (const dep of probe?.dependsOn ?? []) {
      if (!byName.has(dep)) {
        throw new CliUsageError(`Probe "${name}" dependsOn unknown probe "${dep}".`);
      }
      dfs(dep);
    }
    visiting.delete(name);
    visited.add(name);
  }

  for (const name of byName.keys()) {
    dfs(name);
  }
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
  if (rawExtends === undefined) {
    return rawObj;
  }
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
      (_m, k: string) => env[k] ?? '',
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
  const defConsistency = defaults['consistency'];
  if (isPlainRecord(defConsistency) && isPlainRecord(out['scenario'])) {
    const scenario = { ...out['scenario'] };
    if (Array.isArray(scenario['probes'])) {
      scenario['probes'] = scenario['probes'].map((p: unknown): unknown => {
        if (!isPlainRecord(p)) return p;
        const probeConsistency = isPlainRecord(p['consistency']) ? p['consistency'] : {};
        return {
          ...p,
          consistency: { ...defConsistency, ...probeConsistency },
        };
      });
    }
    out['scenario'] = scenario;
  }

  const defGate = defaults['qualityGate'];
  if (isPlainRecord(defGate)) {
    const existingGate = isPlainRecord(out['qualityGate']) ? out['qualityGate'] : {};
    out['qualityGate'] = { ...defGate, ...existingGate };
  }
  return out;
}

export function parseConsistencyPolicyContent(
  rawText: string,
  sourceLabel: string,
  env: Record<string, string | undefined> = process.env,
  options: { baseDir?: string; protectedPaths?: string[] } = {},
): {
  policy: ConsistencyPolicyDocument;
  requiredEnvVars: string[];
  protectedPaths: string[];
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

  const parsed = RawConsistencyPolicySchema.safeParse(mergedLayer);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const loc = first && first.path.length > 0 ? first.path.join('.') : 'root';
    const msg = first ? `${loc}: ${first.message}` : 'schema validation failed';
    if (msg.includes('literal secret') || msg.includes('allowedHosts')) {
      throw new CliUsageError(`Policy validation blocked (${msg}).`);
    }
    throw new InputFileError(`Invalid policy schema (${msg}).`);
  }

  const raw = parsed.data;
  const envCtx: EnvResolutionContext = { env, missingVars: new Set<string>() };

  // Collect all runtime-extracted + built-in sample variables so they aren't flagged as missing env vars
  const deferredVars = new Set<string>(BUILTIN_TEMPLATE_VARS);
  for (const step of raw.scenario.setup ?? []) {
    for (const k of Object.keys(step.extract ?? {})) {
      deferredVars.add(k);
    }
  }
  for (const k of Object.keys(raw.scenario.write?.extract ?? {})) {
    deferredVars.add(k);
  }
  for (const p of raw.scenario.probes) {
    for (const k of Object.keys(p.extract ?? {})) {
      deferredVars.add(k);
    }
  }

  const resolvedBaseUrl = resolveEnvPlaceholders(raw.target.baseUrl, envCtx).trim();
  const normalizedAllowedHosts = raw.safety.allowedHosts.map((h) =>
    resolveEnvPlaceholders(h, envCtx).trim().toLowerCase(),
  );

  // Clean auth definitions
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

  // Validate optional setup steps (runs before scenario.write per sample)
  const cleanSetup: SetupStepConfig[] = (raw.scenario.setup ?? []).map((rs, idx) => {
    const stepLabel = rs.name ? `scenario.setup[${rs.name}]` : `scenario.setup[${String(idx)}]`;
    if (rs.auth && !cleanAuth[rs.auth]) {
      throw new CliUsageError(`${stepLabel} references unknown auth profile "${rs.auth}".`);
    }
    let stepBody = rs.body;
    if (rs.bodyFile) {
      let containedPath: string;
      try {
        containedPath = resolveContainedFilePath(rs.bodyFile, baseDir, `${stepLabel}.bodyFile`);
      } catch (err) {
        if (err instanceof InputFileError && err.message.startsWith('Disallowed ')) {
          throw new CliUsageError(err.message);
        }
        throw err;
      }
      const loadedBody = readBoundedTextFile(
        containedPath,
        'Setup bodyFile',
        DEFAULT_BODY_MAX_BYTES,
      );
      protectedPaths.push(loadedBody.resolvedPath);
      try {
        stepBody = JSON.parse(loadedBody.content);
      } catch (err) {
        throw new InputFileError(
          `Invalid JSON in ${stepLabel}.bodyFile "${rs.bodyFile}": ${(err as Error).message}`,
        );
      }
    }
    const headers = resolveHeadersMap(rs.headers, stepLabel, envCtx, deferredVars);
    const query = resolveQueryMap(rs.query, stepLabel, envCtx, deferredVars);
    return {
      ...(rs.name !== undefined ? { name: rs.name } : {}),
      method: rs.method,
      path: resolveEnvPlaceholders(rs.path, envCtx, deferredVars),
      timeoutMs: rs.timeoutMs,
      ...(rs.auth !== undefined ? { auth: rs.auth } : {}),
      ...(headers !== undefined ? { headers } : {}),
      ...(query !== undefined ? { query } : {}),
      ...(stepBody !== undefined
        ? { body: resolveAnyEnvPlaceholders(stepBody, envCtx, deferredVars) }
        : {}),
      ...(rs.bodyFile !== undefined ? { bodyFile: rs.bodyFile } : {}),
      expectedStatus: rs.expectedStatus,
      ...(rs.extract !== undefined ? { extract: rs.extract } : {}),
    };
  });

  // Validate write operation & optional bodyFile
  let cleanWrite: WriteOperationConfig | undefined;
  if (raw.scenario.write) {
    const rw = raw.scenario.write;
    if (rw.auth && !cleanAuth[rw.auth]) {
      throw new CliUsageError(`scenario.write references unknown auth profile "${rw.auth}".`);
    }
    let writeBody = rw.body;
    if (rw.bodyFile) {
      const baseDir = options.baseDir ?? process.cwd();
      let containedPath: string;
      try {
        containedPath = resolveContainedFilePath(rw.bodyFile, baseDir, 'scenario.write.bodyFile');
      } catch (err) {
        if (err instanceof InputFileError && err.message.startsWith('Disallowed ')) {
          throw new CliUsageError(err.message);
        }
        throw err;
      }
      const loadedBody = readBoundedTextFile(
        containedPath,
        'Write bodyFile',
        DEFAULT_BODY_MAX_BYTES,
      );
      protectedPaths.push(loadedBody.resolvedPath);
      try {
        writeBody = JSON.parse(loadedBody.content);
      } catch (err) {
        throw new InputFileError(
          `Invalid JSON in write.bodyFile "${rw.bodyFile}": ${(err as Error).message}`,
        );
      }
    }
    const headers = resolveHeadersMap(rw.headers, 'scenario.write', envCtx, deferredVars);
    const query = resolveQueryMap(rw.query, 'scenario.write', envCtx, deferredVars);
    cleanWrite = {
      enabled: rw.enabled,
      method: rw.method,
      path: resolveEnvPlaceholders(rw.path, envCtx, deferredVars),
      timeoutMs: rw.timeoutMs,
      ...(rw.auth !== undefined ? { auth: rw.auth } : {}),
      ...(headers !== undefined ? { headers } : {}),
      ...(query !== undefined ? { query } : {}),
      ...(writeBody !== undefined
        ? { body: resolveAnyEnvPlaceholders(writeBody, envCtx, deferredVars) }
        : {}),
      ...(rw.bodyFile !== undefined ? { bodyFile: rw.bodyFile } : {}),
      expectedStatus: rw.expectedStatus,
      ...(rw.extract !== undefined ? { extract: rw.extract } : {}),
    };
  }

  const cleanProbes: ReadProbeConfig[] = raw.scenario.probes.map((rp) => {
    if (rp.auth && !cleanAuth[rp.auth]) {
      throw new CliUsageError(`Probe "${rp.name}" references unknown auth profile "${rp.auth}".`);
    }
    const headers = resolveHeadersMap(rp.headers, `probe.${rp.name}`, envCtx, deferredVars);
    const query = resolveQueryMap(rp.query, `probe.${rp.name}`, envCtx, deferredVars);
    const defaultExpected = rp.expectAbsent ? [404, 410] : [200];

    return {
      name: rp.name,
      method: rp.method,
      path: resolveEnvPlaceholders(rp.path, envCtx, deferredVars),
      ...(rp.body !== undefined
        ? { body: resolveAnyEnvPlaceholders(rp.body, envCtx, deferredVars) }
        : {}),
      ...(rp.readOnly !== undefined ? { readOnly: rp.readOnly } : {}),
      ...(rp.auth !== undefined ? { auth: rp.auth } : {}),
      ...(headers !== undefined ? { headers } : {}),
      ...(query !== undefined ? { query } : {}),
      ...(rp.dependsOn !== undefined ? { dependsOn: rp.dependsOn } : {}),
      ...(rp.expectAbsent !== undefined ? { expectAbsent: rp.expectAbsent } : {}),
      expectedStatus: rp.expectedStatus ?? defaultExpected,
      ...(rp.extract !== undefined ? { extract: rp.extract } : {}),
      consistency: {
        maxStalenessMs: rp.consistency.maxStalenessMs,
        pollIntervalMs: rp.consistency.pollIntervalMs,
        backoffFactor: rp.consistency.backoffFactor,
        ...(rp.consistency.maxPollIntervalMs !== undefined
          ? { maxPollIntervalMs: rp.consistency.maxPollIntervalMs }
          : {}),
        requestTimeoutMs: rp.consistency.requestTimeoutMs,
        overallTimeoutMs: rp.consistency.overallTimeoutMs,
        initialDelayMs: rp.consistency.initialDelayMs,
        transientStatuses: rp.consistency.transientStatuses,
        stopOn5xx: rp.consistency.stopOn5xx,
        stopOnRequestTimeout: rp.consistency.stopOnRequestTimeout,
        allowHtml: rp.consistency.allowHtml,
        honorRetryAfter: rp.consistency.honorRetryAfter,
        useConditionalEtag: rp.consistency.useConditionalEtag,
        stabilityWindowChecks: rp.consistency.stabilityWindowChecks,
        stabilityCheckIntervalMs: rp.consistency.stabilityCheckIntervalMs,
      },
      assertions: rp.assertions.map(cleanAssertionRule),
      ...(rp.terminalConditions !== undefined
        ? { terminalConditions: rp.terminalConditions.map(cleanAssertionRule) }
        : {}),
    };
  });

  validateProbeDependencies(cleanProbes);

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

  for (const probeKey of Object.keys(raw.qualityGate.maxP95MsByProbe ?? {})) {
    if (!cleanProbes.some((p) => p.name === probeKey)) {
      throw new CliUsageError(
        `qualityGate.maxP95MsByProbe references unknown probe "${probeKey}".`,
      );
    }
  }

  const requiredEnvVars = collectAuthEnvVars(cleanAuth);
  for (const v of requiredEnvVars) {
    if (env[v] === undefined || env[v].trim() === '') {
      envCtx.missingVars.add(v);
    }
  }
  if (envCtx.missingVars.size > 0) {
    throw new CliUsageError(
      `Missing required environment variable(s): ${Array.from(envCtx.missingVars).sort().join(', ')}.`,
    );
  }

  assertNotProductionEnvironment(raw.target.environment, resolvedBaseUrl);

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

  const policy: ConsistencyPolicyDocument = {
    version: 1,
    target: {
      baseUrl: resolvedBaseUrl,
      environment: raw.target.environment
        .trim()
        .toLowerCase() as ConsistencyPolicyDocument['target']['environment'],
    },
    safety: {
      allowedHosts: normalizedAllowedHosts,
      allowPrivateNetworkHosts: raw.safety.allowPrivateNetworkHosts,
      allowHttpInsecure: raw.safety.allowHttpInsecure,
      followRedirects: raw.safety.followRedirects,
      maxTotalRequests: raw.safety.maxTotalRequests,
      maxResponseBytes: raw.safety.maxResponseBytes,
      requestConcurrency: raw.safety.requestConcurrency,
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
      samples: raw.scenario.samples,
      sampleDelayMs: raw.scenario.sampleDelayMs,
      sampleConcurrency: raw.scenario.sampleConcurrency,
      ...(cleanSetup.length > 0 ? { setup: cleanSetup } : {}),
      ...(cleanWrite !== undefined ? { write: cleanWrite } : {}),
      probes: cleanProbes,
      ...(cleanCleanup !== undefined ? { cleanup: cleanCleanup } : {}),
    },
    qualityGate: {
      ...(raw.qualityGate.maxTimeoutRatePercent !== undefined
        ? { maxTimeoutRatePercent: raw.qualityGate.maxTimeoutRatePercent }
        : {}),
      ...(raw.qualityGate.maxSloBreachRatePercent !== undefined
        ? { maxSloBreachRatePercent: raw.qualityGate.maxSloBreachRatePercent }
        : {}),
      ...(raw.qualityGate.maxP95MsByProbe !== undefined
        ? { maxP95MsByProbe: raw.qualityGate.maxP95MsByProbe }
        : {}),
      failOnWriteErrors: raw.qualityGate.failOnWriteErrors,
      failOnMonotonicityRegression: raw.qualityGate.failOnMonotonicityRegression,
      failOnTerminalErrors: raw.qualityGate.failOnTerminalErrors,
    },
  };

  return { policy, requiredEnvVars, protectedPaths };
}

export function loadConsistencyPolicyFile(
  rawPath: string,
  env: Record<string, string | undefined> = process.env,
): LoadedPolicyResult {
  const loaded = readBoundedTextFile(rawPath, 'Consistency config', DEFAULT_CONFIG_MAX_BYTES);
  const parsed = parseConsistencyPolicyContent(loaded.content, `"${rawPath}"`, env, {
    baseDir: path.dirname(loaded.resolvedPath),
    protectedPaths: [loaded.resolvedPath],
  });
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    policy: parsed.policy,
    requiredEnvVars: parsed.requiredEnvVars,
    protectedPaths: parsed.protectedPaths,
  };
}
