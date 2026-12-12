import fs from 'node:fs';
import path from 'node:path';
import yaml from 'yaml';
import { collectDynamicAuthEnvVars } from '../auth/auth-provider.js';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import type {
  ActorAuthConfig,
  AuthzPolicyDocument,
  LifecycleStep,
  PolicyRuleDefinition,
  ResourceDefinition,
} from '../domain/types.js';
import { DEFAULT_POLICY_MAX_BYTES, readBoundedTextFile } from '../input/file-reader.js';
import {
  isSecretLikeName,
  looksLikeLiteralSecret,
  SENSITIVE_HEADER_NAMES,
  stripUrlCredentials,
} from '../security/redaction.js';
import { looksLikeProductionHostname } from '../security/safety-guards.js';
import {
  collectEnvRefsFromString,
  resolveEnvPlaceholders,
  type EnvResolutionContext,
} from './env-resolver.js';
import {
  AllowedEnvironmentSchema,
  PolicyFragmentSchema,
  RawPolicyDocumentSchema,
} from './policy-schema.js';

export interface ParsedPolicyResult {
  policy: AuthzPolicyDocument;
  requiredEnvVars: string[];
  /**
   * Environment values that were substituted into request query/header/body positions (or whose
   * variable name looks like a credential). They are masked in every report surface.
   */
  sensitiveValues: string[];
}

export interface LoadedPolicyResult extends ParsedPolicyResult {
  resolvedPath: string;
  fileName: string;
  /** Absolute paths of every file read through `includes` (protected from output overwrite). */
  includedPaths: string[];
}

function hasOwnEntry<T>(map: Record<string, T>, key: string): boolean {
  return Object.hasOwn(map, key);
}

function assertNoUrlCredentials(rawUrl: string, label: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return; // reported later by the URL safety pre-flight with a precise message
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new CliUsageError(
      `Safety refusal: ${label} must not embed credentials (user:password@host). Remove the userinfo and configure the credentials as actor auth (e.g. type: basic with usernameEnv/passwordEnv).`,
    );
  }
}

/** Resolves ${VAR} placeholders and records which substituted values must be treated as secret. */
class TrackingEnvResolver {
  readonly sensitive = new Set<string>();

  constructor(
    private readonly ctx: EnvResolutionContext,
    private readonly deferred: ReadonlySet<string>,
  ) {}

  resolve(raw: string, position: 'path' | 'other'): string {
    const names = new Set<string>();
    collectEnvRefsFromString(raw, names);
    for (const name of names) {
      const value = this.ctx.env[name];
      if (value && (position === 'other' || isSecretLikeName(name))) {
        this.sensitive.add(value);
      }
    }
    return resolveEnvPlaceholders(raw, this.ctx, this.deferred);
  }

  resolveDeep(val: unknown): unknown {
    if (typeof val === 'string') {
      return this.resolve(val, 'other');
    }
    if (Array.isArray(val)) {
      return val.map((el) => this.resolveDeep(el));
    }
    if (val !== null && typeof val === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        out[k] = this.resolveDeep(v);
      }
      return out;
    }
    return val;
  }

  resolveRecord(record: Record<string, string> | undefined): Record<string, string> | undefined {
    if (record === undefined) return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(record)) {
      out[k] = this.resolve(v, 'other');
    }
    return out;
  }
}

function assertNotProductionEnvironment(
  rawEnv: string,
  baseUrl: string,
  overrides: readonly string[],
): void {
  const envLower = rawEnv.trim().toLowerCase();
  if (/^prod(?:uction)?(?:[-_].*)?$/.test(envLower)) {
    throw new CliUsageError(
      `Safety refusal: target.environment="${rawEnv}" looks like production. api-authz-regression refuses to run against production environments.`,
    );
  }
  const envCheck = AllowedEnvironmentSchema.safeParse(envLower);
  if (!envCheck.success) {
    throw new CliUsageError(
      `Invalid target.environment "${rawEnv}". Allowed non-production environments: local, dev, development, test, ci, staging, sandbox.`,
    );
  }

  let parsedHost: string;
  try {
    parsedHost = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    throw new CliUsageError(
      `Invalid target.baseUrl "${stripUrlCredentials(baseUrl)}". Expected valid http(s) URL.`,
    );
  }
  if (looksLikeProductionHostname(parsedHost) && !overrides.includes(parsedHost)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${parsedHost}" matches production naming pattern. If this host is genuinely non-production, list it under "safety.nonProductionHostOverrides".`,
    );
  }
}

function collectActorEnvVars(policy: AuthzPolicyDocument): string[] {
  const vars = new Set<string>();
  for (const actor of Object.values(policy.actors)) {
    if (actor.auth.type === 'bearer') {
      vars.add(actor.auth.tokenEnv);
    } else if (actor.auth.type === 'basic') {
      vars.add(actor.auth.usernameEnv);
      vars.add(actor.auth.passwordEnv);
    } else if (actor.auth.type === 'apiKey') {
      vars.add(actor.auth.keyEnv);
    } else if (actor.auth.type === 'customHeaders') {
      for (const envName of Object.values(actor.auth.headersEnv)) {
        vars.add(envName);
      }
    } else {
      collectDynamicAuthEnvVars(actor.auth, vars);
    }
  }
  return Array.from(vars).sort();
}

function collectSetupExtractedVars(setupSteps?: LifecycleStep[]): Set<string> {
  const out = new Set<string>();
  for (const step of setupSteps ?? []) {
    for (const varName of Object.keys(step.extract ?? {})) {
      out.add(varName);
    }
  }
  return out;
}

function parseValidatedObjectPolicy(
  rawData: unknown,
  env: Record<string, string | undefined>,
): ParsedPolicyResult {
  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError('Invalid policy: expected a YAML/JSON object.');
  }

  const parsed = RawPolicyDocumentSchema.safeParse(rawData);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const loc = first && first.path.length > 0 ? first.path.join('.') : 'root';
    const msg = first ? `${loc}: ${first.message}` : 'schema validation failed';
    if (msg.includes('literal secret') || msg.includes('allowedHosts')) {
      throw new CliUsageError(`Policy validation blocked (${msg}).`);
    }
    throw new InputFileError(`Invalid policy schema (${msg}).`);
  }

  const rawPolicy = parsed.data;
  if (rawPolicy.policies.length === 0) {
    throw new InputFileError(
      'Invalid policy schema (policies: Array must contain at least 1 element).',
    );
  }

  const envCtx: EnvResolutionContext = { env, missingVars: new Set<string>() };
  const resolvedBaseUrl = resolveEnvPlaceholders(rawPolicy.target.baseUrl, envCtx).trim();

  // Variables produced by setup `extract` are resolved at run time, not from the environment.
  const setupVars = collectSetupExtractedVars(rawPolicy.setup as LifecycleStep[] | undefined);
  const tracker = new TrackingEnvResolver(envCtx, setupVars);

  const cleanLifecycle = (
    steps: typeof rawPolicy.setup,
    kind: 'Setup' | 'Teardown',
  ): LifecycleStep[] | undefined =>
    steps?.map((s) => {
      if (!hasOwnEntry(rawPolicy.actors, s.actor)) {
        throw new CliUsageError(`${kind} step "${s.id}" references unknown actor "${s.actor}".`);
      }
      // ${ENV} placeholders are resolved here exactly like resource parameters; names produced
      // by setup `extract` stay as placeholders until the step runs.
      const headers = tracker.resolveRecord(s.headers);
      const query = tracker.resolveRecord(s.query);
      return {
        id: s.id,
        actor: s.actor,
        ...(s.operationId !== undefined ? { operationId: s.operationId } : {}),
        ...(s.method !== undefined ? { method: s.method } : {}),
        ...(s.path !== undefined ? { path: tracker.resolve(s.path, 'path') } : {}),
        ...(headers !== undefined ? { headers } : {}),
        ...(query !== undefined ? { query } : {}),
        ...(s.body !== undefined ? { body: tracker.resolveDeep(s.body) } : {}),
        ...(s.expectedStatus !== undefined ? { expectedStatus: s.expectedStatus } : {}),
        ...(s.extract !== undefined ? { extract: s.extract } : {}),
      };
    });

  const cleanSetup = cleanLifecycle(rawPolicy.setup, 'Setup');
  const cleanTeardown = cleanLifecycle(rawPolicy.teardown, 'Teardown');

  const seenPolicyIds = new Set<string>();
  for (const rule of rawPolicy.policies) {
    if (seenPolicyIds.has(rule.id)) {
      throw new CliUsageError(`Duplicate policy rule id "${rule.id}" in policy configuration.`);
    }
    seenPolicyIds.add(rule.id);
  }

  const resolvedResources: Record<string, ResourceDefinition> = {};
  for (const [resId, res] of Object.entries(rawPolicy.resources)) {
    if (res.ownerActor && !hasOwnEntry(rawPolicy.actors, res.ownerActor)) {
      throw new CliUsageError(
        `Resource "${resId}" references unknown ownerActor "${res.ownerActor}".`,
      );
    }
    const nextRes: ResourceDefinition = {
      ...(res.operationId !== undefined ? { operationId: res.operationId } : {}),
      ...(res.method !== undefined ? { method: res.method } : {}),
      ...(res.path !== undefined ? { path: res.path } : {}),
      ...(res.ownerActor !== undefined ? { ownerActor: res.ownerActor } : {}),
      ...(res.tenant !== undefined ? { tenant: res.tenant } : {}),
      ...(res.sensitivity !== undefined ? { sensitivity: res.sensitivity } : {}),
      ...(res.tags !== undefined ? { tags: res.tags } : {}),
      ...(res.metadata !== undefined ? { metadata: res.metadata } : {}),
    };
    if (res.parameters) {
      const pathParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.parameters.path ?? {})) {
        const resolved = tracker.resolve(v, 'path');
        if (looksLikeLiteralSecret(resolved)) {
          throw new CliUsageError(
            `Resource "${resId}.parameters.path.${k}" resolved to a secret literal.`,
          );
        }
        pathParams[k] = resolved;
      }
      const queryParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.parameters.query ?? {})) {
        const resolved = tracker.resolve(v, 'other');
        if (looksLikeLiteralSecret(resolved)) {
          throw new CliUsageError(
            `Resource "${resId}.parameters.query.${k}" resolved to a secret literal.`,
          );
        }
        queryParams[k] = resolved;
      }
      const headerParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.parameters.headers ?? {})) {
        const resolved = tracker.resolve(v, 'other');
        if (looksLikeLiteralSecret(resolved) || SENSITIVE_HEADER_NAMES.has(k.toLowerCase())) {
          throw new CliUsageError(
            `Resource "${resId}.parameters.headers.${k}" cannot contain credentials or sensitive auth headers; configure actor auth instead.`,
          );
        }
        headerParams[k] = resolved;
      }
      nextRes.parameters = {
        path: pathParams,
        query: queryParams,
        headers: headerParams,
        ...(res.parameters.body !== undefined
          ? { body: tracker.resolveDeep(res.parameters.body) }
          : {}),
      };
      // Raw (placeholder) forms are kept for display so resolved values never need rendering.
      nextRes.parameterTemplates = {
        ...(res.parameters.query !== undefined ? { query: res.parameters.query } : {}),
        ...(res.parameters.headers !== undefined ? { headers: res.parameters.headers } : {}),
        ...(res.parameters.body !== undefined ? { body: res.parameters.body } : {}),
      };
    }
    resolvedResources[resId] = nextRes;
  }

  // Validate policy references to actors, roles, resources
  // When no `roles` map is declared, the roles assigned to actors are implicitly defined.
  const knownRoles = new Set<string>(Object.keys(rawPolicy.roles));
  if (knownRoles.size === 0) {
    for (const actor of Object.values(rawPolicy.actors)) {
      for (const roleName of actor.roles) knownRoles.add(roleName);
    }
  }

  const cleanPolicies: PolicyRuleDefinition[] = rawPolicy.policies.map((r) => {
    for (const actorId of r.actors ?? []) {
      if (!hasOwnEntry(rawPolicy.actors, actorId)) {
        throw new CliUsageError(`Policy "${r.id}" references unknown actor "${actorId}".`);
      }
    }
    for (const roleId of r.roles ?? []) {
      if (!knownRoles.has(roleId)) {
        throw new CliUsageError(`Policy "${r.id}" references unknown role "${roleId}".`);
      }
    }
    for (const resId of r.resources) {
      if (!hasOwnEntry(resolvedResources, resId)) {
        throw new CliUsageError(`Policy "${r.id}" references unknown resource "${resId}".`);
      }
    }
    return {
      id: r.id,
      ...(r.name !== undefined ? { name: r.name } : {}),
      ...(r.actors !== undefined ? { actors: r.actors } : {}),
      ...(r.roles !== undefined ? { roles: r.roles } : {}),
      resources: r.resources,
      action: r.action,
      ...(r.method !== undefined ? { method: r.method } : {}),
      expected: r.expected,
      expectedStatus: r.expectedStatus,
      ...(r.category !== undefined ? { category: r.category } : {}),
      ...(r.metadata !== undefined ? { metadata: r.metadata } : {}),
      ...(r.assertions !== undefined
        ? {
            assertions: {
              ...(r.assertions.contentType !== undefined
                ? { contentType: r.assertions.contentType }
                : {}),
              ...(r.assertions.rejectHtmlOnAllow !== undefined
                ? { rejectHtmlOnAllow: r.assertions.rejectHtmlOnAllow }
                : {}),
              ...(r.assertions.forbiddenResponseFields !== undefined
                ? { forbiddenResponseFields: r.assertions.forbiddenResponseFields }
                : {}),
              ...(r.assertions.jsonEquals !== undefined
                ? { jsonEquals: r.assertions.jsonEquals }
                : {}),
            },
          }
        : {}),
    };
  });

  // Validate actor role references exist in roles (if roles map non-empty or implicit role allowed -> auto-register? Strict check!)
  for (const [actorId, actor] of Object.entries(rawPolicy.actors)) {
    for (const roleName of actor.roles) {
      if (Object.keys(rawPolicy.roles).length > 0 && !hasOwnEntry(rawPolicy.roles, roleName)) {
        throw new CliUsageError(
          `Actor "${actorId}" assigns undefined role "${roleName}". Declare it under "roles".`,
        );
      }
    }
  }

  const normalizedAllowedHosts = rawPolicy.safety.allowedHosts.map((h) =>
    resolveEnvPlaceholders(h, envCtx).trim().toLowerCase(),
  );

  const normalizedProdOverrides = (rawPolicy.safety.nonProductionHostOverrides ?? []).map((h) =>
    resolveEnvPlaceholders(h, envCtx)
      .trim()
      .replace(/^\[|\]$/g, '')
      .toLowerCase(),
  );

  const cleanRoles: AuthzPolicyDocument['roles'] = {};
  for (const [roleId, roleDef] of Object.entries(rawPolicy.roles)) {
    cleanRoles[roleId] = {
      ...(roleDef.description !== undefined ? { description: roleDef.description } : {}),
      ...(roleDef.inherits !== undefined ? { inherits: roleDef.inherits } : {}),
    };
  }

  const cleanActors: AuthzPolicyDocument['actors'] = {};
  for (const [actorId, actorDef] of Object.entries(rawPolicy.actors)) {
    const rawAuth = actorDef.auth;
    let cleanAuth: ActorAuthConfig;
    if (rawAuth.type === 'oauth2ClientCredentials') {
      cleanAuth = {
        type: 'oauth2ClientCredentials',
        tokenUrl: resolveEnvPlaceholders(rawAuth.tokenUrl, envCtx).trim(),
        clientIdEnv: rawAuth.clientIdEnv,
        clientSecretEnv: rawAuth.clientSecretEnv,
        ...(rawAuth.scope !== undefined ? { scope: rawAuth.scope } : {}),
        ...(rawAuth.audience !== undefined ? { audience: rawAuth.audience } : {}),
      };
    } else if (rawAuth.type === 'login') {
      cleanAuth = {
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
      cleanAuth = rawAuth;
    }

    cleanActors[actorId] = {
      roles: actorDef.roles,
      auth: cleanAuth,
      ...(actorDef.tenant !== undefined ? { tenant: actorDef.tenant } : {}),
      ...(actorDef.scopes !== undefined ? { scopes: actorDef.scopes } : {}),
      ...(actorDef.expectInvalidAuth !== undefined
        ? { expectInvalidAuth: actorDef.expectInvalidAuth }
        : {}),
    };
  }

  // Also check actor credential env vars exist right now during pre-flight!
  const normalizedPolicy: AuthzPolicyDocument = {
    version: 1,
    target: {
      baseUrl: resolvedBaseUrl,
      environment: rawPolicy.target.environment
        .trim()
        .toLowerCase() as AuthzPolicyDocument['target']['environment'],
    },
    safety: {
      allowedHosts: normalizedAllowedHosts,
      allowPrivateNetworkHosts: rawPolicy.safety.allowPrivateNetworkHosts,
      allowHttpInsecure: rawPolicy.safety.allowHttpInsecure,
      allowMutations: rawPolicy.safety.allowMutations,
      followRedirects: rawPolicy.safety.followRedirects,
      maxRequests: rawPolicy.safety.maxRequests,
      concurrency: rawPolicy.safety.concurrency,
      timeoutMs: rawPolicy.safety.timeoutMs,
      maxResponseBytes: rawPolicy.safety.maxResponseBytes,
      ...(rawPolicy.safety.rateLimitRps !== undefined
        ? { rateLimitRps: rawPolicy.safety.rateLimitRps }
        : {}),
      ...(rawPolicy.safety.tls !== undefined
        ? {
            tls: {
              ...(rawPolicy.safety.tls.caFile !== undefined
                ? { caFile: rawPolicy.safety.tls.caFile }
                : {}),
              ...(rawPolicy.safety.tls.certFile !== undefined
                ? { certFile: rawPolicy.safety.tls.certFile }
                : {}),
              ...(rawPolicy.safety.tls.keyFile !== undefined
                ? { keyFile: rawPolicy.safety.tls.keyFile }
                : {}),
              ...(rawPolicy.safety.tls.rejectUnauthorized !== undefined
                ? { rejectUnauthorized: rawPolicy.safety.tls.rejectUnauthorized }
                : {}),
            },
          }
        : {}),
      ...(normalizedProdOverrides.length > 0
        ? { nonProductionHostOverrides: normalizedProdOverrides }
        : {}),
    },
    conflictStrategy: rawPolicy.conflictStrategy,
    roles: cleanRoles,
    actors: cleanActors,
    resources: resolvedResources,
    policies: cleanPolicies,
    ...(cleanSetup !== undefined ? { setup: cleanSetup } : {}),
    ...(cleanTeardown !== undefined ? { teardown: cleanTeardown } : {}),
  };

  const requiredEnvVars = collectActorEnvVars(normalizedPolicy);
  for (const v of requiredEnvVars) {
    if (setupVars.has(v)) continue;
    if (env[v] === undefined || env[v].trim() === '') {
      envCtx.missingVars.add(v);
    }
  }

  if (envCtx.missingVars.size > 0) {
    throw new CliUsageError(
      `Missing required environment variable(s): ${Array.from(envCtx.missingVars).sort().join(', ')}.`,
    );
  }

  assertNoUrlCredentials(resolvedBaseUrl, 'target.baseUrl');
  for (const [actorId, actor] of Object.entries(cleanActors)) {
    if (actor.auth.type === 'oauth2ClientCredentials') {
      assertNoUrlCredentials(actor.auth.tokenUrl, `actors.${actorId}.auth.tokenUrl`);
    } else if (actor.auth.type === 'login') {
      assertNoUrlCredentials(actor.auth.url, `actors.${actorId}.auth.url`);
    }
  }
  assertNotProductionEnvironment(
    rawPolicy.target.environment,
    resolvedBaseUrl,
    normalizedProdOverrides,
  );

  return {
    policy: normalizedPolicy,
    requiredEnvVars,
    sensitiveValues: Array.from(tracker.sensitive),
  };
}

export function parsePolicyContent(
  rawText: string,
  sourceLabel: string,
  env: Record<string, string | undefined> = process.env,
): ParsedPolicyResult {
  let rawData: unknown;
  try {
    rawData = yaml.parse(rawText, { maxAliasCount: 250, uniqueKeys: true });
  } catch (err) {
    throw new InputFileError(
      `Malformed YAML/JSON in policy ${sourceLabel}: ${(err as Error).message}`,
    );
  }
  return parseValidatedObjectPolicy(rawData, env);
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

function mergePolicyFragment(
  target: Record<string, unknown>,
  fragment: Record<string, unknown>,
  fragmentLabel: string,
): void {
  for (const mapKey of ['roles', 'actors', 'resources'] as const) {
    const incoming = fragment[mapKey];
    if (incoming && typeof incoming === 'object' && !Array.isArray(incoming)) {
      const existingMap =
        target[mapKey] && typeof target[mapKey] === 'object' && !Array.isArray(target[mapKey])
          ? (target[mapKey] as Record<string, unknown>)
          : {};
      for (const [k, v] of Object.entries(incoming as Record<string, unknown>)) {
        if (Object.hasOwn(existingMap, k)) {
          throw new CliUsageError(
            `Included policy "${fragmentLabel}" duplicates "${mapKey}.${k}".`,
          );
        }
        existingMap[k] = v;
      }
      target[mapKey] = existingMap;
    }
  }

  for (const listKey of ['policies', 'setup', 'teardown'] as const) {
    const incoming = fragment[listKey];
    if (Array.isArray(incoming)) {
      const existingArr = Array.isArray(target[listKey]) ? (target[listKey] as unknown[]) : [];
      target[listKey] = [...existingArr, ...(incoming as unknown[])];
    }
  }
}

export function loadPolicyFile(
  rawPolicyPath: string,
  env: Record<string, string | undefined> = process.env,
): LoadedPolicyResult {
  const loaded = readBoundedTextFile(rawPolicyPath, 'Policy', DEFAULT_POLICY_MAX_BYTES);
  let rootData: unknown;
  try {
    rootData = yaml.parse(loaded.content, { maxAliasCount: 250, uniqueKeys: true });
  } catch (err) {
    throw new InputFileError(
      `Malformed YAML/JSON in policy "${rawPolicyPath}": ${(err as Error).message}`,
    );
  }
  if (rootData === null || typeof rootData !== 'object' || Array.isArray(rootData)) {
    throw new InputFileError(`Invalid policy "${rawPolicyPath}": expected a YAML/JSON object.`);
  }

  const rootObj = { ...(rootData as Record<string, unknown>) };
  const includedPaths: string[] = [];
  const rawIncludes = rootObj['includes'];
  if (Array.isArray(rawIncludes) && rawIncludes.length > 0) {
    if (rawIncludes.length > 20) {
      throw new InputFileError('Policy includes cannot exceed 20 files.');
    }
    const baseDir = path.dirname(loaded.resolvedPath);
    const realBaseDir = realPathOrSelf(baseDir);
    const seen = new Set<string>([loaded.resolvedPath]);
    for (const entry of rawIncludes) {
      if (typeof entry !== 'string' || !entry.trim() || entry.includes('\0')) {
        throw new InputFileError('Invalid path entry inside policy "includes".');
      }
      const incPath = path.resolve(baseDir, entry);
      // Includes are confined to the directory tree of the root policy file.
      if (path.isAbsolute(entry) || !isInsideDirectory(realPathOrSelf(incPath), realBaseDir)) {
        throw new InputFileError(
          `Policy include "${entry}" must be a relative path inside the policy directory.`,
        );
      }
      if (seen.has(incPath)) {
        throw new InputFileError(`Cyclic or duplicate policy include detected: "${entry}".`);
      }
      seen.add(incPath);
      const fragLoaded = readBoundedTextFile(incPath, 'Policy include', DEFAULT_POLICY_MAX_BYTES);
      let fragData: unknown;
      try {
        fragData = yaml.parse(fragLoaded.content, { maxAliasCount: 250, uniqueKeys: true });
      } catch (err) {
        throw new InputFileError(
          `Malformed YAML/JSON in included policy "${entry}": ${(err as Error).message}`,
        );
      }
      if (fragData === null || typeof fragData !== 'object' || Array.isArray(fragData)) {
        throw new InputFileError(
          `Invalid included policy "${entry}": expected a YAML/JSON object.`,
        );
      }
      if (Object.hasOwn(fragData, 'includes')) {
        throw new InputFileError(
          `Invalid included policy "${entry}": nested "includes" are not supported; list every file in the root policy.`,
        );
      }
      const fragCheck = PolicyFragmentSchema.safeParse(fragData);
      if (!fragCheck.success) {
        const first = fragCheck.error.issues[0];
        const loc = first && first.path.length > 0 ? `${first.path.join('.')}: ` : '';
        throw new InputFileError(
          `Invalid included policy "${entry}" (${loc}${first?.message ?? 'schema validation failed'}). Included files may only define roles, actors, resources, policies, setup and teardown.`,
        );
      }
      mergePolicyFragment(rootObj, fragData as Record<string, unknown>, entry);
      includedPaths.push(fragLoaded.resolvedPath);
    }
    delete rootObj['includes'];
  }

  const parsed = parseValidatedObjectPolicy(rootObj, env);
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    policy: parsed.policy,
    requiredEnvVars: parsed.requiredEnvVars,
    sensitiveValues: parsed.sensitiveValues,
    includedPaths,
  };
}
