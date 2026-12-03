import yaml from 'yaml';
import { CliUsageError, InputFileError } from '../domain/errors.js';
import type {
  AuthzPolicyDocument,
  PolicyRuleDefinition,
  ResourceDefinition,
} from '../domain/types.js';
import { DEFAULT_POLICY_MAX_BYTES, readBoundedTextFile } from '../input/file-reader.js';
import { looksLikeLiteralSecret, SENSITIVE_HEADER_NAMES } from '../security/redaction.js';
import { resolveEnvPlaceholders, type EnvResolutionContext } from './env-resolver.js';
import { AllowedEnvironmentSchema, RawPolicyDocumentSchema } from './policy-schema.js';

export interface LoadedPolicyResult {
  resolvedPath: string;
  fileName: string;
  policy: AuthzPolicyDocument;
  requiredEnvVars: string[];
}

function assertNotProductionEnvironment(rawEnv: string, baseUrl: string): void {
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
    throw new CliUsageError(`Invalid target.baseUrl "${baseUrl}". Expected valid http(s) URL.`);
  }
  if (/(?:^|\.)(?:prod|production)(?:\.|$)/i.test(parsedHost)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${parsedHost}" matches production naming pattern.`,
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
    }
  }
  return Array.from(vars).sort();
}

export function parsePolicyContent(
  rawText: string,
  sourceLabel: string,
  env: Record<string, string | undefined> = process.env,
): { policy: AuthzPolicyDocument; requiredEnvVars: string[] } {
  let rawData: unknown;
  try {
    rawData = yaml.parse(rawText, { maxAliasCount: 250, uniqueKeys: true });
  } catch (err) {
    throw new InputFileError(
      `Malformed YAML/JSON in policy ${sourceLabel}: ${(err as Error).message}`,
    );
  }

  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError(`Invalid policy ${sourceLabel}: expected a YAML/JSON object.`);
  }

  const parsed = RawPolicyDocumentSchema.safeParse(rawData);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const loc = first && first.path.length > 0 ? first.path.join('.') : 'root';
    const msg = first ? `${loc}: ${first.message}` : 'schema validation failed';
    // Treat literal-secret / safety refusals cleanly as usage/safety refusal (exit 3), schema syntax as 3/4
    if (msg.includes('literal secret') || msg.includes('allowedHosts')) {
      throw new CliUsageError(`Policy validation blocked (${msg}).`);
    }
    throw new InputFileError(`Invalid policy schema (${msg}).`);
  }

  const rawPolicy = parsed.data;
  const envCtx: EnvResolutionContext = { env, missingVars: new Set<string>() };

  const resolvedBaseUrl = resolveEnvPlaceholders(rawPolicy.target.baseUrl, envCtx).trim();

  // Check duplicate policy rule IDs
  const seenPolicyIds = new Set<string>();
  for (const rule of rawPolicy.policies) {
    if (seenPolicyIds.has(rule.id)) {
      throw new CliUsageError(`Duplicate policy rule id "${rule.id}" in policy configuration.`);
    }
    seenPolicyIds.add(rule.id);
  }

  // Validate actor references and resource parameters (resolving non-secret ${VAR} placeholders)
  const resolvedResources: Record<string, ResourceDefinition> = {};
  for (const [resId, res] of Object.entries(rawPolicy.resources)) {
    if (res.ownerActor && !rawPolicy.actors[res.ownerActor]) {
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
        const resolved = resolveEnvPlaceholders(v, envCtx);
        if (looksLikeLiteralSecret(resolved)) {
          throw new CliUsageError(
            `Resource "${resId}.parameters.path.${k}" resolved to a secret literal.`,
          );
        }
        pathParams[k] = resolved;
      }
      const queryParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.parameters.query ?? {})) {
        const resolved = resolveEnvPlaceholders(v, envCtx);
        if (looksLikeLiteralSecret(resolved)) {
          throw new CliUsageError(
            `Resource "${resId}.parameters.query.${k}" resolved to a secret literal.`,
          );
        }
        queryParams[k] = resolved;
      }
      const headerParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.parameters.headers ?? {})) {
        const resolved = resolveEnvPlaceholders(v, envCtx);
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
        ...(res.parameters.body !== undefined ? { body: res.parameters.body } : {}),
      };
    }
    resolvedResources[resId] = nextRes;
  }

  // Validate policy references to actors, roles, resources
  const cleanPolicies: PolicyRuleDefinition[] = rawPolicy.policies.map((r) => {
    for (const actorId of r.actors ?? []) {
      if (!rawPolicy.actors[actorId]) {
        throw new CliUsageError(`Policy "${r.id}" references unknown actor "${actorId}".`);
      }
    }
    for (const roleId of r.roles ?? []) {
      if (!rawPolicy.roles[roleId]) {
        throw new CliUsageError(`Policy "${r.id}" references unknown role "${roleId}".`);
      }
    }
    for (const resId of r.resources) {
      if (!resolvedResources[resId]) {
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
      if (Object.keys(rawPolicy.roles).length > 0 && !rawPolicy.roles[roleName]) {
        throw new CliUsageError(
          `Actor "${actorId}" assigns undefined role "${roleName}". Declare it under "roles".`,
        );
      }
    }
  }

  const normalizedAllowedHosts = rawPolicy.safety.allowedHosts.map((h) =>
    resolveEnvPlaceholders(h, envCtx).trim().toLowerCase(),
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
    cleanActors[actorId] = {
      roles: actorDef.roles,
      auth: actorDef.auth,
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
    },
    conflictStrategy: rawPolicy.conflictStrategy,
    roles: cleanRoles,
    actors: cleanActors,
    resources: resolvedResources,
    policies: cleanPolicies,
  };

  const requiredEnvVars = collectActorEnvVars(normalizedPolicy);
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

  assertNotProductionEnvironment(rawPolicy.target.environment, resolvedBaseUrl);

  return { policy: normalizedPolicy, requiredEnvVars };
}

export function loadPolicyFile(
  rawPolicyPath: string,
  env: Record<string, string | undefined> = process.env,
): LoadedPolicyResult {
  const loaded = readBoundedTextFile(rawPolicyPath, 'Policy', DEFAULT_POLICY_MAX_BYTES);
  const parsed = parsePolicyContent(loaded.content, `"${rawPolicyPath}"`, env);
  return {
    resolvedPath: loaded.resolvedPath,
    fileName: loaded.fileName,
    policy: parsed.policy,
    requiredEnvVars: parsed.requiredEnvVars,
  };
}
