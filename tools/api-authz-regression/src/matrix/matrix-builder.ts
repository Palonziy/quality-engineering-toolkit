import { CliUsageError } from '../domain/errors.js';
import type {
  AuthzPolicyDocument,
  HttpVerb,
  OpenApiOperationIndex,
  PolicyAction,
  PolicyAssertions,
  PolicyRuleDefinition,
  ResolvedTestCase,
} from '../domain/types.js';
import { inferAuthorizationCategory } from './classifier.js';
import { resolveRolesAndActors } from './role-resolver.js';

const ACTION_DEFAULT_VERB: Record<PolicyAction, HttpVerb> = {
  read: 'GET',
  create: 'POST',
  update: 'PUT',
  delete: 'DELETE',
};

function normalizePathSlashes(rawPath: string): string {
  return rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
}

function substitutePathParameters(
  pathTemplate: string,
  pathParams: Record<string, string>,
  resourceId: string,
): string {
  const unresolved: string[] = [];
  const replaced = pathTemplate.replace(/\{([^}]+)\}/g, (_match, paramName: string) => {
    const rawVal = pathParams[paramName];
    if (rawVal === undefined || rawVal === '') {
      unresolved.push(paramName);
      return `{${paramName}}`;
    }
    if (rawVal.includes('..') || rawVal.includes('\0')) {
      throw new CliUsageError(
        `Unsafe path traversal sequence in parameter "${paramName}" for resource "${resourceId}".`,
      );
    }
    return encodeURIComponent(rawVal);
  });

  if (unresolved.length > 0) {
    throw new CliUsageError(
      `Resource "${resourceId}" lacks required path parameter(s): ${unresolved.join(', ')}.`,
    );
  }
  return replaced;
}

/**
 * Builds the absolute request URL for a path relative to target.baseUrl. Shared by test cases and
 * setup/teardown lifecycle steps so both honour the same OpenAPI server base path.
 */
export function buildTargetUrl(
  baseUrl: string,
  resolvedPath: string,
  queryParams: Record<string, string>,
  serverBasePath?: string | null,
): string {
  const base = new URL(baseUrl);
  let basePathClean = base.pathname.replace(/\/+$/, '');
  if (
    serverBasePath &&
    (basePathClean === '' || basePathClean === '/') &&
    !resolvedPath.startsWith(`${serverBasePath}/`) &&
    resolvedPath !== serverBasePath
  ) {
    basePathClean = serverBasePath.replace(/\/+$/, '');
  }
  const relPathClean = resolvedPath.replace(/^\/+/, '');
  base.pathname = relPathClean ? `${basePathClean}/${relPathClean}` : basePathClean || '/';
  for (const [k, v] of Object.entries(queryParams).sort(([a], [b]) => a.localeCompare(b))) {
    base.searchParams.set(k, v);
  }
  return base.toString();
}

export interface UnmatchedRule {
  policyId: string;
  reason: string;
}

export interface MatrixBuildResult {
  cases: ResolvedTestCase[];
  warnings: string[];
  /** Rules that expanded to zero test cases (they would silently test nothing). */
  unmatchedRules: UnmatchedRule[];
}

interface CaseOrigin {
  /** -1 for an explicit `actors:` rule, otherwise the role inheritance distance. */
  specificity: number;
  roleId: string | null;
}

function sameStatusSet(a: number[], b: number[]): boolean {
  return a.length === b.length && [...a].sort().join(',') === [...b].sort().join(',');
}

export function buildAuthorizationMatrix(
  policy: AuthzPolicyDocument,
  openApiIndex?: OpenApiOperationIndex,
): MatrixBuildResult {
  const warnings: string[] = [...(openApiIndex?.warnings ?? [])];
  const roleState = resolveRolesAndActors(policy);
  const caseMap = new Map<string, ResolvedTestCase>();
  const originMap = new Map<string, CaseOrigin>();
  const ruleCaseCounts = new Map<string, number>();

  function applyRuleForActor(
    rule: PolicyRuleDefinition,
    actorId: string,
    ruleOrigin: 'actor' | 'role',
    resourceId: string,
    roleId: string | null,
  ): void {
    const actor = Object.hasOwn(policy.actors, actorId) ? policy.actors[actorId] : undefined;
    const resource = Object.hasOwn(policy.resources, resourceId)
      ? policy.resources[resourceId]
      : undefined;
    if (!actor) {
      throw new CliUsageError(`Policy "${rule.id}" references unknown actor "${actorId}".`);
    }
    if (!resource) {
      throw new CliUsageError(`Policy "${rule.id}" references unknown resource "${resourceId}".`);
    }
    ruleCaseCounts.set(rule.id, (ruleCaseCounts.get(rule.id) ?? 0) + 1);

    const method = rule.method ?? resource.method ?? ACTION_DEFAULT_VERB[rule.action];
    let pathTemplate: string;
    const operationId = resource.operationId ?? null;

    if (operationId) {
      if (!openApiIndex) {
        if (!resource.path) {
          throw new CliUsageError(
            `Resource "${resourceId}" specifies operationId "${operationId}" without "path"; provide "--openapi <spec>" or explicit "method" + "path".`,
          );
        }
        pathTemplate = normalizePathSlashes(resource.path);
      } else {
        const op = openApiIndex.byOperationId.get(operationId);
        if (!op) {
          throw new CliUsageError(
            `Resource "${resourceId}" references operationId "${operationId}", which was not found in the OpenAPI specification.`,
          );
        }
        if (resource.method && resource.method !== op.method) {
          throw new CliUsageError(
            `Resource "${resourceId}" declares method ${resource.method} with operationId "${operationId}", but OpenAPI defines ${op.method}.`,
          );
        }
        if (rule.method && rule.method !== op.method) {
          throw new CliUsageError(
            `Policy "${rule.id}" forces method ${rule.method} on resource "${resourceId}" (${operationId}), but OpenAPI defines ${op.method}.`,
          );
        }
        pathTemplate = op.pathTemplate;
        for (const reqQ of op.requiredQueryParams) {
          if (!resource.parameters?.query?.[reqQ]) {
            throw new CliUsageError(
              `Resource "${resourceId}" misses required OpenAPI query parameter "${reqQ}" for ${op.method} ${op.pathTemplate}.`,
            );
          }
        }
      }
    } else if (resource.path) {
      pathTemplate = normalizePathSlashes(resource.path);
    } else {
      throw new CliUsageError(
        `Resource "${resourceId}" cannot resolve a path: supply "operationId" or "path".`,
      );
    }

    const effectiveMethod: HttpVerb =
      operationId && openApiIndex && !rule.method
        ? (openApiIndex.byOperationId.get(operationId)?.method ?? method)
        : method;

    // OpenAPI scheme / anonymous cross-check warnings
    if (openApiIndex) {
      const opInfo =
        (operationId ? openApiIndex.byOperationId.get(operationId) : undefined) ??
        openApiIndex.byMethodPath.get(`${effectiveMethod} ${pathTemplate}`);
      if (opInfo) {
        if (actor.auth.type === 'none' && rule.expected === 'allow' && !opInfo.allowsAnonymous) {
          warnings.push(
            `Policy "${rule.id}" allows anonymous access to ${opInfo.method} ${opInfo.pathTemplate}, which OpenAPI marks as secured.`,
          );
        }
        if (
          rule.expected === 'allow' &&
          actor.scopes &&
          !opInfo.allowsAnonymous &&
          opInfo.securityRequirements.length > 0
        ) {
          const anyAlternativeSatisfied = opInfo.securityRequirements.some((reqObj) => {
            const reqScopes = Object.values(reqObj).flat();
            return reqScopes.every((s) => actor.scopes?.includes(s));
          });
          if (!anyAlternativeSatisfied) {
            const firstMissing = opInfo.securityRequirements
              .flatMap((reqObj) => Object.values(reqObj).flat())
              .filter((s) => !actor.scopes?.includes(s));
            warnings.push(
              `Actor "${actorId}" allowed on "${rule.id}" does not satisfy any OpenAPI security requirement alternative; missing scope(s): ${Array.from(new Set(firstMissing)).join(', ')}.`,
            );
          }
        }
      }
    }

    const pathParams = resource.parameters?.path ?? {};
    const queryParams = resource.parameters?.query ?? {};
    const extraHeaders = resource.parameters?.headers ?? {};
    const resolvedPath = substitutePathParameters(pathTemplate, pathParams, resourceId);
    const fullUrl = buildTargetUrl(
      policy.target.baseUrl,
      resolvedPath,
      queryParams,
      openApiIndex?.serverBasePath,
    );

    const assertions: PolicyAssertions = rule.assertions ?? {};
    const inferredCategory = inferAuthorizationCategory({
      ...(rule.category !== undefined ? { explicitCategory: rule.category } : {}),
      actorId,
      actor,
      resource,
      expected: rule.expected,
      assertions,
    });

    const tupleKey = `${actorId}::${resourceId}::${effectiveMethod}::${resolvedPath}`;
    const nextCase: ResolvedTestCase = {
      caseId: tupleKey,
      policyId: rule.id,
      policyName: rule.name ?? rule.id,
      ruleOrigin,
      actorId,
      actorRoles: Array.from(roleState.actorEffectiveRoles.get(actorId) ?? actor.roles).sort(),
      actorTenant: actor.tenant ?? null,
      actorScopes: actor.scopes ?? [],
      expectInvalidAuth: actor.expectInvalidAuth ?? false,
      authConfig: actor.auth,
      resourceId,
      resourceOwnerActor: resource.ownerActor ?? null,
      resourceTenant: resource.tenant ?? null,
      action: rule.action,
      method: effectiveMethod,
      pathTemplate,
      resolvedPath,
      fullUrl,
      queryParams,
      extraHeaders,
      ...(resource.parameters?.body !== undefined ? { requestBody: resource.parameters.body } : {}),
      ...(resource.parameterTemplates?.query !== undefined
        ? { templateQueryParams: resource.parameterTemplates.query }
        : {}),
      ...(resource.parameterTemplates?.headers !== undefined
        ? { templateHeaders: resource.parameterTemplates.headers }
        : {}),
      ...(resource.parameterTemplates?.body !== undefined
        ? { templateBody: resource.parameterTemplates.body }
        : {}),
      operationId,
      expectedDecision: rule.expected,
      expectedStatus: [...rule.expectedStatus],
      inferredCategory,
      assertions,
    };

    const origin: CaseOrigin = {
      specificity:
        ruleOrigin === 'actor'
          ? -1
          : (roleState.actorRoleDistance.get(actorId)?.get(roleId ?? '') ?? 0),
      roleId,
    };
    const existing = caseMap.get(tupleKey);
    const existingOrigin = originMap.get(tupleKey);
    if (!existing || !existingOrigin) {
      caseMap.set(tupleKey, nextCase);
      originMap.set(tupleKey, origin);
      return;
    }

    // Most specific rule wins: an explicit actor rule beats any role rule, and a rule for a
    // role the actor holds directly beats a rule the actor only receives through inheritance.
    if (origin.specificity < existingOrigin.specificity) {
      caseMap.set(tupleKey, nextCase);
      originMap.set(tupleKey, origin);
      return;
    }
    if (origin.specificity > existingOrigin.specificity) {
      return;
    }

    if (existing.policyId === rule.id) {
      return;
    }

    if (existing.expectedDecision === nextCase.expectedDecision) {
      // Overlapping rules that agree are deduplicated; the first declared rule is kept.
      if (
        !sameStatusSet(existing.expectedStatus, nextCase.expectedStatus) ||
        JSON.stringify(existing.assertions) !== JSON.stringify(nextCase.assertions)
      ) {
        warnings.push(
          `Rules "${existing.policyId}" and "${rule.id}" both ${nextCase.expectedDecision} (${actorId}, ${resourceId}, ${effectiveMethod}) but declare different expectedStatus/assertions; "${existing.policyId}" (declared first) is used.`,
        );
      }
      return;
    }

    if (policy.conflictStrategy === 'deny-overrides') {
      if (nextCase.expectedDecision === 'deny') {
        caseMap.set(tupleKey, nextCase);
        originMap.set(tupleKey, origin);
      }
      return;
    }

    throw new CliUsageError(
      `Conflicting policy decision for (${actorId}, ${resourceId}, ${effectiveMethod}): "${existing.policyId}" (${existing.expectedDecision}) vs "${rule.id}" (${nextCase.expectedDecision}).`,
    );
  }

  const unmatchedRules: UnmatchedRule[] = [];
  for (const rule of policy.policies) {
    for (const resourceId of rule.resources) {
      for (const roleId of rule.roles ?? []) {
        const matchedActors = roleState.roleToActors.get(roleId) ?? [];
        for (const actorId of matchedActors) {
          const actorDef = Object.hasOwn(policy.actors, actorId)
            ? policy.actors[actorId]
            : undefined;
          if (actorDef?.expectInvalidAuth) {
            continue; // Invalid-auth test identities must be targeted explicitly via actors: [...]
          }
          applyRuleForActor(rule, actorId, 'role', resourceId, roleId);
        }
      }
      for (const actorId of rule.actors ?? []) {
        applyRuleForActor(rule, actorId, 'actor', resourceId, null);
      }
    }
    if ((ruleCaseCounts.get(rule.id) ?? 0) === 0) {
      const reason =
        (rule.actors ?? []).length === 0
          ? `role(s) [${(rule.roles ?? []).join(', ')}] are not held by any actor (actors with expectInvalidAuth are only matched through "actors:")`
          : 'no actor/resource combination was produced';
      unmatchedRules.push({ policyId: rule.id, reason });
      warnings.push(
        `Policy rule "${rule.id}" matched no actor and produced no test cases: ${reason}.`,
      );
    }
  }

  const cases = Array.from(caseMap.values()).sort((a, b) => a.caseId.localeCompare(b.caseId));

  // Verify BOLA negative tests aren't orphaned without a positive owner allow baseline
  const resourcesWithOwnerAllow = new Set(
    cases
      .filter(
        (c) =>
          c.expectedDecision === 'allow' &&
          c.resourceOwnerActor !== null &&
          c.actorId === c.resourceOwnerActor,
      )
      .map((c) => `${c.resourceId}::${c.method}`),
  );

  for (const tc of cases) {
    if (
      tc.expectedDecision === 'deny' &&
      tc.inferredCategory === 'bola' &&
      tc.resourceOwnerActor &&
      !resourcesWithOwnerAllow.has(`${tc.resourceId}::${tc.method}`)
    ) {
      warnings.push(
        `Orphaned BOLA check (${tc.caseId}): resource "${tc.resourceId}" has ownerActor "${tc.resourceOwnerActor}" but no positive "allow" baseline check for that owner; a missing resource returning 404 could look like a false pass.`,
      );
    }
  }

  const resourcesWithTenantAllow = new Set(
    cases
      .filter(
        (c) =>
          c.expectedDecision === 'allow' &&
          c.resourceTenant !== null &&
          c.actorTenant === c.resourceTenant,
      )
      .map((c) => `${c.resourceId}::${c.method}`),
  );

  for (const tc of cases) {
    if (
      tc.expectedDecision === 'deny' &&
      tc.inferredCategory === 'cross_tenant' &&
      tc.resourceTenant &&
      !resourcesWithTenantAllow.has(`${tc.resourceId}::${tc.method}`)
    ) {
      warnings.push(
        `Orphaned cross-tenant check (${tc.caseId}): resource "${tc.resourceId}" belongs to tenant "${tc.resourceTenant}" but has no positive "allow" baseline check for that tenant; a missing resource returning 404 could look like a false pass.`,
      );
    }
  }

  return { cases, warnings, unmatchedRules };
}
