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

function buildTargetUrl(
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

export interface MatrixBuildResult {
  cases: ResolvedTestCase[];
  warnings: string[];
}

export function buildAuthorizationMatrix(
  policy: AuthzPolicyDocument,
  openApiIndex?: OpenApiOperationIndex,
): MatrixBuildResult {
  const warnings: string[] = [...(openApiIndex?.warnings ?? [])];
  const roleState = resolveRolesAndActors(policy);
  const caseMap = new Map<string, ResolvedTestCase>();

  function applyRuleForActor(
    rule: PolicyRuleDefinition,
    actorId: string,
    ruleOrigin: 'actor' | 'role',
    resourceId: string,
  ): void {
    const actor = policy.actors[actorId];
    const resource = policy.resources[resourceId];
    if (!actor || !resource) return;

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
      operationId,
      expectedDecision: rule.expected,
      expectedStatus: [...rule.expectedStatus],
      inferredCategory,
      assertions,
    };

    const existing = caseMap.get(tupleKey);
    if (!existing) {
      caseMap.set(tupleKey, nextCase);
      return;
    }

    // Specific actor rule overrides broader role rule cleanly
    if (existing.ruleOrigin === 'role' && ruleOrigin === 'actor') {
      caseMap.set(tupleKey, nextCase);
      return;
    }
    if (existing.ruleOrigin === 'actor' && ruleOrigin === 'role') {
      return;
    }

    if (existing.policyId === rule.id) {
      return;
    }

    if (existing.expectedDecision === nextCase.expectedDecision) {
      throw new CliUsageError(
        `Duplicate policy matrix entry for (${actorId}, ${resourceId}, ${effectiveMethod}) across rules "${existing.policyId}" and "${rule.id}".`,
      );
    }

    if (policy.conflictStrategy === 'deny-overrides') {
      if (nextCase.expectedDecision === 'deny') {
        caseMap.set(tupleKey, nextCase);
      }
      return;
    }

    throw new CliUsageError(
      `Conflicting policy decision for (${actorId}, ${resourceId}, ${effectiveMethod}): "${existing.policyId}" (${existing.expectedDecision}) vs "${rule.id}" (${nextCase.expectedDecision}).`,
    );
  }

  for (const rule of policy.policies) {
    for (const resourceId of rule.resources) {
      for (const roleId of rule.roles ?? []) {
        const matchedActors = roleState.roleToActors.get(roleId) ?? [];
        for (const actorId of matchedActors) {
          const actorDef = policy.actors[actorId];
          if (actorDef?.expectInvalidAuth) {
            continue; // Invalid-auth test identities must be targeted explicitly via actors: [...]
          }
          applyRuleForActor(rule, actorId, 'role', resourceId);
        }
      }
      for (const actorId of rule.actors ?? []) {
        applyRuleForActor(rule, actorId, 'actor', resourceId);
      }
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

  return { cases, warnings };
}
