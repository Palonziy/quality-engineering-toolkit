import type {
  ActorDefinition,
  AuthorizationCategory,
  ExpectedDecision,
  FailureType,
  PolicyAssertions,
  ResourceDefinition,
} from '../domain/types.js';

export function inferAuthorizationCategory(context: {
  explicitCategory?: AuthorizationCategory;
  actorId: string;
  actor: ActorDefinition;
  resource: ResourceDefinition;
  expected: ExpectedDecision;
  assertions: PolicyAssertions;
}): AuthorizationCategory {
  if (context.explicitCategory) {
    return context.explicitCategory;
  }
  if (context.actor.auth.type === 'none' || context.actor.expectInvalidAuth) {
    return 'authn';
  }
  if (
    context.actor.tenant &&
    context.resource.tenant &&
    context.resource.tenant !== 'global' &&
    context.actor.tenant !== context.resource.tenant
  ) {
    return 'cross_tenant';
  }
  if (
    context.expected === 'deny' &&
    context.resource.ownerActor &&
    context.resource.ownerActor !== context.actorId
  ) {
    return 'bola';
  }
  if (
    context.expected === 'allow' &&
    context.assertions.forbiddenResponseFields &&
    context.assertions.forbiddenResponseFields.length > 0
  ) {
    return 'bopla';
  }
  if (context.resource.sensitivity === 'privileged') {
    return 'bfla';
  }
  return 'rbac';
}

export function mapCategoryToOwasp(
  category: AuthorizationCategory,
  failureType: FailureType | null,
): string | null {
  if (!failureType) return null;
  if (failureType === 'FAIL_AUTHN') return 'API2:2023';
  if (failureType === 'FAIL_CROSS_TENANT' || failureType === 'FAIL_BOLA') return 'API1:2023';
  if (failureType === 'FAIL_BFLA') return 'API5:2023';
  if (failureType === 'FAIL_FORBIDDEN_FIELD') return 'API3:2023';

  switch (category) {
    case 'bola':
    case 'cross_tenant':
      return 'API1:2023';
    case 'bfla':
    case 'rbac':
      return 'API5:2023';
    case 'bopla':
      return 'API3:2023';
    case 'authn':
      return 'API2:2023';
  }
}

export function mapFailureTypeForUnexpectedAccess(
  category: AuthorizationCategory,
  expectedDecision: ExpectedDecision,
): FailureType {
  if (expectedDecision === 'deny') {
    switch (category) {
      case 'bola':
        return 'FAIL_BOLA';
      case 'cross_tenant':
        return 'FAIL_CROSS_TENANT';
      case 'bfla':
        return 'FAIL_BFLA';
      case 'authn':
        return 'FAIL_AUTHN';
      default:
        return 'FAIL_UNEXPECTED_ALLOW';
    }
  }
  return 'FAIL_UNEXPECTED_DENY';
}
