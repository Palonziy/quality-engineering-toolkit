import { CliUsageError } from '../domain/errors.js';
import type { AuthzPolicyDocument } from '../domain/types.js';

export interface ResolvedRolesState {
  roleHierarchy: Map<string, Set<string>>;
  actorEffectiveRoles: Map<string, Set<string>>;
  roleToActors: Map<string, string[]>;
  /**
   * For every actor, the inheritance distance of each effective role: 0 for a role assigned
   * directly to the actor, 1 for a role inherited by a direct role, and so on. A smaller distance
   * means a more specific role.
   */
  actorRoleDistance: Map<string, Map<string, number>>;
}

/**
 * Resolves role inheritance graphs cleanly and rejects cyclic role inheritance chains pre-flight.
 */
export function resolveRolesAndActors(policy: AuthzPolicyDocument): ResolvedRolesState {
  const rolesDef = policy.roles;
  const roleHierarchy = new Map<string, Set<string>>();

  // Collect any implicit role names referenced by actors if policy.roles is empty
  const allRoleNames = new Set<string>(Object.keys(rolesDef));
  for (const actor of Object.values(policy.actors)) {
    for (const r of actor.roles) {
      allRoleNames.add(r);
    }
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();

  function expandRole(roleName: string, stack: string[]): Set<string> {
    const cached = roleHierarchy.get(roleName);
    if (cached && visited.has(roleName)) {
      return cached;
    }
    if (visiting.has(roleName)) {
      throw new CliUsageError(
        `Cyclic role inheritance detected: ${[...stack, roleName].join(' -> ')}.`,
      );
    }
    visiting.add(roleName);
    const parents =
      (Object.hasOwn(rolesDef, roleName) ? rolesDef[roleName]?.inherits : undefined) ?? [];
    const resolved = new Set<string>([roleName]);
    for (const parent of parents) {
      if (!allRoleNames.has(parent)) {
        throw new CliUsageError(
          `Role "${roleName}" inherits undefined role "${parent}". Declare it under "roles".`,
        );
      }
      const parentSet = expandRole(parent, [...stack, roleName]);
      for (const p of parentSet) {
        resolved.add(p);
      }
    }
    visiting.delete(roleName);
    visited.add(roleName);
    roleHierarchy.set(roleName, resolved);
    return resolved;
  }

  for (const roleName of allRoleNames) {
    expandRole(roleName, []);
  }

  const actorEffectiveRoles = new Map<string, Set<string>>();
  const actorRoleDistance = new Map<string, Map<string, number>>();
  const roleToActors = new Map<string, string[]>();
  for (const roleName of allRoleNames) {
    roleToActors.set(roleName, []);
  }

  for (const [actorId, actor] of Object.entries(policy.actors)) {
    const effective = new Set<string>();
    for (const directRole of actor.roles) {
      const expanded = roleHierarchy.get(directRole) ?? new Set([directRole]);
      for (const r of expanded) {
        effective.add(r);
      }
    }
    actorEffectiveRoles.set(actorId, effective);

    const distances = new Map<string, number>();
    let frontier = [...actor.roles];
    let depth = 0;
    while (frontier.length > 0) {
      const nextFrontier: string[] = [];
      for (const role of frontier) {
        if (distances.has(role)) continue;
        distances.set(role, depth);
        const parents =
          (Object.hasOwn(rolesDef, role) ? rolesDef[role]?.inherits : undefined) ?? [];
        nextFrontier.push(...parents);
      }
      frontier = nextFrontier;
      depth += 1;
    }
    actorRoleDistance.set(actorId, distances);
    for (const r of effective) {
      const list = roleToActors.get(r) ?? [];
      list.push(actorId);
      roleToActors.set(r, list);
    }
  }

  for (const [role, actors] of roleToActors.entries()) {
    roleToActors.set(role, Array.from(new Set(actors)).sort());
  }

  return {
    roleHierarchy,
    actorEffectiveRoles,
    roleToActors,
    actorRoleDistance,
  };
}
