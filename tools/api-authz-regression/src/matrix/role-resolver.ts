import { CliUsageError } from '../domain/errors.js';
import type { AuthzPolicyDocument } from '../domain/types.js';

export interface ResolvedRolesState {
  roleHierarchy: Map<string, Set<string>>;
  actorEffectiveRoles: Map<string, Set<string>>;
  roleToActors: Map<string, string[]>;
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
    const parents = rolesDef[roleName]?.inherits ?? [];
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
  };
}
