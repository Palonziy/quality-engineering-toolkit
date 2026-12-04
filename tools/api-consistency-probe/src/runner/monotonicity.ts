import type { ProbeAssertionRule } from '../domain/types.js';
import { extractJsonPathValues } from './assertions.js';

export type MonotonicValue = number | string;

export interface MonotonicityTrackerState {
  maxByRuleIndex: Map<number, number | string>;
}

export function createMonotonicityState(): MonotonicityTrackerState {
  return { maxByRuleIndex: new Map() };
}

function parseSemverTuple(raw: string): [number, number, number] | null {
  const m = /^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$/.exec(raw.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a: string, b: string): number | null {
  const ta = parseSemverTuple(a);
  const tb = parseSemverTuple(b);
  if (!ta || !tb) return null;
  for (let i = 0; i < 3; i += 1) {
    const va = ta[i] ?? 0;
    const vb = tb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

export function checkMonotonicityRules(
  rules: ProbeAssertionRule[],
  parsedJson: unknown,
  hasValidJson: boolean,
  headers: Record<string, string>,
  state: MonotonicityTrackerState,
): { regressed: boolean; eventDetail: string | null } {
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (!rule?.monotonicIncrease) continue;

    let rawVal: unknown;
    let label: string;
    if (rule.header) {
      label = `$header.${rule.header}`;
      rawVal = headers[rule.header.trim().toLowerCase()];
    } else {
      label = rule.path ?? '$';
      if (!hasValidJson) continue;
      const lookup = extractJsonPathValues(parsedJson, label);
      if (!lookup.found) continue;
      rawVal = lookup.values[0];
    }

    if (rawVal === undefined || rawVal === null) continue;

    const kind = rule.monotonicIncrease;
    if (kind === 'integer') {
      if (typeof rawVal === 'string' && rawVal.trim() === '') continue;
      if (typeof rawVal !== 'number' && typeof rawVal !== 'string') continue;
      const num = typeof rawVal === 'number' ? rawVal : Number(rawVal.trim());
      if (!Number.isSafeInteger(num)) continue;
      const prevMax = state.maxByRuleIndex.get(i);
      if (typeof prevMax === 'number' && num < prevMax) {
        return {
          regressed: true,
          eventDetail: `Non-monotonic regression at "${label}": observed ${String(num)} after higher version ${String(prevMax)}.`,
        };
      }
      if (typeof prevMax !== 'number' || num > prevMax) {
        state.maxByRuleIndex.set(i, num);
      }
    } else if (kind === 'isoTimestamp') {
      if (typeof rawVal !== 'string') continue;
      const ms = Date.parse(rawVal);
      if (Number.isNaN(ms)) continue;
      const prevMax = state.maxByRuleIndex.get(i);
      if (typeof prevMax === 'number' && ms < prevMax) {
        return {
          regressed: true,
          eventDetail: `Timestamp regression at "${label}": observed "${rawVal}" (${String(ms)}) after ${String(prevMax)}.`,
        };
      }
      if (typeof prevMax !== 'number' || ms > prevMax) {
        state.maxByRuleIndex.set(i, ms);
      }
    } else {
      if (typeof rawVal !== 'string') continue;
      const prevMax = state.maxByRuleIndex.get(i);
      if (typeof prevMax === 'string') {
        const cmp = compareSemver(rawVal, prevMax);
        if (cmp !== null && cmp < 0) {
          return {
            regressed: true,
            eventDetail: `Semver regression at "${label}": observed "${rawVal}" after "${prevMax}".`,
          };
        }
        if (cmp !== null && cmp > 0) {
          state.maxByRuleIndex.set(i, rawVal);
        }
      } else {
        state.maxByRuleIndex.set(i, rawVal);
      }
    }
  }

  return { regressed: false, eventDetail: null };
}
