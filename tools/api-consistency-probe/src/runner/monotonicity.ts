import type { ProbeAssertionRule } from '../domain/types.js';
import { extractJsonPathValues } from './assertions.js';

export type MonotonicValue = number | string;

export interface MonotonicityTrackerState {
  /** Highest value seen so far per assertion rule, kept in its original textual form. */
  maxByRuleIndex: Map<number, number | string>;
}

export function createMonotonicityState(): MonotonicityTrackerState {
  return { maxByRuleIndex: new Map() };
}

interface ExactDecimal {
  /** Value scaled by 10^scale, so comparisons are exact for any magnitude. */
  scaled: bigint;
  scale: number;
  text: string;
}

/**
 * Parses a plain decimal (optionally signed, optional fraction) into an exact representation.
 * Digit strings of any length are supported, so 64-bit counters serialised as strings compare
 * exactly. JSON numbers above 2^53 have already lost precision in JSON.parse and are compared at
 * the precision the parser preserved.
 */
function parseExactDecimal(raw: number | string): ExactDecimal | null {
  let text: string;
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw)) return null;
    text = Number.isInteger(raw) ? BigInt(raw).toString() : String(raw);
  } else {
    text = raw.trim();
  }
  const m = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(text);
  if (!m) return null;
  const frac = m[3] ?? '';
  const magnitude = BigInt(`${m[2] ?? '0'}${frac}`);
  return { scaled: m[1] === '-' ? -magnitude : magnitude, scale: frac.length, text };
}

function compareExactDecimal(a: ExactDecimal, b: ExactDecimal): number {
  const scale = Math.max(a.scale, b.scale);
  const av = a.scaled * 10n ** BigInt(scale - a.scale);
  const bv = b.scaled * 10n ** BigInt(scale - b.scale);
  return av < bv ? -1 : av > bv ? 1 : 0;
}

interface ParsedSemver {
  core: [bigint, bigint, bigint];
  prerelease: string[];
}

function parseSemver(raw: string): ParsedSemver | null {
  const m =
    /^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
      raw.trim(),
    );
  if (!m) return null;
  return {
    core: [BigInt(m[1] ?? '0'), BigInt(m[2] ?? '0'), BigInt(m[3] ?? '0')],
    prerelease: m[4] ? m[4].split('.') : [],
  };
}

/** SemVer 2.0.0 precedence, including prerelease identifiers (1.0.0-rc.1 < 1.0.0-rc.2 < 1.0.0). */
function compareSemver(a: string, b: string): number | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i += 1) {
    const va = pa.core[i] ?? 0n;
    const vb = pb.core[i] ?? 0n;
    if (va !== vb) return va < vb ? -1 : 1;
  }
  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;
  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    const na = /^\d+$/.test(ia);
    const nb = /^\d+$/.test(ib);
    if (na && nb) {
      const da = BigInt(ia);
      const db = BigInt(ib);
      if (da !== db) return da < db ? -1 : 1;
    } else if (na !== nb) {
      return na ? -1 : 1;
    } else if (ia !== ib) {
      return ia < ib ? -1 : 1;
    }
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
      // "integer" is the historical name; any plain decimal version/sequence value is accepted.
      if (typeof rawVal !== 'number' && typeof rawVal !== 'string') continue;
      const current = parseExactDecimal(rawVal);
      if (!current) continue;
      const prevRaw = state.maxByRuleIndex.get(i);
      const prev = prevRaw !== undefined ? parseExactDecimal(prevRaw) : null;
      if (prev && compareExactDecimal(current, prev) < 0) {
        return {
          regressed: true,
          eventDetail: `Non-monotonic regression at "${label}": observed ${current.text} after higher version ${prev.text}.`,
        };
      }
      if (!prev || compareExactDecimal(current, prev) > 0) {
        state.maxByRuleIndex.set(i, current.text);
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
      if (compareSemver(rawVal, rawVal) === null) continue;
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
