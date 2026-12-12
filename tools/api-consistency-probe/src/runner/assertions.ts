import util from 'node:util';
import { interpolateTemplateValue } from '../config/template-vars.js';
import type { ProbeAssertionRule } from '../domain/types.js';

export interface AssertionContext {
  status: number;
  headers: Record<string, string>;
  parsedJson: unknown;
  hasValidJson: boolean;
  runtimeVars: Record<string, string>;
  runtimeTypedVars?: Record<string, unknown>;
  initialEtag?: string | null;
}

function interpolateAssertionExpected(
  val: unknown,
  vars: Record<string, string>,
  typedVars?: Record<string, unknown>,
): unknown {
  if (typeof val === 'string' && typedVars) {
    const exactMatch = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/.exec(val);
    if (exactMatch?.[1] && Object.hasOwn(typedVars, exactMatch[1])) {
      return typedVars[exactMatch[1]];
    }
  }
  return interpolateTemplateValue(val, vars);
}

export type JsonPathSegment =
  { kind: 'key'; name: string } | { kind: 'index'; index: number } | { kind: 'wildcard' };

export type JsonPathParseResult =
  { ok: true; segments: JsonPathSegment[] } | { ok: false; error: string };

const SUPPORTED_JSONPATH_HINT =
  'Supported syntax: $, .name, ["name"], [0], [*] and .* (no filters, slices, unions, negative indexes or recursive descent).';

/**
 * Parses the supported JSONPath subset. Anything outside the subset is reported as an error rather
 * than being reinterpreted as a property name that can never match.
 */
export function parseJsonPath(rawPath: string): JsonPathParseResult {
  const text = rawPath.trim();
  const segments: JsonPathSegment[] = [];
  const fail = (reason: string): JsonPathParseResult => ({
    ok: false,
    error: `Unsupported JSONPath "${rawPath}": ${reason}. ${SUPPORTED_JSONPATH_HINT}`,
  });
  if (text === '') return fail('path is empty');

  let i = 0;
  if (text[0] === '$') {
    i = 1;
  } else if (text[0] !== '[' && text[0] !== '.') {
    // Bare relative form such as "id" or "items[0].id".
    let end = i;
    while (end < text.length && text[end] !== '.' && text[end] !== '[') end += 1;
    segments.push({ kind: 'key', name: text.slice(i, end) });
    i = end;
  }

  while (i < text.length) {
    const ch = text[i];
    if (ch === '.') {
      if (text[i + 1] === '.') return fail('recursive descent ("..") is not supported');
      i += 1;
      if (text[i] === '*') {
        segments.push({ kind: 'wildcard' });
        i += 1;
        continue;
      }
      let end = i;
      while (end < text.length && text[end] !== '.' && text[end] !== '[') end += 1;
      if (end === i) return fail('empty property name after "."');
      const name = text.slice(i, end);
      if (/[?()@:,*]/.test(name)) return fail(`unsupported token in ".${name}"`);
      segments.push({ kind: 'key', name });
      i = end;
      continue;
    }
    if (ch === '[') {
      const quote = text[i + 1];
      if (quote === "'" || quote === '"') {
        let end = i + 2;
        let name = '';
        let closed = false;
        while (end < text.length) {
          const c = text[end];
          if (c === '\\' && end + 1 < text.length) {
            name += text[end + 1] ?? '';
            end += 2;
            continue;
          }
          if (c === quote) {
            closed = true;
            break;
          }
          name += c ?? '';
          end += 1;
        }
        if (!closed || text[end + 1] !== ']') return fail('unterminated quoted property name');
        segments.push({ kind: 'key', name });
        i = end + 2;
        continue;
      }
      const close = text.indexOf(']', i);
      if (close < 0) return fail('missing closing "]"');
      const inner = text.slice(i + 1, close).trim();
      if (inner === '*') {
        segments.push({ kind: 'wildcard' });
      } else if (/^\d+$/.test(inner)) {
        segments.push({ kind: 'index', index: Number(inner) });
      } else if (/^-\d+$/.test(inner)) {
        return fail(`negative index [${inner}] is not supported`);
      } else if (inner.startsWith('?') || inner.startsWith('(')) {
        return fail(`filter/script expression [${inner}] is not supported`);
      } else if (inner.includes(':')) {
        return fail(`slice [${inner}] is not supported`);
      } else if (inner.includes(',')) {
        return fail(`union [${inner}] is not supported`);
      } else {
        return fail(`unquoted bracket selector [${inner}]; quote property names as ["${inner}"]`);
      }
      i = close + 1;
      continue;
    }
    return fail(`unexpected character "${ch ?? ''}" at position ${String(i)}`);
  }

  return { ok: true, segments };
}

/** Returns an error message when `rawPath` is outside the supported subset, otherwise null. */
export function validateJsonPathSyntax(rawPath: string): string | null {
  const parsed = parseJsonPath(rawPath);
  return parsed.ok ? null : parsed.error;
}

/**
 * Evaluates the supported JSONPath subset.
 *
 * `missing` counts elements that a wildcard / implicit array mapping selected but that lack the
 * requested field. Value assertions treat `missing > 0` as a failure, so a partially populated
 * collection can never satisfy an "every element" check by silently dropping elements.
 */
export function extractJsonPathValues(
  root: unknown,
  rawPath: string,
): { found: boolean; values: unknown[]; missing: number } {
  const parsed = parseJsonPath(rawPath);
  if (!parsed.ok) {
    return { found: false, values: [], missing: 0 };
  }
  if (parsed.segments.length === 0) {
    return { found: root !== undefined, values: [root], missing: 0 };
  }

  let currentValues: unknown[] = [root];
  let missing = 0;

  for (const seg of parsed.segments) {
    const nextValues: unknown[] = [];
    let segMissing = 0;
    const numericKey = seg.kind === 'key' && /^\d+$/.test(seg.name) ? Number(seg.name) : null;

    for (const item of currentValues) {
      if (Array.isArray(item)) {
        const arr = item as unknown[];
        if (seg.kind === 'wildcard') {
          nextValues.push(...arr);
        } else if (seg.kind === 'index' || numericKey !== null) {
          const idx = seg.kind === 'index' ? seg.index : (numericKey ?? -1);
          if (idx >= 0 && idx < arr.length) {
            nextValues.push(arr[idx]);
          } else {
            segMissing += 1;
          }
        } else {
          // Implicit mapping of a property over array elements.
          for (const el of arr) {
            if (
              el !== null &&
              typeof el === 'object' &&
              !Array.isArray(el) &&
              Object.hasOwn(el, seg.name)
            ) {
              nextValues.push((el as Record<string, unknown>)[seg.name]);
            } else {
              segMissing += 1;
            }
          }
        }
      } else if (item !== null && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        if (seg.kind === 'wildcard') {
          nextValues.push(...Object.values(rec));
        } else if (seg.kind === 'key' && Object.hasOwn(rec, seg.name)) {
          nextValues.push(rec[seg.name]);
        } else {
          segMissing += 1;
        }
      } else {
        segMissing += 1;
      }
    }

    if (nextValues.length === 0) {
      return { found: false, values: [], missing: 0 };
    }
    missing += segMissing;
    currentValues = nextValues;
  }

  return { found: true, values: currentValues, missing };
}

/** Strips the weak-validator prefix and surrounding whitespace from an entity tag. */
export function normalizeEtag(raw: string): string {
  return raw.trim().replace(/^W\//i, '');
}

/** RFC 9110 weak comparison: `W/"1"` and `"1"` denote the same representation. */
export function etagsWeakEqual(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  if (!a || !b) return false;
  return normalizeEtag(a) === normalizeEtag(b);
}

const CANONICAL_DECIMAL_REGEX = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/;

/**
 * Equality used by equals / notEquals / in / notIn and the item matchers.
 *
 * Values are equal when they are deep-strict-equal, or when one is a number and the other is the
 * canonical decimal text of that same number (5 and "5"). No other coercion is applied: "5.0",
 * " 5", true/"true" and null/"null" are all different from their counterparts.
 */
export function assertionValuesEqual(actual: unknown, expected: unknown): boolean {
  if (util.isDeepStrictEqual(actual, expected)) return true;
  if (typeof actual === 'number' && typeof expected === 'string') {
    return Number.isFinite(actual) && String(actual) === expected;
  }
  if (typeof actual === 'string' && typeof expected === 'number') {
    return Number.isFinite(expected) && String(expected) === actual;
  }
  return false;
}

/** Numeric operators accept numbers and canonical decimal strings (same rule as equality). */
function toComparableNumber(val: unknown): number | null {
  if (typeof val === 'number') return Number.isFinite(val) ? val : null;
  if (typeof val === 'string' && CANONICAL_DECIMAL_REGEX.test(val)) return Number(val);
  return null;
}

export function extractSelectorTypedValue(
  selector: string,
  status: number,
  headers: Record<string, string>,
  parsedJson: unknown,
  hasValidJson: boolean,
): { stringValue: string; typedValue: unknown } | null {
  const trimmed = selector.trim();
  if (trimmed === '$status') {
    return { stringValue: String(status), typedValue: status };
  }
  if (trimmed.toLowerCase().startsWith('$header.')) {
    const hName = trimmed.slice('$header.'.length).trim().toLowerCase();
    const hv = headers[hName];
    return hv !== undefined && hv !== '' ? { stringValue: hv, typedValue: hv } : null;
  }
  if (!hasValidJson) return null;
  const lookup = extractJsonPathValues(parsedJson, trimmed);
  const first = lookup.values[0];
  if (!lookup.found || first === undefined || first === null) {
    return null;
  }
  if (typeof first === 'string') {
    return first === '' ? null : { stringValue: first, typedValue: first };
  }
  if (typeof first === 'number' || typeof first === 'boolean') {
    return { stringValue: String(first), typedValue: first };
  }
  return { stringValue: JSON.stringify(first), typedValue: first };
}

export function extractSelectorValue(
  selector: string,
  status: number,
  headers: Record<string, string>,
  parsedJson: unknown,
  hasValidJson: boolean,
): string | null {
  const res = extractSelectorTypedValue(selector, status, headers, parsedJson, hasValidJson);
  return res ? res.stringValue : null;
}

function resolveRuleTarget(
  rule: ProbeAssertionRule,
  ctx: AssertionContext,
): { found: boolean; values: unknown[]; missing: number; label: string } {
  if (rule.header) {
    const val = ctx.headers[rule.header.trim().toLowerCase()];
    return {
      found: val !== undefined,
      values: val !== undefined ? [val] : [],
      missing: 0,
      label: `$header.${rule.header}`,
    };
  }
  const pathStr = rule.path ?? '$';
  const lookup = extractJsonPathValues(ctx.parsedJson, pathStr);
  return { ...lookup, label: pathStr };
}

export function evaluateProbeAssertionRules(
  rules: ProbeAssertionRule[],
  ctx: AssertionContext,
): { passed: boolean; failedDetail: string | null } {
  for (const rule of rules) {
    const target = resolveRuleTarget(rule, ctx);

    if (rule.absent !== undefined) {
      const hasNonNull = target.found && target.values.some((v) => v !== null && v !== undefined);
      if (rule.absent && hasNonNull) {
        return { passed: false, failedDetail: `Expected "${target.label}" to be absent.` };
      }
      if (!rule.absent && !hasNonNull) {
        return { passed: false, failedDetail: `Expected "${target.label}" to exist.` };
      }
      if (rule.absent) continue;
    }

    if (rule.exists !== undefined) {
      const hasNonNull = target.found && target.values.some((v) => v !== null && v !== undefined);
      if (rule.exists && !hasNonNull) {
        return { passed: false, failedDetail: `Expected "${target.label}" to exist.` };
      }
      if (!rule.exists && hasNonNull) {
        return { passed: false, failedDetail: `Expected "${target.label}" to be absent.` };
      }
      if (!rule.exists) continue;
    }

    if (rule.etagChanged !== undefined) {
      const currEtag = ctx.headers['etag'] ?? null;
      if (rule.etagChanged) {
        if (!ctx.initialEtag) {
          return {
            passed: false,
            failedDetail:
              'etagChanged requires an initial write ETag to verify change (none returned by write trigger).',
          };
        }
        if (!currEtag || etagsWeakEqual(currEtag, ctx.initialEtag)) {
          return {
            passed: false,
            failedDetail: `Expected ETag to change from ${ctx.initialEtag}, got ${currEtag ?? 'none'}.`,
          };
        }
      } else if (!etagsWeakEqual(currEtag, ctx.initialEtag)) {
        return {
          passed: false,
          failedDetail: `Expected ETag to equal ${ctx.initialEtag ?? 'none'}, got ${currEtag ?? 'none'}.`,
        };
      }
    }

    const hasValueOperator =
      rule.equals !== undefined ||
      rule.notEquals !== undefined ||
      rule.in !== undefined ||
      rule.notIn !== undefined ||
      rule.gt !== undefined ||
      rule.gte !== undefined ||
      rule.lt !== undefined ||
      rule.lte !== undefined ||
      rule.arrayLengthMin !== undefined ||
      rule.containsItem !== undefined ||
      rule.everyItem !== undefined ||
      rule.timestampGte !== undefined;
    if (hasValueOperator && target.found && target.missing > 0) {
      return {
        passed: false,
        failedDetail: `${String(target.missing)} element(s) selected by "${target.label}" lack the field (${String(target.values.length)} have it).`,
      };
    }

    if (rule.equals !== undefined) {
      const expected = interpolateAssertionExpected(
        rule.equals,
        ctx.runtimeVars,
        ctx.runtimeTypedVars,
      );
      if (!target.found || !target.values.every((v) => assertionValuesEqual(v, expected))) {
        return {
          passed: false,
          failedDetail: `Assertion at "${target.label}" expected ${JSON.stringify(expected)}, got ${target.found ? JSON.stringify(target.values[0]) : 'missing'}.`,
        };
      }
    }

    if (rule.notEquals !== undefined) {
      const unexpected = interpolateAssertionExpected(
        rule.notEquals,
        ctx.runtimeVars,
        ctx.runtimeTypedVars,
      );
      if (!target.found || target.values.some((v) => assertionValuesEqual(v, unexpected))) {
        return {
          passed: false,
          failedDetail: `Assertion at "${target.label}" disallowed ${JSON.stringify(unexpected)}.`,
        };
      }
    }

    if (rule.in) {
      const allowed = rule.in.map((el) =>
        interpolateAssertionExpected(el, ctx.runtimeVars, ctx.runtimeTypedVars),
      );
      if (
        !target.found ||
        !target.values.every((v) => allowed.some((a) => assertionValuesEqual(v, a)))
      ) {
        return {
          passed: false,
          failedDetail: `Assertion at "${target.label}" expected value in ${JSON.stringify(allowed)}.`,
        };
      }
    }

    if (rule.notIn) {
      const disallowed = rule.notIn.map((el) =>
        interpolateAssertionExpected(el, ctx.runtimeVars, ctx.runtimeTypedVars),
      );
      if (
        !target.found ||
        target.values.some((v) => disallowed.some((d) => assertionValuesEqual(v, d)))
      ) {
        return {
          passed: false,
          failedDetail: `Assertion at "${target.label}" matched disallowed value.`,
        };
      }
    }

    if (
      rule.gt !== undefined ||
      rule.gte !== undefined ||
      rule.lt !== undefined ||
      rule.lte !== undefined
    ) {
      const numbers = target.values.map(toComparableNumber);
      if (!target.found || numbers.some((n) => n === null)) {
        return {
          passed: false,
          failedDetail: `Numeric assertion at "${target.label}" expected number(s).`,
        };
      }
      for (const n of numbers) {
        if (n === null) continue;
        if (rule.gt !== undefined && !(n > rule.gt)) {
          return {
            passed: false,
            failedDetail: `Expected "${target.label}" (${String(n)}) > ${String(rule.gt)}.`,
          };
        }
        if (rule.gte !== undefined && !(n >= rule.gte)) {
          return {
            passed: false,
            failedDetail: `Expected "${target.label}" (${String(n)}) >= ${String(rule.gte)}.`,
          };
        }
        if (rule.lt !== undefined && !(n < rule.lt)) {
          return {
            passed: false,
            failedDetail: `Expected "${target.label}" (${String(n)}) < ${String(rule.lt)}.`,
          };
        }
        if (rule.lte !== undefined && !(n <= rule.lte)) {
          return {
            passed: false,
            failedDetail: `Expected "${target.label}" (${String(n)}) <= ${String(rule.lte)}.`,
          };
        }
      }
    }

    if (rule.arrayLengthMin !== undefined) {
      const minLen = rule.arrayLengthMin;
      if (
        !target.found ||
        !target.values.every((arr) => Array.isArray(arr) && arr.length >= minLen)
      ) {
        return {
          passed: false,
          failedDetail: `Expected array at "${target.label}" length >= ${String(minLen)}.`,
        };
      }
    }

    if (rule.containsItem) {
      const matcher = rule.containsItem;
      if (!target.found || !target.values.every((v) => Array.isArray(v))) {
        return {
          passed: false,
          failedDetail: `Expected array at "${target.label}" for containsItem.`,
        };
      }
      const matched = target.values.every((container) =>
        (container as unknown[]).some((el) => {
          if (matcher.equals !== undefined) {
            const exp = interpolateAssertionExpected(
              matcher.equals,
              ctx.runtimeVars,
              ctx.runtimeTypedVars,
            );
            if (matcher.path) {
              const sub = extractJsonPathValues(el, matcher.path);
              return sub.found && sub.values.some((sv) => assertionValuesEqual(sv, exp));
            }
            return assertionValuesEqual(el, exp);
          }
          if (matcher.fields) {
            return Object.entries(matcher.fields).every(([fp, fv]) => {
              const exp = interpolateAssertionExpected(fv, ctx.runtimeVars, ctx.runtimeTypedVars);
              const sub = extractJsonPathValues(el, fp);
              return sub.found && sub.values.some((sv) => assertionValuesEqual(sv, exp));
            });
          }
          return false;
        }),
      );
      if (!matched) {
        return {
          passed: false,
          failedDetail: `Array at "${target.label}" did not contain expected matching item.`,
        };
      }
    }

    if (rule.everyItem) {
      if (
        !target.found ||
        !target.values.every((container) => Array.isArray(container) && container.length > 0)
      ) {
        return {
          passed: false,
          failedDetail: `Expected non-empty array at "${target.label}" for everyItem check.`,
        };
      }
      const exp = interpolateAssertionExpected(
        rule.everyItem.equals,
        ctx.runtimeVars,
        ctx.runtimeTypedVars,
      );
      const itemPath = rule.everyItem.path;
      const allOk = target.values.every((container) =>
        (container as unknown[]).every((el) => {
          const sub = extractJsonPathValues(el, itemPath);
          return (
            sub.found &&
            sub.missing === 0 &&
            sub.values.every((sv) => assertionValuesEqual(sv, exp))
          );
        }),
      );
      if (!allOk) {
        return {
          passed: false,
          failedDetail: `Not every item in "${target.label}" matched ${itemPath} = ${JSON.stringify(exp)}.`,
        };
      }
    }

    if (rule.timestampGte !== undefined) {
      const rawExpected = interpolateTemplateValue(rule.timestampGte, ctx.runtimeVars);
      const expectedStr = JSON.stringify(rawExpected);
      const expectedMs = typeof rawExpected === 'string' ? Date.parse(rawExpected) : NaN;
      const toleranceMs = rule.timestampToleranceMs ?? 0;
      if (
        !target.found ||
        Number.isNaN(expectedMs) ||
        !target.values.every((rawVal) => {
          const actualMs = typeof rawVal === 'string' ? Date.parse(rawVal) : NaN;
          return !Number.isNaN(actualMs) && actualMs + toleranceMs >= expectedMs;
        })
      ) {
        return {
          passed: false,
          failedDetail: `Timestamp at "${target.label}" (${JSON.stringify(target.values[0] ?? 'missing')}) is earlier than ${expectedStr}.`,
        };
      }
    }
  }

  return { passed: true, failedDetail: null };
}
