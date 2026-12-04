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

export function extractJsonPathValues(
  root: unknown,
  rawPath: string,
): { found: boolean; values: unknown[] } {
  const cleaned = rawPath.trim().replace(/^\$\.?/, '');
  if (!cleaned) {
    return { found: root !== undefined, values: [root] };
  }

  // Convert bracket notation $.items[0].id or $.items[*].id into segments
  const normalized = cleaned.replace(/\[([^\]]+)\]/g, '.$1');
  const segments = normalized.split('.').filter(Boolean);
  let currentValues: unknown[] = [root];

  for (const rawSeg of segments) {
    const seg = rawSeg.replace(/^['"]|['"]$/g, '');
    const nextValues: unknown[] = [];
    const isIndex = /^\d+$/.test(seg);
    const isWildcard = seg === '*';

    for (const item of currentValues) {
      if (Array.isArray(item)) {
        if (isWildcard) {
          nextValues.push(...(item as unknown[]));
        } else if (isIndex) {
          const idx = Number(seg);
          if (idx >= 0 && idx < item.length) {
            nextValues.push(item[idx]);
          }
        } else {
          for (const el of item) {
            if (
              el !== null &&
              typeof el === 'object' &&
              Object.hasOwn(el as Record<string, unknown>, seg)
            ) {
              nextValues.push((el as Record<string, unknown>)[seg]);
            }
          }
        }
      } else if (item !== null && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        if (isWildcard) {
          nextValues.push(...Object.values(rec));
        } else if (Object.hasOwn(rec, seg)) {
          nextValues.push(rec[seg]);
        }
      }
    }

    if (nextValues.length === 0) {
      return { found: false, values: [] };
    }
    currentValues = nextValues;
  }

  return { found: true, values: currentValues };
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
): { found: boolean; values: unknown[]; label: string } {
  if (rule.header) {
    const val = ctx.headers[rule.header.trim().toLowerCase()];
    return {
      found: val !== undefined,
      values: val !== undefined ? [val] : [],
      label: `$header.${rule.header}`,
    };
  }
  const pathStr = rule.path ?? '$';
  if (!ctx.hasValidJson) {
    return { found: false, values: [], label: pathStr };
  }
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
        if (!currEtag || currEtag === ctx.initialEtag) {
          return {
            passed: false,
            failedDetail: `Expected ETag to change from ${ctx.initialEtag}, got ${currEtag ?? 'none'}.`,
          };
        }
      } else if (!currEtag || !ctx.initialEtag || currEtag !== ctx.initialEtag) {
        return {
          passed: false,
          failedDetail: `Expected ETag to equal ${ctx.initialEtag ?? 'none'}, got ${currEtag ?? 'none'}.`,
        };
      }
    }

    if (rule.equals !== undefined) {
      const expected = interpolateAssertionExpected(
        rule.equals,
        ctx.runtimeVars,
        ctx.runtimeTypedVars,
      );
      if (!target.found || !target.values.every((v) => util.isDeepStrictEqual(v, expected))) {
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
      if (!target.found || target.values.some((v) => util.isDeepStrictEqual(v, unexpected))) {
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
        !target.values.every((v) => allowed.some((a) => util.isDeepStrictEqual(v, a)))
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
        target.values.some((v) => disallowed.some((d) => util.isDeepStrictEqual(v, d)))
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
      if (!target.found || !target.values.every((v) => typeof v === 'number')) {
        return {
          passed: false,
          failedDetail: `Numeric assertion at "${target.label}" expected number(s).`,
        };
      }
      for (const n of target.values) {
        if (typeof n !== 'number') continue;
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
              return sub.found && sub.values.some((sv) => util.isDeepStrictEqual(sv, exp));
            }
            return util.isDeepStrictEqual(el, exp);
          }
          if (matcher.fields) {
            return Object.entries(matcher.fields).every(([fp, fv]) => {
              const exp = interpolateAssertionExpected(fv, ctx.runtimeVars, ctx.runtimeTypedVars);
              const sub = extractJsonPathValues(el, fp);
              return sub.found && sub.values.some((sv) => util.isDeepStrictEqual(sv, exp));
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
          return sub.found && sub.values.every((sv) => util.isDeepStrictEqual(sv, exp));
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
      if (
        !target.found ||
        Number.isNaN(expectedMs) ||
        !target.values.every((rawVal) => {
          const actualMs = typeof rawVal === 'string' ? Date.parse(rawVal) : NaN;
          return !Number.isNaN(actualMs) && actualMs >= expectedMs;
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
