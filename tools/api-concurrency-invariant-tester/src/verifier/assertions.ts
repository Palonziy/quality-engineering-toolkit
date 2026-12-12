import util from 'node:util';
import { interpolateTemplateValue } from '../config/template-vars.js';
import type { AssertionRule } from '../domain/types.js';

export interface AssertionContext {
  status: number;
  headers: Record<string, string>;
  parsedJson: unknown;
  hasValidJson: boolean;
  runtimeVars: Record<string, string>;
  runtimeTypedVars?: Record<string, unknown>;
}

const BARE_BRACKET_NAME = /^[A-Za-z_][A-Za-z0-9_-]*$/;

/**
 * Validates a path against the small JSONPath subset this tool implements: `$`, `.name`,
 * `['name']`, `[index]` and `*` / `[*]`. Recursive descent, filters, slices, unions and
 * negative indexes are NOT supported; they used to be accepted and silently evaluated as
 * something else. Returns null when the path is supported, otherwise the reason.
 */
export function describeUnsupportedJsonPath(rawPath: string): string | null {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0) {
    return 'path is empty';
  }
  if (trimmed.includes('..')) {
    return 'recursive descent ("..") is not supported';
  }
  const body = trimmed.startsWith('$') ? trimmed.slice(1) : trimmed;
  let i = 0;
  while (i < body.length) {
    const ch = body[i];
    if (ch === ']') {
      return 'unbalanced "]"';
    }
    if (ch !== '[') {
      i += 1;
      continue;
    }
    const closeIdx = body.indexOf(']', i + 1);
    if (closeIdx === -1) {
      return 'unclosed "["';
    }
    const inside = body.slice(i + 1, closeIdx).trim();
    const quoted =
      inside.length >= 2 &&
      ((inside.startsWith("'") && inside.endsWith("'")) ||
        (inside.startsWith('"') && inside.endsWith('"')));
    if (inside.length === 0) {
      return 'empty "[]" selector';
    }
    if (!quoted) {
      if (inside.startsWith('?')) {
        return 'filter expressions ("[?(...)]") are not supported';
      }
      if (inside.includes(':')) {
        return 'array slices ("[a:b]") are not supported';
      }
      if (inside.includes(',')) {
        return 'unions ("[a,b]") are not supported';
      }
      if (/^-\d+$/.test(inside)) {
        return 'negative array indexes are not supported';
      }
      if (inside !== '*' && !/^\d+$/.test(inside) && !BARE_BRACKET_NAME.test(inside)) {
        return `unsupported selector "[${inside}]"`;
      }
    }
    i = closeIdx + 1;
  }
  return null;
}

/** Validates an `extract` selector: `$status`, `$header.<name>` or a supported JSON path. */
export function describeUnsupportedSelector(rawSelector: string): string | null {
  const trimmed = rawSelector.trim();
  if (trimmed === '$status') {
    return null;
  }
  if (trimmed.toLowerCase().startsWith('$header.')) {
    return trimmed.length > '$header.'.length ? null : 'header name is empty';
  }
  return describeUnsupportedJsonPath(trimmed);
}

function tokenizeJsonPath(rawPath: string): string[] {
  const cleaned = rawPath.trim().replace(/^\$\.?/, '');
  if (!cleaned) {
    return [];
  }

  const segments: string[] = [];
  let i = 0;
  let current = '';

  while (i < cleaned.length) {
    const ch = cleaned[i];
    if (ch === '.') {
      if (current.length > 0) {
        segments.push(current);
        current = '';
      }
      i += 1;
      continue;
    }

    if (ch === '[') {
      if (current.length > 0) {
        segments.push(current);
        current = '';
      }
      const closeIdx = cleaned.indexOf(']', i + 1);
      if (closeIdx === -1) {
        current += cleaned.slice(i);
        break;
      }
      const inside = cleaned.slice(i + 1, closeIdx).trim();
      if (inside.length > 0) {
        const unquoted =
          (inside.startsWith("'") && inside.endsWith("'") && inside.length >= 2) ||
          (inside.startsWith('"') && inside.endsWith('"') && inside.length >= 2)
            ? inside.slice(1, -1)
            : inside;
        segments.push(unquoted);
      }
      i = closeIdx + 1;
      continue;
    }

    current += ch ?? '';
    i += 1;
  }

  if (current.length > 0) {
    segments.push(current);
  }
  return segments;
}

export function extractJsonPathValues(
  root: unknown,
  rawPath: string,
): { found: boolean; values: unknown[] } {
  const segments = tokenizeJsonPath(rawPath);
  if (segments.length === 0) {
    return { found: root !== undefined, values: [root] };
  }

  let currentValues: unknown[] = [root];

  for (const seg of segments) {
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
  rule: AssertionRule,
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

export function evaluateAssertionRules(
  rules: AssertionRule[],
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

    if (rule.equals !== undefined) {
      const expected = interpolateTemplateValue(rule.equals, ctx.runtimeVars, ctx.runtimeTypedVars);
      if (!target.found || !target.values.every((v) => util.isDeepStrictEqual(v, expected))) {
        return {
          passed: false,
          failedDetail: `Assertion at "${target.label}" expected ${JSON.stringify(expected)}, got ${target.found ? JSON.stringify(target.values[0]) : 'missing'}.`,
        };
      }
    }

    if (rule.notEquals !== undefined) {
      const unexpected = interpolateTemplateValue(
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
        interpolateTemplateValue(el, ctx.runtimeVars, ctx.runtimeTypedVars),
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
        interpolateTemplateValue(el, ctx.runtimeVars, ctx.runtimeTypedVars),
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

    if (rule.arrayLengthMax !== undefined) {
      const maxLen = rule.arrayLengthMax;
      if (
        !target.found ||
        !target.values.every((arr) => Array.isArray(arr) && arr.length <= maxLen)
      ) {
        return {
          passed: false,
          failedDetail: `Expected array at "${target.label}" length <= ${String(maxLen)}.`,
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
            const exp = interpolateTemplateValue(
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
              const exp = interpolateTemplateValue(fv, ctx.runtimeVars, ctx.runtimeTypedVars);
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
      const exp = interpolateTemplateValue(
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
  }

  return { passed: true, failedDetail: null };
}
