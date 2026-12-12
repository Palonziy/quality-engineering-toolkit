import type {
  InvariantCheckResult,
  InvariantRuleConfig,
  OperationRecord,
  StateSnapshotRecord,
} from '../domain/types.js';
import { formatSafeSummary } from '../security/redaction.js';
import { evaluateAssertionRules, extractJsonPathValues } from './assertions.js';
import {
  absDecimal,
  addDecimal,
  compareDecimal,
  floatToleranceFor,
  formatDecimal,
  halveDecimal,
  multiplyDecimalByInteger,
  parseDecimal,
  subtractDecimal,
  type DecimalValue,
} from './decimal.js';

export interface InvariantEvaluationContext {
  operations: OperationRecord[];
  initialState?: StateSnapshotRecord;
  initialStateHeaders?: Record<string, string>;
  initialStateJson: unknown;
  initialStateHasJson: boolean;
  finalState?: StateSnapshotRecord;
  finalStateHeaders?: Record<string, string>;
  finalStateJson: unknown;
  finalStateHasJson: boolean;
  reconcileEffectCount: number | null;
  runtimeVars?: Record<string, string>;
  runtimeTypedVars?: Record<string, unknown>;
  secretValues?: ReadonlyArray<string>;
}

type NumericResolution = { ok: true; values: DecimalValue[] } | { ok: false; reason: string };

/**
 * Resolves EVERY value matched by the path (a wildcard path matches many) as an exact
 * decimal. A single non-numeric match makes the whole lookup unusable, because a rule that
 * silently ignored some matches could pass while one of them violates it.
 */
function resolveDecimalsFromSource(
  source: 'finalState' | 'initialState' | undefined,
  path: string,
  ctx: InvariantEvaluationContext,
): NumericResolution {
  const effectiveSource = source ?? 'finalState';
  const hasJson =
    effectiveSource === 'initialState' ? ctx.initialStateHasJson : ctx.finalStateHasJson;
  const jsonRoot = effectiveSource === 'initialState' ? ctx.initialStateJson : ctx.finalStateJson;

  if (!hasJson) {
    return { ok: false, reason: `${effectiveSource} JSON is unavailable` };
  }

  const extracted = extractJsonPathValues(jsonRoot, path);
  if (!extracted.found || extracted.values.length === 0) {
    return {
      ok: false,
      reason: `Expected finite numeric value at ${effectiveSource} path "${path}" (path not found)`,
    };
  }
  const values: DecimalValue[] = [];
  for (const [idx, raw] of extracted.values.entries()) {
    const parsed = parseDecimal(raw);
    if (!parsed.ok) {
      const which = extracted.values.length > 1 ? ` (match #${String(idx + 1)})` : '';
      return {
        ok: false,
        reason: `Expected finite numeric value at ${effectiveSource} path "${path}"${which}: ${parsed.reason}`,
      };
    }
    values.push(parsed.value);
  }
  return { ok: true, values };
}

function describeValues(values: DecimalValue[]): string {
  const shown = values.slice(0, 5).map(formatDecimal).join(', ');
  return values.length > 5 ? `${shown}, ... (${String(values.length)} values)` : shown;
}

function evaluateNumericBound(
  rule: { name: string; type: InvariantCheckResult['type']; path: string },
  source: 'finalState' | 'initialState' | undefined,
  rawBound: number | string,
  relation: '>=' | '<=' | '==',
  ctx: InvariantEvaluationContext,
): InvariantCheckResult {
  const expectedLabel = relation === '==' ? String(rawBound) : `${relation} ${String(rawBound)}`;
  const bound = parseDecimal(rawBound);
  const resolved = resolveDecimalsFromSource(source, rule.path, ctx);
  if (!bound.ok || !resolved.ok) {
    return {
      name: rule.name,
      type: rule.type,
      passed: false,
      inconclusive: true,
      expected: expectedLabel,
      actual: 'unavailable',
      message: !bound.ok
        ? `Rule bound is not a usable number: ${bound.reason}`
        : !resolved.ok
          ? resolved.reason
          : 'unavailable',
    };
  }
  const satisfies = (value: DecimalValue): boolean => {
    const cmp = compareDecimal(value, bound.value);
    return relation === '>=' ? cmp >= 0 : relation === '<=' ? cmp <= 0 : cmp === 0;
  };
  const offender = resolved.values.find((v) => !satisfies(v));
  const passed = offender === undefined;
  const count = resolved.values.length;
  const all = describeValues(resolved.values);
  const scope = count > 1 ? `all ${String(count)} values at ${rule.path}` : rule.path;
  return {
    name: rule.name,
    type: rule.type,
    passed,
    expected: expectedLabel,
    actual: all,
    message: passed
      ? `${scope} (${all}) ${relation} ${String(rawBound)}`
      : `${rule.path} (${formatDecimal(offender)}) violates ${relation} ${String(rawBound)}${count > 1 ? ` (one of ${String(count)} matched values)` : ''}`,
  };
}

function getEffectiveAcceptedCount(operations: OperationRecord[]): number {
  return operations.filter(
    (op) => op.classification === 'ACCEPTED' || op.reconciledOutcome === 'applied',
  ).length;
}

function evaluateSingleInvariant(
  rule: InvariantRuleConfig,
  ctx: InvariantEvaluationContext,
): InvariantCheckResult {
  const acceptedCount = getEffectiveAcceptedCount(ctx.operations);
  const secrets = ctx.secretValues ?? [];

  switch (rule.type) {
    case 'max-successful-operations': {
      const passed = acceptedCount <= rule.maximum;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `<= ${String(rule.maximum)}`,
        actual: String(acceptedCount),
        ...(passed && acceptedCount === 0 ? { vacuous: true } : {}),
        message: passed
          ? `Accepted operations (${String(acceptedCount)}) within maximum (${String(rule.maximum)})`
          : `Accepted operations (${String(acceptedCount)}) exceeded maximum (${String(rule.maximum)})`,
      };
    }

    case 'min-successful-operations': {
      const passed = acceptedCount >= rule.minimum;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `>= ${String(rule.minimum)}`,
        actual: String(acceptedCount),
        message: passed
          ? `Accepted operations (${String(acceptedCount)}) met minimum (${String(rule.minimum)})`
          : `Accepted operations (${String(acceptedCount)}) below minimum (${String(rule.minimum)})`,
      };
    }

    case 'exact-successful-operations': {
      const passed = acceptedCount === rule.expected;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: String(rule.expected),
        actual: String(acceptedCount),
        message: passed
          ? `Accepted operations matched expected (${String(rule.expected)})`
          : `Accepted operations (${String(acceptedCount)}) != expected (${String(rule.expected)})`,
      };
    }

    case 'numeric-minimum':
      return evaluateNumericBound(rule, rule.source, rule.minimum, '>=', ctx);

    case 'numeric-maximum':
      return evaluateNumericBound(rule, rule.source, rule.maximum, '<=', ctx);

    case 'numeric-equals':
      return evaluateNumericBound(rule, rule.source, rule.expected, '==', ctx);

    case 'balance-conservation': {
      const initialNum = resolveDecimalsFromSource('initialState', rule.path, ctx);
      const finalNum = resolveDecimalsFromSource('finalState', rule.path, ctx);
      const delta = parseDecimal(rule.deltaPerAcceptedOperation);
      const inconclusive = (message: string): InvariantCheckResult => ({
        name: rule.name,
        type: rule.type,
        passed: false,
        inconclusive: true,
        expected: 'initial + delta * accepted == final',
        actual: 'unavailable',
        message,
      });
      if (!initialNum.ok) return inconclusive(initialNum.reason);
      if (!finalNum.ok) return inconclusive(finalNum.reason);
      if (!delta.ok) return inconclusive(`deltaPerAcceptedOperation is unusable: ${delta.reason}`);
      const initialValue = initialNum.values[0];
      const finalValue = finalNum.values[0];
      if (
        initialNum.values.length !== 1 ||
        finalNum.values.length !== 1 ||
        !initialValue ||
        !finalValue
      ) {
        return inconclusive(
          `balance-conservation needs exactly one value at "${rule.path}" but matched ${String(initialNum.values.length)} (initialState) and ${String(finalNum.values.length)} (finalState); use a path without wildcards`,
        );
      }

      const expectedFinal = addDecimal(
        initialValue,
        multiplyDecimalByInteger(delta.value, acceptedCount),
      );
      const difference = absDecimal(subtractDecimal(finalValue, expectedFinal));
      // Numbers a server computed in floating point may be off by a few units in the last
      // place; the allowance scales with the operands. Numeric strings are compared exactly.
      const tolerance = floatToleranceFor([initialValue, finalValue, expectedFinal], acceptedCount);
      const halfDelta = halveDecimal(absDecimal(delta.value));
      if (delta.value.int !== 0n && compareDecimal(tolerance, halfDelta) >= 0) {
        return inconclusive(
          `Values at "${rule.path}" are too large for double precision to resolve one operation of ${formatDecimal(delta.value)}; have the API return the amount as a string or in integer minor units`,
        );
      }
      const passed = compareDecimal(difference, tolerance) <= 0;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: formatDecimal(expectedFinal),
        actual: formatDecimal(finalValue),
        ...(passed && acceptedCount === 0 ? { vacuous: true } : {}),
        message: passed
          ? `Balance conserved: ${formatDecimal(initialValue)} + (${formatDecimal(delta.value)} * ${String(acceptedCount)}) = ${formatDecimal(finalValue)}`
          : `Balance mismatch: expected ${formatDecimal(expectedFinal)}, got ${formatDecimal(finalValue)} (accepted=${String(acceptedCount)})`,
      };
    }

    case 'unique-values': {
      const seen = new Set<string>();
      const duplicates: string[] = [];
      let observedCount = 0;

      if (rule.source === 'acceptedResponses') {
        const key = rule.extractKey ?? 'id';
        const acceptedOps = ctx.operations.filter((op) => op.classification === 'ACCEPTED');
        let missingKeyCount = 0;
        for (const op of acceptedOps) {
          const raw = Object.hasOwn(op.extracted, key) ? op.extracted[key] : undefined;
          if (raw === undefined) {
            missingKeyCount += 1;
            continue;
          }
          observedCount += 1;
          const serialized = JSON.stringify(raw);
          if (seen.has(serialized)) {
            duplicates.push(formatSafeSummary(serialized, true, secrets, 60));
          } else {
            seen.add(serialized);
          }
        }
        if (duplicates.length === 0 && missingKeyCount > 0) {
          // An accepted response without the key is an unverified value, not a unique one.
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `extracted "${key}" on every accepted response`,
            actual: `${String(missingKeyCount)} of ${String(acceptedOps.length)} accepted responses lacked "${key}"`,
            message: `Cannot verify uniqueness: "${key}" was not extracted on ${String(missingKeyCount)} of ${String(acceptedOps.length)} accepted response(s)`,
          };
        }
        if (acceptedOps.length === 0) {
          return {
            name: rule.name,
            type: rule.type,
            passed: true,
            vacuous: true,
            expected: '0 duplicates',
            actual: '0 duplicates across 0 values',
            message: 'No accepted responses to compare; uniqueness was not exercised',
          };
        }
      } else {
        if (!ctx.finalStateHasJson || !rule.path) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: 'unique values',
            actual: 'unavailable',
            message: 'finalState JSON or path is unavailable for unique-values check',
          };
        }
        const extracted = extractJsonPathValues(ctx.finalStateJson, rule.path);
        if (!extracted.found || extracted.values.length === 0) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `values at "${rule.path}"`,
            actual: 'not found',
            message: `Path "${rule.path}" was not found in finalState`,
          };
        }

        const itemsToCheck: unknown[] =
          extracted.values.length === 1 && Array.isArray(extracted.values[0])
            ? (extracted.values[0] as unknown[])
            : extracted.values;

        for (const item of itemsToCheck) {
          observedCount += 1;
          const serialized = JSON.stringify(item);
          if (seen.has(serialized)) {
            duplicates.push(formatSafeSummary(serialized, true, secrets, 60));
          } else {
            seen.add(serialized);
          }
        }
      }

      const passed = duplicates.length === 0;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: '0 duplicates',
        actual: `${String(duplicates.length)} duplicates across ${String(observedCount)} values`,
        message: passed
          ? `All ${String(observedCount)} observed values are unique`
          : `Detected duplicate values: ${duplicates.slice(0, 5).join(', ')}`,
      };
    }

    case 'no-duplicate-logical-effect': {
      const maxEffects = rule.maximumEffects ?? 1;
      let observedEffects: number | null = ctx.reconcileEffectCount;
      if (rule.path) {
        if (!ctx.finalStateHasJson) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `<= ${String(maxEffects)}`,
            actual: 'unavailable',
            message: `finalState JSON unavailable to read effect path "${rule.path}"`,
          };
        }
        const extracted = extractJsonPathValues(ctx.finalStateJson, rule.path);
        const val = extracted.values[0];
        if (!extracted.found) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `<= ${String(maxEffects)}`,
            actual: 'unavailable',
            message: `Path "${rule.path}" missing in finalState for no-duplicate-logical-effect`,
          };
        }
        if (extracted.values.length > 1) {
          // A wildcard path selects the effects themselves: each match is one effect.
          observedEffects = extracted.values.length;
        } else if (typeof val === 'number' && Number.isFinite(val)) {
          observedEffects = val;
        } else if (Array.isArray(val)) {
          observedEffects = val.length;
        } else {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `numeric or array at "${rule.path}"`,
            actual: typeof val,
            message: `Expected number or array at "${rule.path}", got ${typeof val}`,
          };
        }
      }

      // Without a state path or a reconcile effect count the only evidence is the number of
      // accepted responses, which makes this rule equivalent to max-successful-operations.
      const derivedFromResponses = observedEffects === null;
      if (observedEffects === null) {
        observedEffects = acceptedCount;
      }
      const origin = derivedFromResponses
        ? ' (counted from accepted responses; configure "path" or reconcile.effectCountPath to count server-side effects)'
        : '';

      const passed = observedEffects <= maxEffects;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `<= ${String(maxEffects)}`,
        actual: String(observedEffects),
        ...(passed && derivedFromResponses && acceptedCount === 0 ? { vacuous: true } : {}),
        message: passed
          ? `Logical effect count (${String(observedEffects)}) <= ${String(maxEffects)}${origin}`
          : `Duplicate logical effects detected: observed ${String(observedEffects)} > ${String(maxEffects)}${origin}`,
      };
    }

    case 'state-transition': {
      if (!ctx.finalStateHasJson) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: `final state in [${rule.allowedTo.map((v) => JSON.stringify(v)).join(', ')}]`,
          actual: 'unavailable',
          message: 'finalState JSON is unavailable for state-transition check',
        };
      }
      if (rule.allowedFrom) {
        if (!ctx.initialStateHasJson) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `initial state at "${rule.path}"`,
            actual: 'unavailable',
            message: 'initialState JSON is unavailable for allowedFrom transition check',
          };
        }
        const initialExt = extractJsonPathValues(ctx.initialStateJson, rule.path);
        const allowedFromSet = new Set(rule.allowedFrom.map((v) => JSON.stringify(v)));
        const badInitial = initialExt.values.find((v) => !allowedFromSet.has(JSON.stringify(v)));
        const initialVal = badInitial !== undefined ? badInitial : initialExt.values[0];
        const fromAllowed =
          initialExt.found && initialExt.values.every((v) => allowedFromSet.has(JSON.stringify(v)));
        if (!fromAllowed) {
          const initialDisplay = initialVal === undefined ? 'missing' : JSON.stringify(initialVal);
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            expected: `initial in [${rule.allowedFrom.map((v) => JSON.stringify(v)).join(', ')}]`,
            actual: formatSafeSummary(initialDisplay, true, secrets, 80),
            message: `Initial state ${formatSafeSummary(initialDisplay, true, secrets, 80)} is not in allowedFrom`,
          };
        }
      }

      const finalExt = extractJsonPathValues(ctx.finalStateJson, rule.path);
      const allowedToSet = new Set(rule.allowedTo.map((v) => JSON.stringify(v)));
      // Every matched value must be a valid target: with a wildcard path one bad element
      // out of many is still a violation.
      const badFinal = finalExt.values.find((v) => !allowedToSet.has(JSON.stringify(v)));
      const finalVal = badFinal !== undefined ? badFinal : finalExt.values[0];
      const toAllowed =
        finalExt.found && finalExt.values.every((v) => allowedToSet.has(JSON.stringify(v)));
      const finalDisplay = finalVal === undefined ? 'missing' : JSON.stringify(finalVal);
      const safeFinal = formatSafeSummary(finalDisplay, true, secrets, 80);
      return {
        name: rule.name,
        type: rule.type,
        passed: toAllowed,
        expected: `in [${rule.allowedTo.map((v) => JSON.stringify(v)).join(', ')}]`,
        actual: safeFinal,
        message: toAllowed
          ? `Final state ${safeFinal} is a valid transition target`
          : `Invalid final state ${safeFinal} at "${rule.path}"`,
      };
    }

    case 'idempotency-consistency': {
      const key = rule.extractKey ?? 'resultId';
      const acceptedWithKey = ctx.operations.filter(
        (op) => op.idempotencyKey !== undefined && op.classification === 'ACCEPTED',
      );
      if (acceptedWithKey.length === 0) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: 'accepted operations carrying idempotencyKey',
          actual: '0 matching operations',
          message: 'No accepted operations carried an idempotencyKey to verify consistency',
        };
      }

      const missingExtract = acceptedWithKey.some((op) => op.extracted[key] === undefined);
      if (missingExtract) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: `extracted "${key}" on every accepted idempotent operation`,
          actual: `missing "${key}"`,
          message: `Cannot verify idempotency consistency: "${key}" missing from extracted operation fields`,
        };
      }

      const byIdemKey = new Map<string, Set<string>>();
      for (const op of acceptedWithKey) {
        const idemKey = op.idempotencyKey;
        if (!idemKey) continue;
        const sig = JSON.stringify(op.extracted[key]);
        let bucket = byIdemKey.get(idemKey);
        if (!bucket) {
          bucket = new Set<string>();
          byIdemKey.set(idemKey, bucket);
        }
        bucket.add(sig);
      }

      const inconsistentKeys: string[] = [];
      for (const [idemKey, variants] of byIdemKey.entries()) {
        if (variants.size > 1) {
          inconsistentKeys.push(formatSafeSummary(idemKey, true, secrets, 60));
        }
      }

      const passed = inconsistentKeys.length === 0;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: 'consistent extracted outcome per idempotencyKey',
        actual: passed
          ? `${String(byIdemKey.size)} consistent keys`
          : `${String(inconsistentKeys.length)} inconsistent keys`,
        message: passed
          ? 'Idempotent operations produced consistent outcomes per key'
          : `Idempotency divergence for key(s): ${inconsistentKeys.slice(0, 5).join(', ')}`,
      };
    }

    case 'json-assertion': {
      const source = rule.source ?? 'finalState';
      const stateSnap = source === 'initialState' ? ctx.initialState : ctx.finalState;
      const headers =
        source === 'initialState' ? (ctx.initialStateHeaders ?? {}) : (ctx.finalStateHeaders ?? {});
      const hasJson = source === 'initialState' ? ctx.initialStateHasJson : ctx.finalStateHasJson;
      const jsonRoot = source === 'initialState' ? ctx.initialStateJson : ctx.finalStateJson;
      if (!stateSnap?.executed || stateSnap.status === null) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: 'valid state snapshot',
          actual: 'unavailable',
          message: `${source} snapshot is unavailable`,
        };
      }
      const res = evaluateAssertionRules([rule.assertion], {
        status: stateSnap.status,
        headers,
        parsedJson: jsonRoot,
        hasValidJson: hasJson,
        runtimeVars: ctx.runtimeVars ?? {},
        ...(ctx.runtimeTypedVars ? { runtimeTypedVars: ctx.runtimeTypedVars } : {}),
      });
      return {
        name: rule.name,
        type: rule.type,
        passed: res.passed,
        expected: 'assertion satisfied',
        actual: res.passed
          ? 'satisfied'
          : formatSafeSummary(res.failedDetail ?? 'mismatch', true, secrets),
        message: res.passed
          ? `Assertion "${rule.name}" satisfied`
          : formatSafeSummary(res.failedDetail ?? `Assertion "${rule.name}" failed`, true, secrets),
      };
    }
  }
}

export function evaluateInvariants(
  rules: InvariantRuleConfig[],
  ctx: InvariantEvaluationContext,
): InvariantCheckResult[] {
  return rules.map((rule) => evaluateSingleInvariant(rule, ctx));
}
