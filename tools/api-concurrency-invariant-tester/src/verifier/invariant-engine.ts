import type {
  InvariantCheckResult,
  InvariantRuleConfig,
  OperationRecord,
  StateSnapshotRecord,
} from '../domain/types.js';
import { evaluateAssertionRules, extractJsonPathValues } from './assertions.js';

export interface InvariantEvaluationContext {
  operations: OperationRecord[];
  initialState?: StateSnapshotRecord;
  initialStateJson: unknown;
  initialStateHasJson: boolean;
  finalState?: StateSnapshotRecord;
  finalStateJson: unknown;
  finalStateHasJson: boolean;
  reconcileEffectCount: number | null;
}

function resolveNumericFromSource(
  source: 'finalState' | 'initialState' | undefined,
  path: string,
  ctx: InvariantEvaluationContext,
): { ok: true; value: number } | { ok: false; reason: string } {
  const effectiveSource = source ?? 'finalState';
  const hasJson =
    effectiveSource === 'initialState' ? ctx.initialStateHasJson : ctx.finalStateHasJson;
  const jsonRoot = effectiveSource === 'initialState' ? ctx.initialStateJson : ctx.finalStateJson;

  if (!hasJson) {
    return { ok: false, reason: `${effectiveSource} JSON is unavailable` };
  }

  const extracted = extractJsonPathValues(jsonRoot, path);
  const raw = extracted.values[0];
  if (!extracted.found || typeof raw !== 'number' || !Number.isFinite(raw)) {
    return {
      ok: false,
      reason: `Expected finite numeric value at ${effectiveSource} path "${path}"`,
    };
  }
  return { ok: true, value: raw };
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

  switch (rule.type) {
    case 'max-successful-operations': {
      const passed = acceptedCount <= rule.maximum;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `<= ${String(rule.maximum)}`,
        actual: String(acceptedCount),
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

    case 'numeric-minimum': {
      const num = resolveNumericFromSource(rule.source, rule.path, ctx);
      if (!num.ok) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: `>= ${String(rule.minimum)}`,
          actual: 'unavailable',
          message: num.reason,
        };
      }
      const passed = num.value >= rule.minimum;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `>= ${String(rule.minimum)}`,
        actual: String(num.value),
        message: passed
          ? `${rule.path} (${String(num.value)}) >= ${String(rule.minimum)}`
          : `${rule.path} (${String(num.value)}) < minimum ${String(rule.minimum)}`,
      };
    }

    case 'numeric-maximum': {
      const num = resolveNumericFromSource(rule.source, rule.path, ctx);
      if (!num.ok) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: `<= ${String(rule.maximum)}`,
          actual: 'unavailable',
          message: num.reason,
        };
      }
      const passed = num.value <= rule.maximum;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `<= ${String(rule.maximum)}`,
        actual: String(num.value),
        message: passed
          ? `${rule.path} (${String(num.value)}) <= ${String(rule.maximum)}`
          : `${rule.path} (${String(num.value)}) > maximum ${String(rule.maximum)}`,
      };
    }

    case 'numeric-equals': {
      const num = resolveNumericFromSource(rule.source, rule.path, ctx);
      if (!num.ok) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: String(rule.expected),
          actual: 'unavailable',
          message: num.reason,
        };
      }
      const passed = num.value === rule.expected;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: String(rule.expected),
        actual: String(num.value),
        message: passed
          ? `${rule.path} equals ${String(rule.expected)}`
          : `${rule.path} (${String(num.value)}) != ${String(rule.expected)}`,
      };
    }

    case 'balance-conservation': {
      const initialNum = resolveNumericFromSource('initialState', rule.path, ctx);
      const finalNum = resolveNumericFromSource('finalState', rule.path, ctx);
      if (!initialNum.ok || !finalNum.ok) {
        return {
          name: rule.name,
          type: rule.type,
          passed: false,
          inconclusive: true,
          expected: 'initial + delta * accepted == final',
          actual: 'unavailable',
          message: !initialNum.ok
            ? initialNum.reason
            : !finalNum.ok
              ? finalNum.reason
              : 'unavailable',
        };
      }
      const expectedFinal = initialNum.value + rule.deltaPerAcceptedOperation * acceptedCount;
      const passed = Math.abs(finalNum.value - expectedFinal) < 1e-9;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: String(expectedFinal),
        actual: String(finalNum.value),
        message: passed
          ? `Balance conserved: ${String(initialNum.value)} + (${String(rule.deltaPerAcceptedOperation)} * ${String(acceptedCount)}) = ${String(finalNum.value)}`
          : `Balance mismatch: expected ${String(expectedFinal)}, got ${String(finalNum.value)} (accepted=${String(acceptedCount)})`,
      };
    }

    case 'unique-values': {
      const seen = new Set<string>();
      const duplicates: string[] = [];
      let observedCount = 0;

      if (rule.source === 'acceptedResponses') {
        const key = rule.extractKey ?? 'id';
        for (const op of ctx.operations) {
          if (op.classification !== 'ACCEPTED') {
            continue;
          }
          const raw = op.extracted[key];
          if (raw === undefined) {
            continue;
          }
          observedCount += 1;
          const serialized = JSON.stringify(raw);
          if (seen.has(serialized)) {
            duplicates.push(serialized);
          } else {
            seen.add(serialized);
          }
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
        const raw = extracted.values[0];
        if (!extracted.found || !Array.isArray(raw)) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: 'array at path',
            actual: 'non-array',
            message: `Expected array at finalState path "${rule.path}"`,
          };
        }
        for (const item of raw) {
          observedCount += 1;
          const serialized = JSON.stringify(item);
          if (seen.has(serialized)) {
            duplicates.push(serialized);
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
      if (rule.path && ctx.finalStateHasJson) {
        const extracted = extractJsonPathValues(ctx.finalStateJson, rule.path);
        const val = extracted.values[0];
        if (extracted.found) {
          if (typeof val === 'number' && Number.isFinite(val)) {
            observedEffects = val;
          } else if (Array.isArray(val)) {
            observedEffects = val.length;
          }
        }
      }

      if (observedEffects === null) {
        observedEffects = acceptedCount;
      }

      const passed = observedEffects <= maxEffects;
      return {
        name: rule.name,
        type: rule.type,
        passed,
        expected: `<= ${String(maxEffects)}`,
        actual: String(observedEffects),
        message: passed
          ? `Logical effect count (${String(observedEffects)}) <= ${String(maxEffects)}`
          : `Duplicate logical effects detected: observed ${String(observedEffects)} > ${String(maxEffects)}`,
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
      if (rule.allowedFrom && ctx.initialStateHasJson) {
        const initialExt = extractJsonPathValues(ctx.initialStateJson, rule.path);
        const initialVal = initialExt.values[0];
        const fromAllowed = rule.allowedFrom.some(
          (v) => JSON.stringify(v) === JSON.stringify(initialVal),
        );
        if (!initialExt.found || !fromAllowed) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            expected: `initial in [${rule.allowedFrom.map((v) => JSON.stringify(v)).join(', ')}]`,
            actual: JSON.stringify(initialVal),
            message: `Initial state ${JSON.stringify(initialVal)} is not in allowedFrom`,
          };
        }
      }

      const finalExt = extractJsonPathValues(ctx.finalStateJson, rule.path);
      const finalVal = finalExt.values[0];
      const toAllowed =
        finalExt.found &&
        rule.allowedTo.some((v) => JSON.stringify(v) === JSON.stringify(finalVal));
      return {
        name: rule.name,
        type: rule.type,
        passed: toAllowed,
        expected: `in [${rule.allowedTo.map((v) => JSON.stringify(v)).join(', ')}]`,
        actual: JSON.stringify(finalVal),
        message: toAllowed
          ? `Final state ${JSON.stringify(finalVal)} is a valid transition target`
          : `Invalid final state ${JSON.stringify(finalVal)} at "${rule.path}"`,
      };
    }

    case 'idempotency-consistency': {
      const key = rule.extractKey ?? 'resultId';
      const byIdemKey = new Map<string, Set<string>>();
      for (const op of ctx.operations) {
        if (!op.idempotencyKey || op.classification !== 'ACCEPTED') {
          continue;
        }
        const extractedVal = op.extracted[key];
        const sig = JSON.stringify(extractedVal ?? op.httpStatus);
        let bucket = byIdemKey.get(op.idempotencyKey);
        if (!bucket) {
          bucket = new Set<string>();
          byIdemKey.set(op.idempotencyKey, bucket);
        }
        bucket.add(sig);
      }

      const inconsistentKeys: string[] = [];
      for (const [idemKey, variants] of byIdemKey.entries()) {
        if (variants.size > 1) {
          inconsistentKeys.push(idemKey);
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
        headers: {},
        parsedJson: jsonRoot,
        hasValidJson: hasJson,
        runtimeVars: {},
      });
      return {
        name: rule.name,
        type: rule.type,
        passed: res.passed,
        expected: 'assertion satisfied',
        actual: res.passed ? 'satisfied' : (res.failedDetail ?? 'mismatch'),
        message: res.passed
          ? `Assertion "${rule.name}" satisfied`
          : (res.failedDetail ?? `Assertion "${rule.name}" failed`),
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
