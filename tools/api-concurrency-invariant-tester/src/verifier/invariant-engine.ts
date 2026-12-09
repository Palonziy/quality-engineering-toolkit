import type {
  InvariantCheckResult,
  InvariantRuleConfig,
  OperationRecord,
  StateSnapshotRecord,
} from '../domain/types.js';
import { formatSafeSummary } from '../security/redaction.js';
import { evaluateAssertionRules, extractJsonPathValues } from './assertions.js';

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
        const acceptedOps = ctx.operations.filter((op) => op.classification === 'ACCEPTED');
        for (const op of acceptedOps) {
          const raw = op.extracted[key];
          if (raw === undefined) {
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
        if (acceptedOps.length > 0 && observedCount === 0) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            inconclusive: true,
            expected: `extracted "${key}" on accepted responses`,
            actual: '0 extracted values',
            message: `Cannot verify uniqueness: "${key}" was not extracted on any accepted response`,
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
        if (typeof val === 'number' && Number.isFinite(val)) {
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
        const initialVal = initialExt.values[0];
        const fromAllowed =
          initialExt.found &&
          rule.allowedFrom.some((v) => JSON.stringify(v) === JSON.stringify(initialVal));
        if (!fromAllowed) {
          return {
            name: rule.name,
            type: rule.type,
            passed: false,
            expected: `initial in [${rule.allowedFrom.map((v) => JSON.stringify(v)).join(', ')}]`,
            actual: formatSafeSummary(JSON.stringify(initialVal), true, secrets, 80),
            message: `Initial state ${formatSafeSummary(JSON.stringify(initialVal), true, secrets, 80)} is not in allowedFrom`,
          };
        }
      }

      const finalExt = extractJsonPathValues(ctx.finalStateJson, rule.path);
      const finalVal = finalExt.values[0];
      const toAllowed =
        finalExt.found &&
        rule.allowedTo.some((v) => JSON.stringify(v) === JSON.stringify(finalVal));
      const safeFinal = formatSafeSummary(JSON.stringify(finalVal), true, secrets, 80);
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
