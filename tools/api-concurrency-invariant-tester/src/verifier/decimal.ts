/**
 * Exact decimal arithmetic for invariant evaluation.
 *
 * Money-like values must never be compared with a fixed absolute epsilon: a tolerance of
 * 1e-9 is far smaller than the rounding error of a double near 1e7, which produced false
 * "balance mismatch" violations. Values are converted to a scaled BigInt instead (from the
 * shortest round-trip representation of a JSON number, or from a numeric string), and
 * arithmetic is carried out exactly.
 */

export interface DecimalValue {
  /** Unscaled integer: value = int / 10^scale. */
  int: bigint;
  scale: number;
  /** True when the value came from a numeric string and is therefore exact. */
  exact: boolean;
}

export type DecimalParseResult = { ok: true; value: DecimalValue } | { ok: false; reason: string };

const NUMERIC_LEXEME = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d{1,4}))?$/;
const MAX_NUMERIC_STRING_LENGTH = 80;
const MAX_ABS_EXPONENT = 400;

function parseLexeme(text: string, exact: boolean): DecimalParseResult {
  const m = NUMERIC_LEXEME.exec(text);
  if (!m) {
    return { ok: false, reason: `"${text.slice(0, 40)}" is not a decimal number` };
  }
  const sign = m[1] === '-' ? -1n : 1n;
  const intDigits = m[2] ?? '';
  const fracDigits = m[3] ?? '';
  if (intDigits.length === 0 && fracDigits.length === 0) {
    return { ok: false, reason: `"${text.slice(0, 40)}" is not a decimal number` };
  }
  const exponent = m[4] !== undefined ? Number(m[4]) : 0;
  if (Math.abs(exponent) > MAX_ABS_EXPONENT) {
    return { ok: false, reason: 'exponent is out of the supported range' };
  }
  let int = BigInt(`${intDigits}${fracDigits}` || '0') * sign;
  let scale = fracDigits.length - exponent;
  if (scale < 0) {
    int *= 10n ** BigInt(-scale);
    scale = 0;
  }
  return { ok: true, value: normalizeDecimal({ int, scale, exact }) };
}

function normalizeDecimal(value: DecimalValue): DecimalValue {
  let { int, scale } = value;
  while (scale > 0 && int % 10n === 0n) {
    int /= 10n;
    scale -= 1;
  }
  return { int, scale, exact: value.exact };
}

/**
 * Converts a JSON value to an exact decimal. Accepts finite numbers and numeric strings.
 * Integers outside the IEEE-754 safe range are refused: they were already rounded when the
 * JSON document was parsed, so any comparison made with them would be unreliable.
 */
export function parseDecimal(raw: unknown): DecimalParseResult {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw)) {
      return { ok: false, reason: 'value is not a finite number' };
    }
    if (Number.isInteger(raw) && !Number.isSafeInteger(raw)) {
      return {
        ok: false,
        reason:
          'integer is outside the safe range (beyond 2^53) and lost precision when the JSON was parsed; have the API return it as a string',
      };
    }
    return parseLexeme(String(raw), false);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_NUMERIC_STRING_LENGTH) {
      return { ok: false, reason: 'string is not a decimal number' };
    }
    return parseLexeme(trimmed, true);
  }
  return {
    ok: false,
    reason: `expected a number or numeric string, got ${raw === null ? 'null' : typeof raw}`,
  };
}

function align(a: DecimalValue, b: DecimalValue): { a: bigint; b: bigint; scale: number } {
  const scale = Math.max(a.scale, b.scale);
  return {
    a: a.int * 10n ** BigInt(scale - a.scale),
    b: b.int * 10n ** BigInt(scale - b.scale),
    scale,
  };
}

export function addDecimal(a: DecimalValue, b: DecimalValue): DecimalValue {
  const al = align(a, b);
  return normalizeDecimal({ int: al.a + al.b, scale: al.scale, exact: a.exact && b.exact });
}

export function subtractDecimal(a: DecimalValue, b: DecimalValue): DecimalValue {
  const al = align(a, b);
  return normalizeDecimal({ int: al.a - al.b, scale: al.scale, exact: a.exact && b.exact });
}

export function multiplyDecimalByInteger(a: DecimalValue, factor: number): DecimalValue {
  return normalizeDecimal({ int: a.int * BigInt(factor), scale: a.scale, exact: a.exact });
}

export function absDecimal(a: DecimalValue): DecimalValue {
  return { int: a.int < 0n ? -a.int : a.int, scale: a.scale, exact: a.exact };
}

/** Returns -1, 0 or 1. */
export function compareDecimal(a: DecimalValue, b: DecimalValue): number {
  const al = align(a, b);
  return al.a < al.b ? -1 : al.a > al.b ? 1 : 0;
}

export function formatDecimal(value: DecimalValue): string {
  const negative = value.int < 0n;
  const digits = (negative ? -value.int : value.int).toString();
  if (value.scale === 0) {
    return `${negative ? '-' : ''}${digits}`;
  }
  const padded = digits.padStart(value.scale + 1, '0');
  const head = padded.slice(0, padded.length - value.scale);
  const tail = padded.slice(padded.length - value.scale);
  return `${negative ? '-' : ''}${head}.${tail}`;
}

function decimalToApproxNumber(value: DecimalValue): number {
  return Number(formatDecimal(value));
}

/**
 * Size of one unit in the last place of a double near the given magnitude. Used to derive a
 * tolerance for values a server computed in floating point: the allowance scales with the
 * operands instead of being a fixed constant.
 */
export function ulpOf(magnitude: number): number {
  const abs = Math.abs(magnitude);
  if (!Number.isFinite(abs) || abs === 0) {
    return Number.MIN_VALUE;
  }
  return 2 ** (Math.floor(Math.log2(abs)) - 52);
}

/**
 * Floating-point allowance for a sum of `terms` additions around the given operands.
 * Returns an exact zero when every operand is exact (numeric strings).
 */
export function floatToleranceFor(operands: DecimalValue[], terms: number): DecimalValue {
  if (operands.every((o) => o.exact)) {
    return { int: 0n, scale: 0, exact: true };
  }
  let maxMagnitude = 0;
  for (const operand of operands) {
    maxMagnitude = Math.max(maxMagnitude, Math.abs(decimalToApproxNumber(operand)));
  }
  const allowance = ulpOf(maxMagnitude) * (4 + 2 * Math.max(0, terms));
  const parsed = parseLexeme(String(allowance), false);
  return parsed.ok ? parsed.value : { int: 0n, scale: 0, exact: false };
}

export function halveDecimal(a: DecimalValue): DecimalValue {
  return normalizeDecimal({ int: a.int * 5n, scale: a.scale + 1, exact: a.exact });
}
