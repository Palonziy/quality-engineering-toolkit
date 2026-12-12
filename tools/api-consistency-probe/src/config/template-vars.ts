import crypto from 'node:crypto';

export const BUILTIN_TEMPLATE_VARS = new Set<string>([
  'SAMPLE_UUID',
  'SAMPLE_INDEX',
  'SAMPLE_TIMESTAMP_MS',
  'SAMPLE_ISO',
]);

const PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** Raised when a `${name}` placeholder has no value at the moment a request is built. */
export class UnresolvedTemplateVariableError extends Error {
  readonly variableNames: string[];

  constructor(variableNames: string[], context: string) {
    const list = variableNames.map((n) => `\${${n}}`).join(', ');
    super(
      `Unresolved template variable(s) ${list} in ${context}; no setup/write/probe "extract" produced a value and none was supplied by the environment.`,
    );
    this.name = 'UnresolvedTemplateVariableError';
    this.variableNames = variableNames;
  }
}

export function createSampleTemplateContext(sampleIndex: number): Record<string, string> {
  return {
    SAMPLE_UUID: crypto.randomUUID(),
    SAMPLE_INDEX: String(sampleIndex),
    SAMPLE_TIMESTAMP_MS: String(Date.now()),
    SAMPLE_ISO: new Date().toISOString(),
  };
}

/** Own-property lookup: names such as "constructor" or "toString" never resolve via prototypes. */
function lookupTemplateVar(vars: Record<string, string>, name: string): string | undefined {
  if (!Object.hasOwn(vars, name)) return undefined;
  const val = vars[name];
  return typeof val === 'string' ? val : undefined;
}

export function interpolateTemplateString(
  raw: string,
  vars: Record<string, string>,
  encodeUriComponents = false,
): string {
  return raw.replace(PLACEHOLDER_REGEX, (full, name: string) => {
    const val = lookupTemplateVar(vars, name);
    if (val === undefined) return full;
    return encodeUriComponents ? encodeURIComponent(val) : val;
  });
}

export function interpolateTemplateValue(val: unknown, vars: Record<string, string>): unknown {
  if (typeof val === 'string') {
    return interpolateTemplateString(val, vars, false);
  }
  if (Array.isArray(val)) {
    return val.map((item) => interpolateTemplateValue(item, vars));
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = interpolateTemplateValue(v, vars);
    }
    return out;
  }
  return val;
}

/** Collects every `${name}` placeholder referenced anywhere inside a string/array/object value. */
export function collectTemplateRefs(
  val: unknown,
  out: Set<string> = new Set<string>(),
): Set<string> {
  if (typeof val === 'string') {
    for (const match of val.matchAll(PLACEHOLDER_REGEX)) {
      if (match[1]) out.add(match[1]);
    }
  } else if (Array.isArray(val)) {
    for (const item of val) collectTemplateRefs(item, out);
  } else if (val !== null && typeof val === 'object') {
    for (const v of Object.values(val)) collectTemplateRefs(v, out);
  }
  return out;
}

/** Names referenced by `values` that have no own entry in `vars`, sorted for stable messages. */
export function findUnresolvedTemplateRefs(
  values: ReadonlyArray<unknown>,
  vars: Record<string, string>,
): string[] {
  const refs = new Set<string>();
  for (const v of values) collectTemplateRefs(v, refs);
  return Array.from(refs)
    .filter((name) => lookupTemplateVar(vars, name) === undefined)
    .sort();
}

/** Throws UnresolvedTemplateVariableError when any placeholder in `values` cannot be resolved. */
export function assertTemplateRefsResolved(
  values: ReadonlyArray<unknown>,
  vars: Record<string, string>,
  context: string,
): void {
  const missing = findUnresolvedTemplateRefs(values, vars);
  if (missing.length > 0) {
    throw new UnresolvedTemplateVariableError(missing, context);
  }
}
