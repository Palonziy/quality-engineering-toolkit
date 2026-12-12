import crypto from 'node:crypto';

export const BUILTIN_TEMPLATE_VARS = new Set<string>([
  'TRIAL_UUID',
  'TRIAL_INDEX',
  'WORKER_INDEX',
  'ITERATION_INDEX',
  'OP_ID',
  'IDEMPOTENCY_KEY',
  'TIMESTAMP_MS',
  'ISO_NOW',
]);

const PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

export function createTrialTemplateContext(trialIndex: number): Record<string, string> {
  return {
    TRIAL_UUID: crypto.randomUUID(),
    TRIAL_INDEX: String(trialIndex),
    TIMESTAMP_MS: String(Date.now()),
    ISO_NOW: new Date().toISOString(),
  };
}

export function interpolateTemplateString(
  raw: string,
  vars: Record<string, string>,
  encodeUriComponents = false,
): string {
  return raw.replace(PLACEHOLDER_REGEX, (full, name: string) => {
    if (!Object.hasOwn(vars, name)) return full;
    const val = vars[name];
    if (typeof val !== 'string') return full;
    return encodeUriComponents ? encodeURIComponent(val) : val;
  });
}

export function interpolateTemplateValue(
  val: unknown,
  vars: Record<string, string>,
  typedVars?: Record<string, unknown>,
): unknown {
  if (typeof val === 'string') {
    if (typedVars) {
      const exactMatch = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/.exec(val);
      if (exactMatch?.[1] && Object.hasOwn(typedVars, exactMatch[1])) {
        return typedVars[exactMatch[1]];
      }
    }
    return interpolateTemplateString(val, vars, false);
  }
  if (Array.isArray(val)) {
    return val.map((item) => interpolateTemplateValue(item, vars, typedVars));
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = interpolateTemplateValue(v, vars, typedVars);
    }
    return out;
  }
  return val;
}
