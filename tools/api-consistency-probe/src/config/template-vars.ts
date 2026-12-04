import crypto from 'node:crypto';

export const BUILTIN_TEMPLATE_VARS = new Set<string>([
  'SAMPLE_UUID',
  'SAMPLE_INDEX',
  'SAMPLE_TIMESTAMP_MS',
  'SAMPLE_ISO',
]);

const PLACEHOLDER_REGEX = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

export function createSampleTemplateContext(sampleIndex: number): Record<string, string> {
  return {
    SAMPLE_UUID: crypto.randomUUID(),
    SAMPLE_INDEX: String(sampleIndex),
    SAMPLE_TIMESTAMP_MS: String(Date.now()),
    SAMPLE_ISO: new Date().toISOString(),
  };
}

export function interpolateTemplateString(
  raw: string,
  vars: Record<string, string>,
  encodeUriComponents = false,
): string {
  return raw.replace(PLACEHOLDER_REGEX, (full, name: string) => {
    const val = vars[name];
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
