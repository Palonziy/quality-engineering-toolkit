/**
 * Small, dependency-free JSONPath subset used by jsonEquals / forbiddenResponseFields /
 * tokenJsonPath / extract.
 *
 * Supported: `$`, `.key`, `['key']`, `["key"]`, `[0]`, `[-1]`, `[*]`, `.*`, `..key`, `..*`,
 * `..['key']`, plus the legacy bare dotted form (`data.items.0.id`), where a non-numeric key
 * applied to an array is projected over the array's object elements.
 *
 * Not supported (rejected with JsonPathSyntaxError instead of silently never matching):
 * filters `[?(...)]`, slices `[a:b]`, unions `[a,b]`, script expressions.
 */
export type JsonPathSegment =
  | { kind: 'key'; key: string }
  | { kind: 'index'; index: number }
  | { kind: 'wildcard' }
  | { kind: 'descendantKey'; key: string }
  | { kind: 'descendantWildcard' };

export class JsonPathSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JsonPathSyntaxError';
  }
}

const UNSUPPORTED_HINT =
  'Supported syntax: $.key, $["key"], $[0], $[-1], $[*], $.*, $..key. Filters, slices, unions and script expressions are not supported.';

function fail(rawPath: string, detail: string): never {
  throw new JsonPathSyntaxError(
    `Unsupported JSONPath "${rawPath}": ${detail}. ${UNSUPPORTED_HINT}`,
  );
}

function readQuoted(rawPath: string, src: string, start: number): { value: string; next: number } {
  const quote = src[start];
  let value = '';
  let i = start + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      const escaped = src[i + 1];
      if (escaped === undefined) break;
      value += escaped;
      i += 2;
      continue;
    }
    if (ch === quote) {
      return { value, next: i + 1 };
    }
    value += ch ?? '';
    i += 1;
  }
  return fail(rawPath, 'unterminated quoted key');
}

function readBracket(
  rawPath: string,
  src: string,
  start: number,
): { segment: JsonPathSegment; next: number } {
  // src[start] === '['
  const first = src[start + 1];
  if (first === "'" || first === '"') {
    const { value, next } = readQuoted(rawPath, src, start + 1);
    if (src[next] !== ']') {
      return fail(rawPath, 'expected "]" after quoted key (unions are not supported)');
    }
    return { segment: { kind: 'key', key: value }, next: next + 1 };
  }
  const close = src.indexOf(']', start);
  if (close === -1) {
    return fail(rawPath, 'missing closing "]"');
  }
  const inner = src.slice(start + 1, close).trim();
  if (inner === '*') {
    return { segment: { kind: 'wildcard' }, next: close + 1 };
  }
  if (/^-?\d+$/.test(inner)) {
    return { segment: { kind: 'index', index: Number(inner) }, next: close + 1 };
  }
  return fail(rawPath, `bracket expression "[${inner}]" is not supported`);
}

function readName(rawPath: string, src: string, start: number): { name: string; next: number } {
  let i = start;
  while (i < src.length && src[i] !== '.' && src[i] !== '[') {
    i += 1;
  }
  const name = src.slice(start, i);
  if (!name) {
    return fail(rawPath, 'empty path segment');
  }
  if (name !== '*' && /[*?()@,:\]\s'"]/.test(name)) {
    return fail(rawPath, `segment "${name}" contains unsupported characters`);
  }
  return { name, next: i };
}

export function parseJsonPath(rawPath: string): JsonPathSegment[] {
  const trimmed = rawPath.trim();
  let src: string;
  if (trimmed === '' || trimmed === '$') {
    return [];
  }
  if (trimmed.startsWith('$')) {
    src = trimmed.slice(1);
    if (!src.startsWith('.') && !src.startsWith('[')) {
      return fail(rawPath, 'expected "." or "[" after "$"');
    }
  } else if (trimmed.startsWith('[') || trimmed.startsWith('.')) {
    src = trimmed;
  } else {
    src = `.${trimmed}`;
  }

  const segments: JsonPathSegment[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '.') {
      if (src[i + 1] === '.') {
        // recursive descent
        const after = src[i + 2];
        if (after === '[') {
          const { segment, next } = readBracket(rawPath, src, i + 2);
          if (segment.kind === 'key') {
            segments.push({ kind: 'descendantKey', key: segment.key });
          } else if (segment.kind === 'wildcard') {
            segments.push({ kind: 'descendantWildcard' });
          } else {
            return fail(rawPath, 'recursive descent must be followed by a key or "*"');
          }
          i = next;
          continue;
        }
        const { name, next } = readName(rawPath, src, i + 2);
        segments.push(
          name === '*' ? { kind: 'descendantWildcard' } : { kind: 'descendantKey', key: name },
        );
        i = next;
        continue;
      }
      if (i + 1 >= src.length) {
        return fail(rawPath, 'trailing "."');
      }
      if (src[i + 1] === '[') {
        i += 1;
        continue;
      }
      const { name, next } = readName(rawPath, src, i + 1);
      segments.push(name === '*' ? { kind: 'wildcard' } : { kind: 'key', key: name });
      i = next;
      continue;
    }
    if (ch === '[') {
      const { segment, next } = readBracket(rawPath, src, i);
      segments.push(segment);
      i = next;
      continue;
    }
    return fail(rawPath, `unexpected character "${ch ?? ''}"`);
  }
  return segments;
}

/** Returns null when the path is valid, otherwise a human-readable reason. */
export function describeJsonPathProblem(rawPath: string): string | null {
  try {
    parseJsonPath(rawPath);
    return null;
  } catch (err) {
    return (err as Error).message;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function collectDescendants(start: unknown, visit: (node: unknown) => void): void {
  const stack: unknown[] = [start];
  while (stack.length > 0) {
    const node = stack.pop();
    visit(node);
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i -= 1) stack.push(node[i]);
    } else if (isPlainObject(node)) {
      const vals = Object.values(node);
      for (let i = vals.length - 1; i >= 0; i -= 1) stack.push(vals[i]);
    }
  }
}

export function evaluateJsonPath(
  root: unknown,
  segments: readonly JsonPathSegment[],
): { found: boolean; values: unknown[] } {
  let current: unknown[] = [root];
  for (const seg of segments) {
    const next: unknown[] = [];
    for (const item of current) {
      switch (seg.kind) {
        case 'key': {
          if (Array.isArray(item)) {
            if (/^\d+$/.test(seg.key)) {
              const idx = Number(seg.key);
              if (idx < item.length) next.push(item[idx]);
            } else {
              for (const el of item) {
                if (isPlainObject(el) && Object.hasOwn(el, seg.key)) next.push(el[seg.key]);
              }
            }
          } else if (isPlainObject(item) && Object.hasOwn(item, seg.key)) {
            next.push(item[seg.key]);
          }
          break;
        }
        case 'index': {
          if (Array.isArray(item)) {
            const idx = seg.index < 0 ? item.length + seg.index : seg.index;
            if (idx >= 0 && idx < item.length) next.push(item[idx]);
          }
          break;
        }
        case 'wildcard': {
          if (Array.isArray(item)) next.push(...(item as unknown[]));
          else if (isPlainObject(item)) next.push(...Object.values(item));
          break;
        }
        case 'descendantKey': {
          collectDescendants(item, (node) => {
            if (isPlainObject(node) && Object.hasOwn(node, seg.key)) next.push(node[seg.key]);
          });
          break;
        }
        case 'descendantWildcard': {
          let isStart = true;
          collectDescendants(item, (node) => {
            if (isStart) {
              isStart = false;
              return;
            }
            next.push(node);
          });
          break;
        }
      }
    }
    if (next.length === 0) {
      return { found: false, values: [] };
    }
    current = next;
  }
  return { found: true, values: current };
}

/** Parses and evaluates in one step. Throws JsonPathSyntaxError for unsupported syntax. */
export function getJsonPathValues(
  root: unknown,
  rawPath: string,
): { found: boolean; values: unknown[] } {
  return evaluateJsonPath(root, parseJsonPath(rawPath));
}
