/**
 * Header maps are keyed by untrusted header names, so they are built on null-prototype objects:
 * names such as "constructor" or "__proto__" become ordinary own keys instead of resolving to
 * Object.prototype members.
 */
export function createHeaderMap(): Record<string, string[]> {
  return Object.create(null) as Record<string, string[]>;
}

/** Own-property header lookup that is also safe for caller-supplied plain objects. */
export function getHeaderValues(
  headers: Record<string, string[]>,
  lowerName: string,
): string[] | undefined {
  if (!Object.hasOwn(headers, lowerName)) {
    return undefined;
  }
  const values = headers[lowerName];
  return Array.isArray(values) ? values : undefined;
}

export function hasHeader(headers: Record<string, string[]>, lowerName: string): boolean {
  const values = getHeaderValues(headers, lowerName);
  return values !== undefined && values.length > 0;
}
