/**
 * Header validation shared by the policy schema (load time) and the request builders
 * (run time, after template interpolation). All three release modes use the same rules so
 * a policy that validates cannot crash one particular transport.
 */

const HEADER_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// Same character set Node accepts for header values: HTAB, visible ASCII and obs-text.
const INVALID_HEADER_VALUE_CHAR = /[^\t\x20-\x7e\x80-\xff]/;

/**
 * Headers that describe the connection or the message framing. raceguard builds the framing
 * itself (raw HTTP/1.1 requests for last-byte release, HTTP/2 frames for single-packet
 * release), HTTP/2 forbids them outright, and a caller-supplied Host would send the request
 * to a virtual host that the allowlist never checked.
 */
export const MANAGED_HEADER_NAMES: ReadonlySet<string> = new Set([
  'connection',
  'content-length',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'transfer-encoding',
  'upgrade',
]);

export function describeInvalidHeaderName(name: string): string | null {
  if (!HEADER_NAME_TOKEN.test(name)) {
    return `Invalid HTTP header name "${name.slice(0, 60)}": only RFC 9110 token characters are allowed.`;
  }
  if (MANAGED_HEADER_NAMES.has(name.toLowerCase())) {
    return `Header "${name}" is managed by raceguard (connection/framing header) and cannot be set in a policy.`;
  }
  return null;
}

export function describeInvalidHeaderValue(value: string): string | null {
  if (INVALID_HEADER_VALUE_CHAR.test(value)) {
    return 'Invalid HTTP header value: control characters, line breaks and non-Latin-1 characters are not allowed.';
  }
  return null;
}

/** Returns the first problem found in a fully resolved header map, or null. */
export function describeInvalidHeaders(headers: Record<string, string>): string | null {
  for (const [name, value] of Object.entries(headers)) {
    const nameProblem = describeInvalidHeaderName(name);
    if (nameProblem) {
      return nameProblem;
    }
    if (describeInvalidHeaderValue(value)) {
      return `Invalid value for HTTP header "${name}": control characters, line breaks and non-Latin-1 characters are not allowed.`;
    }
  }
  return null;
}
