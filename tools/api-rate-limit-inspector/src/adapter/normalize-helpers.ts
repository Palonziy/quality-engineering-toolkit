import {
  boundText,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeHeaderValue,
  sanitizeLabel,
} from '../domain/redaction.js';
import { createHeaderMap, getHeaderValues } from '../domain/header-map.js';

export { createHeaderMap, getHeaderValues };

export interface ParsedEndpointUrl {
  host: string;
  unresolvedHostVariable: boolean;
  normalizedPath: string;
  queryParamNames: string[];
  rawPathForAttribution: boolean;
}

export interface UrlNormalizationOptions {
  /** Mask credential-shaped path segments and userinfo (default: true). */
  redact?: boolean;
}

const MAX_URL_LENGTH = 8192;
const MAX_PATH_SEGMENTS = 64;
const MAX_SEGMENT_LENGTH = 200;
const MAX_HOST_LENGTH = 255;
const MAX_QUERY_PARAM_NAMES = 64;
const MAX_QUERY_PARAM_NAME_LENGTH = 128;
/** Per-response caps that keep a hostile report from inflating memory or output. */
export const MAX_HEADERS_PER_RESPONSE = 256;

const UUID_SOURCE = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID_SEGMENT_REGEX = new RegExp(`^${UUID_SOURCE}$`, 'i');
const NUMERIC_SEGMENT_REGEX = /^-?\d+$/;
const NUMERIC_LIST_SEGMENT_REGEX = /^-?\d+(?:,-?\d+)+$/;
const LONG_HEX_SEGMENT_REGEX = /^[0-9a-f]{16,}$/i;
const ULID_SEGMENT_REGEX = /^[0-9A-HJKMNP-TV-Z]{26}$/i;
const DATE_SEGMENT_REGEX = /^\d{4}-\d{2}-\d{2}(?:T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const EMAIL_SEGMENT_REGEX = /^[^@\s/]+@[^@\s/]+\.[^@\s/.]+$/;
const FILE_EXTENSION_REGEX = /^(.+)\.([A-Za-z][A-Za-z0-9]{0,4})$/;
const OPAQUE_SEGMENT_REGEX = /^[A-Za-z0-9_\-.~+=:]{32,}$/;
const VAR_TOKEN_REGEX = /^\{\{[^}]+\}\}$/;
/** A short number directly after one of these segments is an API version, not an identifier. */
const VERSION_PREFIX_SEGMENTS = new Set(['api', 'v', 'version', 'versions', 'rest']);

function classifyDynamicSegment(value: string): string | null {
  if (UUID_SEGMENT_REGEX.test(value)) {
    return ':uuid';
  }
  if (NUMERIC_SEGMENT_REGEX.test(value)) {
    return ':id';
  }
  if (NUMERIC_LIST_SEGMENT_REGEX.test(value)) {
    return ':ids';
  }
  if (LONG_HEX_SEGMENT_REGEX.test(value)) {
    return ':hex';
  }
  if (ULID_SEGMENT_REGEX.test(value) && /\d/.test(value)) {
    return ':ulid';
  }
  if (DATE_SEGMENT_REGEX.test(value)) {
    return ':date';
  }
  return null;
}

function normalizePathSegment(
  segment: string,
  previousSegment: string | null,
  redact: boolean,
): string {
  let clean = sanitizeDisplayText(boundText(segment, MAX_SEGMENT_LENGTH * 4));
  if (!clean) {
    return '';
  }
  if (VAR_TOKEN_REGEX.test(clean)) {
    return `{${clean.slice(2, -2).trim()}}`;
  }
  // Matrix parameters (";jsessionid=...") are not part of the endpoint identity and may hold
  // credentials, so they are dropped before classification.
  const matrixIdx = clean.indexOf(';');
  if (matrixIdx >= 0) {
    clean = clean.slice(0, matrixIdx);
    if (!clean) {
      return '';
    }
  }

  if (
    /^\d{1,2}$/.test(clean) &&
    previousSegment !== null &&
    VERSION_PREFIX_SEGMENTS.has(previousSegment.toLowerCase())
  ) {
    return clean;
  }

  const direct = classifyDynamicSegment(clean);
  if (direct) {
    return direct;
  }
  if (EMAIL_SEGMENT_REGEX.test(clean)) {
    return ':email';
  }
  const extMatch = FILE_EXTENSION_REGEX.exec(clean);
  if (extMatch?.[1] && extMatch[2]) {
    const base = classifyDynamicSegment(extMatch[1]);
    if (base) {
      return `${base}.${extMatch[2].toLowerCase()}`;
    }
  }
  if (redact && redactSensitiveText(clean) !== clean) {
    return ':token';
  }
  if (OPAQUE_SEGMENT_REGEX.test(clean) && /\d/.test(clean) && /[A-Za-z]/.test(clean)) {
    return ':opaque';
  }
  if (clean.length > MAX_SEGMENT_LENGTH) {
    return ':opaque';
  }
  return clean;
}

export function normalizePathSegments(
  segments: string[],
  options?: UrlNormalizationOptions,
): string {
  const redact = options?.redact !== false;
  const normalized: string[] = [];
  let previous: string | null = null;
  for (const raw of segments.slice(0, MAX_PATH_SEGMENTS)) {
    const seg = normalizePathSegment(raw, previous, redact);
    if (seg.length > 0) {
      normalized.push(seg);
      previous = seg;
    }
  }
  if (segments.length > MAX_PATH_SEGMENTS) {
    normalized.push('…');
  }
  return `/${normalized.join('/')}`;
}

function sanitizeQueryParamName(rawKey: string): string {
  return sanitizeDisplayText(boundText(rawKey, MAX_QUERY_PARAM_NAME_LENGTH));
}

function extractQueryParamNamesFromString(queryStr: string): string[] {
  const cleanStr = queryStr.startsWith('?') ? queryStr.slice(1) : queryStr;
  if (!cleanStr) {
    return [];
  }
  const names = new Set<string>();
  for (const part of cleanStr.split('&')) {
    if (names.size >= MAX_QUERY_PARAM_NAMES) {
      break;
    }
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const key = sanitizeQueryParamName(rawKey);
    if (key) {
      names.add(key);
    }
  }
  return Array.from(names).sort();
}

/** Lower-cases a host, drops any userinfo ("user:pass@") and bounds its length. */
function sanitizeHost(rawHost: string): string {
  let host = sanitizeDisplayText(boundText(rawHost, MAX_HOST_LENGTH * 4));
  const atIdx = host.lastIndexOf('@');
  if (atIdx >= 0) {
    host = host.slice(atIdx + 1);
  }
  return boundText(host, MAX_HOST_LENGTH).toLowerCase();
}

function isDefaultPort(port: string, protocol: string | null): boolean {
  if (protocol === 'http') {
    return port === '80';
  }
  if (protocol === 'https') {
    return port === '443';
  }
  return port === '80' || port === '443';
}

const UNATTRIBUTED_URL: ParsedEndpointUrl = {
  host: '<unknown-host>',
  unresolvedHostVariable: false,
  normalizedPath: '/<unattributed>',
  queryParamNames: [],
  rawPathForAttribution: false,
};

export function normalizeUrlInput(
  rawUrl: unknown,
  options?: UrlNormalizationOptions,
): ParsedEndpointUrl {
  if (typeof rawUrl === 'string') {
    return parseRawUrlString(rawUrl, options);
  }

  if (rawUrl && typeof rawUrl === 'object' && !Array.isArray(rawUrl)) {
    const obj = rawUrl as {
      raw?: unknown;
      protocol?: unknown;
      host?: unknown;
      port?: unknown;
      path?: unknown;
      query?: unknown;
    };

    let host = '';
    if (Array.isArray(obj.host)) {
      host = sanitizeHost(
        obj.host
          .slice(0, MAX_PATH_SEGMENTS)
          .filter((h): h is string => typeof h === 'string')
          .map((h) => h.trim())
          .filter(Boolean)
          .join('.'),
      );
    } else if (typeof obj.host === 'string') {
      host = sanitizeHost(obj.host);
    }

    const protocol =
      typeof obj.protocol === 'string'
        ? obj.protocol.trim().toLowerCase().replace(/:$/, '') || null
        : null;
    const port =
      typeof obj.port === 'string' && obj.port.trim()
        ? sanitizeDisplayText(boundText(obj.port, 16))
        : typeof obj.port === 'number' && Number.isFinite(obj.port)
          ? String(obj.port)
          : '';
    if (host && port && !isDefaultPort(port, protocol)) {
      host = `${host}:${port}`;
    }

    let pathSegments: string[] = [];
    if (Array.isArray(obj.path)) {
      pathSegments = obj.path.filter((p): p is string => typeof p === 'string');
    } else if (typeof obj.path === 'string') {
      pathSegments = boundText(obj.path, MAX_URL_LENGTH).split('/');
    }

    const querySet = new Set<string>();
    if (Array.isArray(obj.query)) {
      for (const q of obj.query) {
        if (querySet.size >= MAX_QUERY_PARAM_NAMES) {
          break;
        }
        if (q && typeof q === 'object') {
          const entry = q as { key?: unknown; disabled?: unknown };
          if (entry.disabled === true) {
            continue;
          }
          if (typeof entry.key === 'string' && entry.key.trim()) {
            const key = sanitizeQueryParamName(entry.key);
            if (key) {
              querySet.add(key);
            }
          }
        }
      }
    }

    if (host || pathSegments.length > 0) {
      const lowerHost = host || '<unknown-host>';
      return {
        host: lowerHost,
        unresolvedHostVariable: lowerHost.includes('{{'),
        normalizedPath: normalizePathSegments(pathSegments, options),
        queryParamNames: Array.from(querySet).sort(),
        rawPathForAttribution: true,
      };
    }

    if (typeof obj.raw === 'string' && obj.raw.trim()) {
      return parseRawUrlString(obj.raw, options);
    }
  }

  return { ...UNATTRIBUTED_URL };
}

function parseRawUrlString(rawInput: string, options?: UrlNormalizationOptions): ParsedEndpointUrl {
  const cleanRaw = sanitizeDisplayText(boundText(rawInput, MAX_URL_LENGTH));
  if (!cleanRaw) {
    return { ...UNATTRIBUTED_URL };
  }

  // Strip user:pass@ before parsing
  const withoutUserinfo = cleanRaw.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^@/\s?#]+@/, '$1');

  try {
    // Handle relative or {{baseUrl}}/path safely by parsing scheme-prefixed strings via URL
    if (
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(withoutUserinfo) &&
      !withoutUserinfo.startsWith('{{')
    ) {
      const parsed = new URL(withoutUserinfo);
      const host = sanitizeHost(
        parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname,
      );
      return {
        host: host || '<unknown-host>',
        unresolvedHostVariable: host.includes('{{'),
        normalizedPath: normalizePathSegments(parsed.pathname.split('/'), options),
        queryParamNames: Array.from(new Set(parsed.searchParams.keys()))
          .slice(0, MAX_QUERY_PARAM_NAMES)
          .map((k) => sanitizeQueryParamName(k))
          .filter(Boolean)
          .sort(),
        rawPathForAttribution: true,
      };
    }
  } catch {
    // Fallback to manual split for Postman variable URLs like "{{baseUrl}}/v1/users/{{id}}?page=1"
  }

  const noSchemeWithHash = withoutUserinfo.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const hashIdx = noSchemeWithHash.indexOf('#');
  const noScheme = hashIdx >= 0 ? noSchemeWithHash.slice(0, hashIdx) : noSchemeWithHash;
  const qIdx = noScheme.indexOf('?');
  const pathPart = qIdx >= 0 ? noScheme.slice(0, qIdx) : noScheme;
  const queryPart = qIdx >= 0 ? noScheme.slice(qIdx + 1) : '';
  const slashIdx = pathPart.indexOf('/');
  const rawHost = slashIdx >= 0 ? pathPart.slice(0, slashIdx) : pathPart;
  const rawPath = slashIdx >= 0 ? pathPart.slice(slashIdx + 1) : '';
  // Schemeless URLs ("user:pass@host/path") can still carry userinfo: sanitizeHost drops it.
  const host = sanitizeHost(rawHost) || '<unknown-host>';

  return {
    host,
    unresolvedHostVariable: host.includes('{{'),
    normalizedPath: normalizePathSegments(rawPath.split('/'), options),
    queryParamNames: extractQueryParamNamesFromString(queryPart),
    rawPathForAttribution: rawHost.length > 0 || rawPath.length > 0,
  };
}

function headerScalarToString(v: unknown): string | null {
  if (typeof v === 'string') {
    return v;
  }
  if (typeof v === 'number' || typeof v === 'boolean') {
    return String(v);
  }
  return null;
}

export function normalizeResponseHeaders(
  rawHeaders: unknown,
  redact: boolean,
): { headersPresent: boolean; normalizedHeaders: Record<string, string[]> } {
  const map = createHeaderMap();
  let headerEntriesCount = 0;

  const add = (rawKey: string, rawVal: string): void => {
    if (headerEntriesCount >= MAX_HEADERS_PER_RESPONSE) {
      return;
    }
    const lowerKey = sanitizeDisplayText(boundText(rawKey, 256)).toLowerCase();
    if (!lowerKey) {
      return;
    }
    const safeVal = sanitizeHeaderValue(lowerKey, rawVal, redact);
    const existing = getHeaderValues(map, lowerKey);
    if (existing) {
      existing.push(safeVal);
    } else {
      map[lowerKey] = [safeVal];
    }
    headerEntriesCount += 1;
  };

  if (Array.isArray(rawHeaders)) {
    for (const item of rawHeaders) {
      if (!item || typeof item !== 'object') {
        continue;
      }
      const rec = item as { key?: unknown; name?: unknown; value?: unknown; disabled?: unknown };
      if (rec.disabled === true) {
        continue;
      }
      const rawKey =
        typeof rec.key === 'string' ? rec.key : typeof rec.name === 'string' ? rec.name : '';
      add(rawKey, headerScalarToString(rec.value) ?? '');
    }
  } else if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [rawKey, rawVal] of Object.entries(rawHeaders as Record<string, unknown>)) {
      const values: unknown[] = Array.isArray(rawVal) ? rawVal : [rawVal];
      for (const v of values) {
        const strVal = headerScalarToString(v);
        if (strVal === null) {
          continue;
        }
        add(rawKey, strVal);
      }
    }
  }

  return {
    headersPresent: headerEntriesCount > 0,
    normalizedHeaders: map,
  };
}

export interface CollectionFolderLookup {
  byItemId: Map<string, string[]>;
  byItemName: Map<string, string[]>;
}

const MAX_COLLECTION_NODES = 200_000;
const MAX_FOLDER_DEPTH = 32;

export function buildCollectionFolderLookup(
  rawCollection: unknown,
  redact = true,
): CollectionFolderLookup {
  const byItemId = new Map<string, string[]>();
  const byItemName = new Map<string, string[]>();
  const ambiguousNames = new Set<string>();

  if (!rawCollection || typeof rawCollection !== 'object') {
    return { byItemId, byItemName };
  }

  const rootItems = (rawCollection as { item?: unknown }).item;
  if (!Array.isArray(rootItems)) {
    return { byItemId, byItemName };
  }

  // Iterative depth-first walk (explicit stack): collection nesting depth is attacker-controlled
  // and must not be able to overflow the call stack.
  const stack: Array<{ items: unknown[]; folders: string[] }> = [{ items: rootItems, folders: [] }];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_COLLECTION_NODES) {
    const frame = stack.pop();
    if (!frame) {
      break;
    }
    const pendingFolders: Array<{ items: unknown[]; folders: string[] }> = [];
    for (const node of frame.items) {
      visited += 1;
      if (!node || typeof node !== 'object') {
        continue;
      }
      const item = node as {
        id?: unknown;
        _postman_id?: unknown;
        name?: unknown;
        item?: unknown;
      };
      const safeName = typeof item.name === 'string' ? sanitizeLabel(item.name, redact) : '';

      if (Array.isArray(item.item)) {
        // Folder node
        const nextFolders =
          safeName && frame.folders.length < MAX_FOLDER_DEPTH
            ? [...frame.folders, safeName]
            : frame.folders;
        pendingFolders.push({ items: item.item, folders: nextFolders });
      } else {
        const itemId =
          typeof item.id === 'string' && item.id
            ? sanitizeLabel(item.id, redact)
            : typeof item._postman_id === 'string' && item._postman_id
              ? sanitizeLabel(item._postman_id, redact)
              : '';
        if (itemId && !byItemId.has(itemId)) {
          byItemId.set(itemId, frame.folders);
        }
        if (safeName && !ambiguousNames.has(safeName)) {
          if (byItemName.has(safeName)) {
            byItemName.delete(safeName);
            ambiguousNames.add(safeName);
          } else {
            byItemName.set(safeName, frame.folders);
          }
        }
      }
    }
    // Push in reverse so sibling folders are still visited in document order.
    for (let i = pendingFolders.length - 1; i >= 0; i -= 1) {
      const pending = pendingFolders[i];
      if (pending) {
        stack.push(pending);
      }
    }
  }

  return { byItemId, byItemName };
}

export function normalizeMethod(rawMethod: unknown): string {
  if (typeof rawMethod === 'string' && rawMethod.trim().length > 0) {
    return sanitizeDisplayText(boundText(rawMethod, 32)).toUpperCase();
  }
  return 'UNKNOWN';
}

export function buildEndpointKey(method: string, host: string, normalizedPath: string): string {
  return `${method}::${host}::${normalizedPath}`;
}
