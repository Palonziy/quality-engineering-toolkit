import { sanitizeDisplayText, sanitizeHeaderValue } from '../domain/redaction.js';

export interface ParsedEndpointUrl {
  host: string;
  unresolvedHostVariable: boolean;
  normalizedPath: string;
  queryParamNames: string[];
  rawPathForAttribution: boolean;
}

const UUID_SEGMENT_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC_SEGMENT_REGEX = /^\d+$/;
const LONG_HEX_SEGMENT_REGEX = /^[0-9a-f]{16,}$/i;
const VAR_TOKEN_REGEX = /^\{\{[^}]+\}\}$/;

function normalizePathSegment(segment: string): string {
  const clean = sanitizeDisplayText(segment);
  if (!clean) {
    return '';
  }
  if (VAR_TOKEN_REGEX.test(clean)) {
    return `{${clean.slice(2, -2).trim()}}`;
  }
  if (UUID_SEGMENT_REGEX.test(clean)) {
    return ':uuid';
  }
  if (NUMERIC_SEGMENT_REGEX.test(clean)) {
    return ':id';
  }
  if (LONG_HEX_SEGMENT_REGEX.test(clean)) {
    return ':hex';
  }
  return clean;
}

export function normalizePathSegments(segments: string[]): string {
  const normalized = segments
    .map((seg) => normalizePathSegment(seg))
    .filter((seg) => seg.length > 0);
  return `/${normalized.join('/')}`;
}

function extractQueryParamNamesFromString(queryStr: string): string[] {
  const cleanStr = queryStr.startsWith('?') ? queryStr.slice(1) : queryStr;
  if (!cleanStr) {
    return [];
  }
  const names = new Set<string>();
  for (const part of cleanStr.split('&')) {
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const key = sanitizeDisplayText(rawKey);
    if (key) {
      names.add(key);
    }
  }
  return Array.from(names).sort();
}

export function normalizeUrlInput(rawUrl: unknown): ParsedEndpointUrl {
  if (typeof rawUrl === 'string') {
    return parseRawUrlString(rawUrl);
  }

  if (rawUrl && typeof rawUrl === 'object' && !Array.isArray(rawUrl)) {
    const obj = rawUrl as {
      raw?: unknown;
      host?: unknown;
      port?: unknown;
      path?: unknown;
      query?: unknown;
    };

    let host = '';
    if (Array.isArray(obj.host)) {
      host = obj.host
        .filter((h): h is string => typeof h === 'string')
        .map((h) => sanitizeDisplayText(h))
        .filter(Boolean)
        .join('.');
    } else if (typeof obj.host === 'string') {
      host = sanitizeDisplayText(obj.host);
    }

    const port =
      typeof obj.port === 'string' && obj.port.trim()
        ? sanitizeDisplayText(obj.port)
        : typeof obj.port === 'number' && Number.isFinite(obj.port)
          ? String(obj.port)
          : '';
    if (host && port && port !== '80' && port !== '443') {
      host = `${host}:${port}`;
    }

    let pathSegments: string[] = [];
    if (Array.isArray(obj.path)) {
      pathSegments = obj.path.filter((p): p is string => typeof p === 'string');
    } else if (typeof obj.path === 'string') {
      pathSegments = obj.path.split('/');
    }

    const querySet = new Set<string>();
    if (Array.isArray(obj.query)) {
      for (const q of obj.query) {
        if (q && typeof q === 'object') {
          const entry = q as { key?: unknown; disabled?: unknown };
          if (entry.disabled === true) {
            continue;
          }
          if (typeof entry.key === 'string' && entry.key.trim()) {
            querySet.add(sanitizeDisplayText(entry.key));
          }
        }
      }
    }

    if (host || pathSegments.length > 0) {
      const lowerHost = host.toLowerCase() || '<unknown-host>';
      return {
        host: lowerHost,
        unresolvedHostVariable: lowerHost.includes('{{'),
        normalizedPath: normalizePathSegments(pathSegments),
        queryParamNames: Array.from(querySet).sort(),
        rawPathForAttribution: true,
      };
    }

    if (typeof obj.raw === 'string' && obj.raw.trim()) {
      return parseRawUrlString(obj.raw);
    }
  }

  return {
    host: '<unknown-host>',
    unresolvedHostVariable: false,
    normalizedPath: '/<unattributed>',
    queryParamNames: [],
    rawPathForAttribution: false,
  };
}

function parseRawUrlString(rawInput: string): ParsedEndpointUrl {
  const cleanRaw = sanitizeDisplayText(rawInput);
  if (!cleanRaw) {
    return {
      host: '<unknown-host>',
      unresolvedHostVariable: false,
      normalizedPath: '/<unattributed>',
      queryParamNames: [],
      rawPathForAttribution: false,
    };
  }

  // Strip user:pass@ before parsing
  const withoutUserinfo = cleanRaw.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^@/\s]+@/, '$1');

  try {
    // Handle relative or {{baseUrl}}/path safely by parsing scheme-prefixed strings via URL
    if (
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(withoutUserinfo) &&
      !withoutUserinfo.startsWith('{{')
    ) {
      const parsed = new URL(withoutUserinfo);
      const host = (
        parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname
      ).toLowerCase();
      return {
        host: host || '<unknown-host>',
        unresolvedHostVariable: host.includes('{{'),
        normalizedPath: normalizePathSegments(parsed.pathname.split('/')),
        queryParamNames: Array.from(new Set(parsed.searchParams.keys())).sort(),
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
  const host = rawHost.toLowerCase() || '<unknown-host>';

  return {
    host,
    unresolvedHostVariable: host.includes('{{'),
    normalizedPath: normalizePathSegments(rawPath.split('/')),
    queryParamNames: extractQueryParamNamesFromString(queryPart),
    rawPathForAttribution: rawHost.length > 0 || rawPath.length > 0,
  };
}

export function normalizeResponseHeaders(
  rawHeaders: unknown,
  redact: boolean,
): { headersPresent: boolean; normalizedHeaders: Record<string, string[]> } {
  const map: Record<string, string[]> = {};
  let headerEntriesCount = 0;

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
      const lowerKey = sanitizeDisplayText(rawKey).toLowerCase();
      if (!lowerKey) {
        continue;
      }
      const rawVal =
        typeof rec.value === 'string'
          ? rec.value
          : typeof rec.value === 'number' || typeof rec.value === 'boolean'
            ? String(rec.value)
            : '';
      const safeVal = sanitizeHeaderValue(lowerKey, rawVal, redact);
      const bucket = map[lowerKey] ?? (map[lowerKey] = []);
      bucket.push(safeVal);
      headerEntriesCount += 1;
    }
  } else if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [rawKey, rawVal] of Object.entries(rawHeaders as Record<string, unknown>)) {
      const lowerKey = sanitizeDisplayText(rawKey).toLowerCase();
      if (!lowerKey) {
        continue;
      }
      const values = Array.isArray(rawVal) ? rawVal : [rawVal];
      for (const v of values) {
        if (v === undefined || v === null) {
          continue;
        }
        const strVal =
          typeof v === 'string'
            ? v
            : typeof v === 'number' || typeof v === 'boolean'
              ? String(v)
              : '';
        if (!strVal && typeof v !== 'string') {
          continue;
        }
        const safeVal = sanitizeHeaderValue(lowerKey, strVal, redact);
        const bucket = map[lowerKey] ?? (map[lowerKey] = []);
        bucket.push(safeVal);
        headerEntriesCount += 1;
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

export function buildCollectionFolderLookup(rawCollection: unknown): CollectionFolderLookup {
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

  function visitItems(items: unknown[], currentFolders: string[]): void {
    for (const node of items) {
      if (!node || typeof node !== 'object') {
        continue;
      }
      const item = node as {
        id?: unknown;
        _postman_id?: unknown;
        name?: unknown;
        item?: unknown;
      };
      const safeName = typeof item.name === 'string' ? sanitizeDisplayText(item.name) : '';

      if (Array.isArray(item.item)) {
        // Folder node
        const nextFolders = safeName ? [...currentFolders, safeName] : currentFolders;
        visitItems(item.item, nextFolders);
      } else {
        const itemId =
          typeof item.id === 'string' && item.id
            ? sanitizeDisplayText(item.id)
            : typeof item._postman_id === 'string' && item._postman_id
              ? sanitizeDisplayText(item._postman_id)
              : '';
        if (itemId && !byItemId.has(itemId)) {
          byItemId.set(itemId, currentFolders);
        }
        if (safeName && !ambiguousNames.has(safeName)) {
          if (byItemName.has(safeName)) {
            byItemName.delete(safeName);
            ambiguousNames.add(safeName);
          } else {
            byItemName.set(safeName, currentFolders);
          }
        }
      }
    }
  }

  visitItems(rootItems, []);
  return { byItemId, byItemName };
}

export function normalizeMethod(rawMethod: unknown): string {
  if (typeof rawMethod === 'string' && rawMethod.trim().length > 0) {
    return sanitizeDisplayText(rawMethod).toUpperCase();
  }
  return 'UNKNOWN';
}

export function buildEndpointKey(method: string, host: string, normalizedPath: string): string {
  return `${method}::${host}::${normalizedPath}`;
}
