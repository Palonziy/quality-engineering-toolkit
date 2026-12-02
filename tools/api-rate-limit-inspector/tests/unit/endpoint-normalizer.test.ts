import { describe, expect, it } from 'vitest';
import {
  buildCollectionFolderLookup,
  normalizeResponseHeaders,
  normalizeUrlInput,
} from '../../src/adapter/normalize-helpers.js';
import { resolveRateLimitBucket } from '../../src/analyzer/endpoint-normalizer.js';
import { CliUsageError } from '../../src/domain/errors.js';
import type { NormalizedExecution } from '../../src/domain/types.js';

describe('URL normalization, folder lookup, and bucket resolution', () => {
  it('normalizes Postman URL objects, strings, dynamic path IDs, userinfo, and query keys safely', () => {
    const fromObj = normalizeUrlInput({
      host: ['api', 'example', 'com'],
      port: '8443',
      path: ['v2', 'users', '12345', 'orders', '550e8400-e29b-41d4-a716-446655440000'],
      query: [
        { key: 'api_key', value: 'sec_99' },
        { key: 'page', value: '1' },
        { key: 'ignored', value: 'x', disabled: true },
      ],
    });
    expect(fromObj.host).toBe('api.example.com:8443');
    expect(fromObj.normalizedPath).toBe('/v2/users/:id/orders/:uuid');
    expect(fromObj.queryParamNames).toEqual(['api_key', 'page']);

    const fromVarStr = normalizeUrlInput(
      '{{baseUrl}}/v1/items/abcdef0123456789abcdef?token=secret#frag',
    );
    expect(fromVarStr.unresolvedHostVariable).toBe(true);
    expect(fromVarStr.normalizedPath).toBe('/v1/items/:hex');
    expect(fromVarStr.queryParamNames).toEqual(['token']);
  });

  it('reconstructs nested collection folders and resolves configured scope buckets', () => {
    const lookup = buildCollectionFolderLookup({
      item: [
        {
          name: 'Auth',
          item: [{ id: 'r1', name: 'Login' }],
        },
        {
          name: 'Orders',
          item: [{ name: 'Sub', item: [{ id: 'r2', name: 'Login' }] }],
        },
      ],
    });
    expect(lookup.byItemId.get('r1')).toEqual(['Auth']);
    expect(lookup.byItemId.get('r2')).toEqual(['Orders', 'Sub']);

    const dummyExec: NormalizedExecution = {
      executionIndex: 0,
      iteration: 0,
      cursorPosition: 0,
      itemId: 'r2',
      reportedMissingItemId: false,
      requestName: 'Login',
      folderPath: ['Orders', 'Sub'],
      folderLabel: 'Orders > Sub',
      method: 'POST',
      host: 'api.partner.test',
      unresolvedHostVariable: false,
      rawPathForAttribution: true,
      normalizedPath: '/v1/exports',
      queryParamNames: [],
      endpointKey: 'POST::api.partner.test::/v1/exports',
      statusCode: 429,
      responseTimeMs: 12,
      timestampMs: null,
      headersPresent: true,
      normalizedHeaders: {},
      failedAssertionCount: 0,
    };

    const bucket = resolveRateLimitBucket(dummyExec, [
      {
        name: 'partner-write',
        hostPattern: 'partner\\.test$',
        method: 'POST',
        bucketName: 'partner-shared-write',
        identityLabel: 'svc-acct',
      },
    ]);
    expect(bucket).toBe('bucket:partner-shared-write (svc-acct)');
    expect(resolveRateLimitBucket(dummyExec, [])).toBe('POST::api.partner.test::/v1/exports');

    const normalizedHeaders = normalizeResponseHeaders(
      [
        { key: 'Authorization', value: 'Bearer secret_1' },
        { key: 'Retry-After', value: '10' },
        { key: 'X-Ignored', value: '1', disabled: true },
      ],
      true,
    );
    expect(normalizedHeaders.normalizedHeaders['authorization']).toEqual(['[REDACTED]']);
    expect(normalizedHeaders.normalizedHeaders['retry-after']).toEqual(['10']);
    expect(normalizedHeaders.normalizedHeaders['x-ignored']).toBeUndefined();

    // Duplicate item names across different folders do not misattribute via byItemName
    const ambiguousLookup = buildCollectionFolderLookup({
      item: [
        { name: 'Users', item: [{ id: 'u1', name: 'Get' }] },
        { name: 'Orders', item: [{ id: 'o1', name: 'Get' }] },
      ],
    });
    expect(ambiguousLookup.byItemId.get('o1')).toEqual(['Orders']);
    expect(ambiguousLookup.byItemName.has('Get')).toBe(false);

    expect(() =>
      resolveRateLimitBucket(dummyExec, [
        { name: 'bad-regex', hostPattern: '[unclosed', bucketName: 'b' },
      ]),
    ).toThrow(CliUsageError);
    expect(() =>
      resolveRateLimitBucket(dummyExec, [
        { name: 'redos', hostPattern: '(a+)+$', bucketName: 'b' },
      ]),
    ).toThrow(CliUsageError);
  });
});
