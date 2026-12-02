import { describe, expect, it } from 'vitest';
import { adaptExecutionReport, detectReportAdapter } from '../../src/adapter/detect.js';
import { analyzeExecutionReport } from '../../src/analyzer/analyze.js';
import { InputFileError } from '../../src/domain/errors.js';

describe('Newman & Postman CLI adapters and schema validation', () => {
  it('auto-detects Postman CLI native JSON vs Newman JSON and rejects unsupported formats', () => {
    expect(() => detectReportAdapter(null)).toThrow(InputFileError);
    expect(() => detectReportAdapter({ suites: [] })).toThrow(InputFileError);

    const postmanNative = {
      collection: { id: 'c1', name: 'Native API' },
      environment: { name: 'staging' },
      run: {
        timings: { started: 1700000000000, completed: 1700000005000 },
        executions: [
          {
            id: 'e1',
            iteration: 0,
            item: { id: 'e1', name: 'List Items', folder: 'Catalog/Items' },
            request: { method: 'GET', url: 'https://api.native.test/v1/items' },
            response: {
              code: 429,
              status: 'Too Many Requests',
              time: 19,
              headers: { 'Retry-After': '8', 'Content-Type': 'application/json' },
            },
          },
        ],
      },
    };

    expect(detectReportAdapter(postmanNative)).toBe('postman-cli-json');
    const analysis = analyzeExecutionReport(postmanNative);
    expect(analysis.input.adapter).toBe('postman-cli-json');
    expect(analysis.metrics.rateLimitedCount).toBe(1);
    expect(analysis.affectedFolders[0]?.folderLabel).toBe('Catalog > Items');
    expect(analysis.retryAfterSummary.medianSeconds).toBe(8);
  });

  it('flags --reporter-json-omitHeaders condition, quarantines bad records, and handles transport errors', () => {
    const newmanOmittedHeaders = {
      collection: { info: { name: 'Strip Check' }, item: [] },
      run: {
        executions: [
          {
            cursor: { iteration: 0, position: 0 },
            item: { name: 'Req No Id' },
            request: { method: 'GET', url: 'https://api.test/ping' },
            response: { code: 429, status: 'Too Many Requests', header: [] },
          },
          {
            cursor: { iteration: 0, position: 1 },
            item: { id: 'net-fail', name: 'Timeout Req' },
            request: { method: 'GET', url: 'https://api.test/slow' },
            requestError: { code: 'ETIMEDOUT', message: 'Request timed out' },
          },
          'corrupted-entry',
        ],
      },
    };

    const norm = adaptExecutionReport(newmanOmittedHeaders);
    expect(norm.incompleteRecordCount).toBe(1);
    expect(norm.executions).toHaveLength(2);
    expect(norm.executions[0]?.reportedMissingItemId).toBe(true);

    const analysis = analyzeExecutionReport(newmanOmittedHeaders);
    expect(analysis.input.headersOmittedSuspected).toBe(true);
    expect(analysis.metrics.executionsWithResponse).toBe(1);
    expect(analysis.metrics.transportErrorCount).toBe(1);
    expect(analysis.metrics.timingCoveragePercent).toBe(0);
    expect(analysis.recommendations[0]?.suggestedCommands[0]).toContain('postman collection run');

    // Accepts ISO timestamp in Newman execution, null header values in Postman CLI, item.id precedence, and empty postman-cli autodetection
    const isoNewman = adaptExecutionReport({
      collection: {
        info: { name: 'ISO Test' },
        item: [
          { name: 'Auth', item: [{ id: 'item-real-id', name: 'SameName' }] },
          { name: 'Other', item: [{ id: 'item-other', name: 'SameName' }] },
        ],
      },
      run: {
        executions: [
          {
            id: 'exec-uuid-not-item-id',
            timestamp: '2026-12-02T12:00:00Z',
            item: { id: 'item-real-id', name: 'SameName' },
            request: { method: 'GET', url: 'https://api.test/v1/ok' },
            response: { code: 200, status: 'OK', responseTime: 10, header: [] },
          },
        ],
      },
    });
    expect(isoNewman.executions[0]?.folderLabel).toBe('Auth');
    expect(isoNewman.timingPrecision).toBe('per_request_timestamps');

    const emptyPostmanNative = {
      collection: { id: 'native-col-1', name: 'Native Empty' },
      run: { executions: [] },
    };
    expect(detectReportAdapter(emptyPostmanNative)).toBe('postman-cli-json');

    const nullHeaderPostman = adaptExecutionReport({
      collection: { id: 'native-col-2', name: 'Native Null Headers' },
      run: {
        executions: [
          {
            item: { id: 'i1', name: 'Ping', folder: 'Health' },
            request: { method: 'GET', url: 'https://api.test/ping' },
            response: { code: 429, headers: { 'Retry-After': '3', 'X-Nullable': null } },
          },
        ],
      },
    });
    expect(nullHeaderPostman.adapter).toBe('postman-cli-json');
    expect(nullHeaderPostman.executions[0]?.normalizedHeaders['retry-after']).toEqual(['3']);
  });
});
