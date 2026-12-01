import { describe, expect, it } from 'vitest';
import { validatePlaywrightJsonReport } from '../../src/adapter/playwright-schema.js';
import { InputFileError } from '../../src/domain/errors.js';

describe('validatePlaywrightJsonReport', () => {
  it('accepts a minimal valid Playwright JSON report with missing optional fields and null values', () => {
    const result = validatePlaywrightJsonReport({
      suites: [
        {
          title: 'login.spec.ts',
          file: 'login.spec.ts',
          specs: [
            {
              title: 'logs in',
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: null,
                  results: [
                    {
                      status: 'passed',
                      duration: 120,
                      error: null,
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
      stats: null,
      errors: null,
    });

    expect(result.suites).toHaveLength(1);
  });

  it('rejects non-object top-level values', () => {
    expect(() => validatePlaywrightJsonReport([])).toThrow(InputFileError);
    expect(() => validatePlaywrightJsonReport(null)).toThrow(InputFileError);
    expect(() => validatePlaywrightJsonReport('hello')).toThrow(InputFileError);
  });

  it('rejects JSON objects missing the suites array', () => {
    expect(() => validatePlaywrightJsonReport({ stats: { duration: 100 } })).toThrow(
      InputFileError,
    );
  });
});
