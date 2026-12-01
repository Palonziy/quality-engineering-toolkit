import { describe, expect, it } from 'vitest';
import { analyzeNormalizedReport, analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import { CliUsageError } from '../../src/domain/errors.js';
import { renderJsonReport } from '../../src/reporters/json-reporter.js';
import { renderMarkdownReport } from '../../src/reporters/markdown-reporter.js';
import { renderTerminalReport } from '../../src/reporters/terminal-reporter.js';

describe('analyzePlaywrightReport integration scenarios', () => {
  it('strips Windows backslash suite prefixes, keeps duplicate titles distinct across repeat/projects, and sanitizes ANSI/Markdown injection', () => {
    const report = {
      config: {
        projects: [
          { id: 'chromium', name: 'chromium' },
          { id: 'firefox', name: 'firefox' },
        ],
      },
      suites: [
        {
          // Windows Playwright emits backslash in suite.title while spec.file uses POSIX slash
          title: 'nested\\a.spec.ts',
          file: 'nested/a.spec.ts',
          line: 0,
          column: 0,
          specs: [
            {
              id: 'spec-a-1',
              title: 'saves settings \x1b[31m<img src=x>\x1b[0m `code`',
              tags: ['smoke'],
              file: 'nested/a.spec.ts',
              line: 5,
              column: 1,
              tests: [
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  status: 'expected',
                  results: [{ retry: 0, status: 'passed', duration: 100 }],
                },
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  status: 'flaky',
                  results: [
                    { retry: 1, status: 'passed', duration: 60 },
                    { retry: 0, status: 'failed', duration: 50, error: { value: 'thrown string' } },
                  ],
                },
                {
                  projectId: 'firefox',
                  projectName: 'firefox',
                  expectedStatus: 'passed',
                  status: 'expected',
                  results: [{ retry: 0, status: 'passed', duration: 80 }],
                },
              ],
            },
            {
              id: 'empty-tests-spec',
              title: 'no tests',
              file: 'nested/a.spec.ts',
              line: 12,
              column: 1,
              tests: [],
            },
          ],
          suites: [
            {
              title: 'admin panel',
              file: 'nested/a.spec.ts',
              line: 15,
              column: 1,
              specs: [
                {
                  id: 'spec-a-2',
                  title: 'saves settings',
                  tags: ['regression'],
                  file: 'nested/a.spec.ts',
                  line: 16,
                  column: 3,
                  tests: [
                    {
                      projectId: 'chromium',
                      projectName: 'chromium',
                      expectedStatus: 'passed',
                      status: 'expected',
                      results: [{ retry: 0, status: 'passed', duration: 90 }],
                    },
                  ],
                },
              ],
            },
          ],
        },
        {
          title: 'b.spec.ts',
          file: 'b.spec.ts',
          line: 0,
          column: 0,
          specs: [
            {
              id: 'spec-a-1', // Deliberate cross-spec specId collision test for report-wide repeatTracker
              title: 'saves settings',
              file: 'b.spec.ts',
              line: 4,
              column: 1,
              tests: [
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  status: 'unexpected',
                  results: [
                    {
                      retry: -1,
                      status: 'failed',
                      duration: 40,
                      errors: [{ message: 'array error fallback' }],
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
      errors: [{ message: 'Global teardown warning bearer=Bearer secret_token_xyz' }],
      stats: { startTime: '2026-12-01T00:00:00.000Z', duration: -10 },
    };

    const result = analyzePlaywrightReport(report, { inputFileName: 'multi`report.json' });

    expect(result.tests).toHaveLength(5);
    const uniqueKeys = new Set(result.tests.map((t) => t.testKey));
    expect(uniqueKeys.size).toBe(5);

    // Windows suite prefix stripped cleanly
    const firstTest = result.tests.find((t) => t.file === 'nested/a.spec.ts' && t.line === 5);
    expect(firstTest?.fullTitle).toBe('saves settings <img src=x> `code`');
    expect(firstTest?.fullTitle).not.toContain('nested\\a.spec.ts');
    expect(firstTest?.fullTitle).not.toContain('\x1b[');

    const nestedTest = result.tests.find((t) => t.specId === 'spec-a-2');
    expect(nestedTest?.fullTitle).toBe('admin panel > saves settings');

    const flaky = result.flakyTests[0];
    expect(flaky?.primaryErrorSummary).toBe('thrown string');
    expect(flaky?.attempts.map((a) => a.retry)).toEqual([0, 1]);

    expect(result.metrics.reportDurationMs).toBeNull(); // negative ignored
    expect(result.input.globalErrors[0]).toContain('Bearer [REDACTED]');
    expect(result.warnings.some((w) => w.includes('no test execution entries'))).toBe(true);

    const term = renderTerminalReport(result, { useColor: false });
    expect(term).not.toContain('\x1b[');
    expect(term).toContain('Global Errors');

    const md = renderMarkdownReport(result);
    expect(md).toContain('&lt;img src=x&gt;');
    expect(md).toContain('``multi`report.json``');
    expect(md).toContain('## Global Errors');
    expect(() => JSON.parse(renderJsonReport(result)) as unknown).not.toThrow();
  });

  it('supports project/tag filtering, analyzeNormalizedReport, and display truncation on large reports', () => {
    const specs = Array.from({ length: 120 }, (_, i) => ({
      id: `spec-${String(i)}`,
      title: `synthetic test ${String(i)}`,
      tags: i % 2 === 0 ? ['smoke'] : ['nightly'],
      file: `suite-${String(i % 10)}.spec.ts`,
      line: i + 1,
      column: 1,
      tests: [
        {
          projectId: i % 3 === 0 ? 'firefox' : 'chromium',
          projectName: i % 3 === 0 ? 'firefox' : 'chromium',
          expectedStatus: 'passed',
          results: [{ retry: 0, status: 'failed', duration: 20, error: { message: 'fail' } }],
        },
      ],
    }));

    const full = analyzePlaywrightReport({
      suites: [{ title: 'large', file: 'large.spec.ts', specs }],
    });
    expect(full.metrics.failedTests).toBe(120);

    const termCapped = renderTerminalReport(full, { maxDisplay: 10 });
    expect(termCapped).toContain('... and 110 more failed test(s)');

    const mdCapped = renderMarkdownReport(full, { maxDisplay: 10 });
    expect(mdCapped).toContain('Showing first 10 of 120 failed tests');

    const filtered = analyzePlaywrightReport(
      { suites: [{ title: 'large', file: 'large.spec.ts', specs }] },
      { projectFilter: ['firefox'], tagFilter: ['@smoke'] },
    );
    expect(filtered.tests).toHaveLength(20); // indices divisible by 6 in 0..119
    expect(filtered.input.filtersApplied).toEqual({ projects: ['firefox'], tags: ['@smoke'] });

    expect(() =>
      analyzeNormalizedReport(
        {
          startTime: null,
          reportDurationMs: null,
          projects: [],
          globalErrorSummaries: [],
          tests: [],
          adapterWarnings: [],
        },
        { slowLimit: -1 },
      ),
    ).toThrow(CliUsageError);
  });
});
