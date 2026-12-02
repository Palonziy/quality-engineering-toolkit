import { describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import { CliUsageError, InputFileError } from '../../src/domain/errors.js';

const currentRawReport = {
  suites: [
    {
      title: 'auth.spec.ts',
      file: 'auth.spec.ts',
      specs: [
        {
          id: 'known-flake',
          title: 'known flaky test',
          file: 'auth.spec.ts',
          line: 5,
          column: 1,
          tests: [
            {
              projectId: 'chromium',
              projectName: 'chromium',
              expectedStatus: 'passed',
              results: [
                { retry: 0, status: 'failed', duration: 20, error: { message: 'glitch' } },
                { retry: 1, status: 'passed', duration: 30 },
              ],
            },
          ],
        },
        {
          id: 'new-flake',
          title: 'brand new flaky test',
          file: 'auth.spec.ts',
          line: 15,
          column: 1,
          tests: [
            {
              projectId: 'chromium',
              projectName: 'chromium',
              expectedStatus: 'passed',
              results: [
                { retry: 0, status: 'failed', duration: 20, error: { message: 'new glitch' } },
                { retry: 1, status: 'passed', duration: 30 },
              ],
            },
          ],
        },
        {
          id: 'fixed-flake',
          title: 'previously flaky now stable',
          file: 'auth.spec.ts',
          line: 25,
          column: 1,
          tests: [
            {
              projectId: 'chromium',
              projectName: 'chromium',
              expectedStatus: 'passed',
              results: [{ retry: 0, status: 'passed', duration: 15 }],
            },
          ],
        },
      ],
    },
  ],
};

describe('baseline and quarantine comparison', () => {
  it('compares against a previous raw Playwright JSON report and detects new vs known vs resolved flakes', () => {
    const baselinePlaywrightReport = {
      suites: [
        {
          title: 'auth.spec.ts',
          file: 'auth.spec.ts',
          specs: [
            {
              id: 'known-flake',
              title: 'known flaky test',
              file: 'auth.spec.ts',
              line: 5,
              column: 1,
              tests: [
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
            {
              id: 'fixed-flake',
              title: 'previously flaky now stable',
              file: 'auth.spec.ts',
              line: 25,
              column: 1,
              tests: [
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const result = analyzePlaywrightReport(currentRawReport, {
      baselineData: baselinePlaywrightReport,
      baselineSource: 'prev-report.json',
      qualityGate: { maxNewFlakyCount: 0 },
    });

    expect(result.baseline).toBeDefined();
    expect(result.baseline?.newFlakyCount).toBe(1);
    expect(result.baseline?.knownFlakyCount).toBe(1);
    expect(result.baseline?.resolvedFlakyCount).toBe(1);
    expect(result.qualityGate.passed).toBe(false);
    expect(result.qualityGate.checks[0]?.rule).toBe('maxNewFlakyCount');
  });

  it('compares against a previous pw-flake AnalysisReport JSON and a quarantine JSON file', () => {
    const prevAnalysis = analyzePlaywrightReport({
      suites: [
        {
          title: 'auth.spec.ts',
          file: 'auth.spec.ts',
          specs: [
            {
              id: 'known-flake',
              title: 'known flaky test',
              file: 'auth.spec.ts',
              line: 5,
              column: 1,
              tests: [
                {
                  projectId: 'chromium',
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
          ],
        },
      ],
    });

    const fromAnalysis = analyzePlaywrightReport(currentRawReport, {
      baselineData: prevAnalysis,
      baselineSource: 'prev-analysis.json',
      qualityGate: { maxNewFlakyCount: 1, maxNewFlakyRate: 35 },
    });
    expect(fromAnalysis.baseline?.knownFlakyCount).toBe(1);
    expect(fromAnalysis.baseline?.newFlakyCount).toBe(1);
    expect(fromAnalysis.qualityGate.passed).toBe(true);

    const quarantine = {
      quarantined: [
        { file: 'auth.spec.ts', title: 'known flaky test', project: 'chromium' },
        'brand new flaky test',
      ],
    };
    const fromQuarantine = analyzePlaywrightReport(currentRawReport, {
      baselineData: quarantine,
      baselineSource: 'quarantine.json',
      qualityGate: { maxNewFlakyCount: 0 },
    });
    expect(fromQuarantine.baseline?.knownFlakyCount).toBe(2);
    expect(fromQuarantine.baseline?.newFlakyCount).toBe(0);
    expect(fromQuarantine.qualityGate.passed).toBe(true);
  });

  it('rejects invalid baseline structures and maxNewFlaky* without baseline', () => {
    expect(() =>
      analyzePlaywrightReport(currentRawReport, {
        baselineData: { unexpected: true },
        baselineSource: 'bad.json',
      }),
    ).toThrow(InputFileError);

    expect(() =>
      analyzePlaywrightReport(currentRawReport, {
        qualityGate: { maxNewFlakyCount: 0 },
      }),
    ).toThrow(CliUsageError);
  });

  it('matches partial quarantine selectors without leaking across files or projects', () => {
    const multiFileReport = {
      suites: [
        {
          title: 'a.spec.ts',
          file: 'a.spec.ts',
          specs: [
            {
              id: 's1',
              title: 'shared title',
              file: 'a.spec.ts',
              line: 5,
              column: 1,
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
          ],
        },
        {
          title: 'b.spec.ts',
          file: 'b.spec.ts',
          specs: [
            {
              id: 's2',
              title: 'shared title',
              file: 'b.spec.ts',
              line: 5,
              column: 1,
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
                {
                  projectName: 'firefox',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 15 },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const resFileTitle = analyzePlaywrightReport(multiFileReport, {
      baselineData: { quarantined: [{ file: 'a.spec.ts', title: 'shared title' }] },
    });
    expect(resFileTitle.baseline?.knownFlakyCount).toBe(1);
    expect(resFileTitle.baseline?.newFlakyCount).toBe(2);

    const resFileOnly = analyzePlaywrightReport(multiFileReport, {
      baselineData: { quarantined: [{ file: 'b.spec.ts', project: 'firefox' }] },
    });
    expect(resFileOnly.baseline?.knownFlakyCount).toBe(1);
    expect(resFileOnly.baseline?.newFlakyCount).toBe(2);
  });
});
