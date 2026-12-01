import { describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import { renderGithubAnnotations } from '../../src/reporters/github-annotations-reporter.js';

describe('renderGithubAnnotations', () => {
  it('emits workflow warning/error annotations and escapes special workflow command characters', () => {
    const report = analyzePlaywrightReport(
      {
        suites: [
          {
            title: 'auth,spec:1.ts',
            file: 'auth,spec:1.ts',
            specs: [
              {
                id: 'f1',
                title: 'flaky 100% test',
                file: 'auth,spec:1.ts',
                line: 12,
                column: 1,
                tests: [
                  {
                    projectName: 'chromium:desktop',
                    expectedStatus: 'passed',
                    results: [
                      {
                        retry: 0,
                        status: 'failed',
                        duration: 20,
                        error: { message: 'line1\nline2 50%' },
                      },
                      { retry: 1, status: 'passed', duration: 30 },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
      { qualityGate: { maxFlakyRate: 0 } },
    );

    const out = renderGithubAnnotations(report);
    expect(out).toContain(
      '::warning file=auth%2Cspec%3A1.ts,line=12,title=Flaky test (chromium%3Adesktop)::',
    );
    expect(out).toContain('100%25');
    expect(out).toContain('50%25');
    expect(out).toContain('::error title=Quality gate failed (maxFlakyRate)::');
  });

  it('emits a summary notice when there are no flaky/failed/interrupted issues', () => {
    const clean = analyzePlaywrightReport({
      suites: [
        {
          title: 'ok.spec.ts',
          file: 'ok.spec.ts',
          specs: [
            {
              id: 'p1',
              title: 'passes',
              file: 'ok.spec.ts',
              line: 1,
              column: 1,
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [{ retry: 0, status: 'passed', duration: 10 }],
                },
              ],
            },
          ],
        },
      ],
    });

    const out = renderGithubAnnotations(clean);
    expect(out).toContain('::notice title=Playwright Reliability Summary::');
  });
});
