import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import { applyAndPersistHistory, loadHistoryFile } from '../../src/analyzer/history.js';
import { InputFileError } from '../../src/domain/errors.js';

function makeRawReport(flakySecondTest: boolean) {
  return {
    suites: [
      {
        title: 'auth.spec.ts',
        file: 'auth.spec.ts',
        specs: [
          {
            id: 's1',
            title: 'always flaky login',
            file: 'auth.spec.ts',
            line: 5,
            column: 1,
            tests: [
              {
                projectName: 'chromium',
                expectedStatus: 'passed',
                results: [
                  { retry: 0, status: 'failed', duration: 20, error: { message: 'timeout' } },
                  { retry: 1, status: 'passed', duration: 30 },
                ],
              },
            ],
          },
          {
            id: 's2',
            title: 'intermittent signup',
            file: 'auth.spec.ts',
            line: 15,
            column: 1,
            tests: [
              {
                projectName: 'chromium',
                expectedStatus: 'passed',
                results: flakySecondTest
                  ? [
                      { retry: 0, status: 'failed', duration: 15 },
                      { retry: 1, status: 'passed', duration: 25 },
                    ]
                  : [{ retry: 0, status: 'passed', duration: 15 }],
              },
            ],
          },
        ],
      },
    ],
  };
}

describe('multi-run flake history ledger', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-hist-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('accumulates run summaries and computes chronic flake rates across multiple runs with run cap', () => {
    const historyPath = path.join(tempDir, 'flake-history.json');

    const r1 = analyzePlaywrightReport(makeRawReport(true));
    const t1 = applyAndPersistHistory(historyPath, r1, { historyLimit: 2 });
    expect(t1.totalRunsRecorded).toBe(1);

    const r2 = analyzePlaywrightReport(makeRawReport(false));
    const t2 = applyAndPersistHistory(historyPath, r2, { historyLimit: 2 });
    expect(t2.totalRunsRecorded).toBe(2);

    const r3 = analyzePlaywrightReport(makeRawReport(false));
    const t3 = applyAndPersistHistory(historyPath, r3, { historyLimit: 2 });
    expect(t3.totalRunsRecorded).toBe(2); // capped at 2 recent runs

    expect(t3.topChronicFlakyTests).toHaveLength(2);
    expect(t3.topChronicFlakyTests[0]?.fullTitle).toBe('always flaky login');
    expect(t3.topChronicFlakyTests[0]?.flakyRuns).toBe(3);
    expect(t3.topChronicFlakyTests[0]?.runs).toBe(3);
    expect(t3.topChronicFlakyTests[0]?.flakyRateAcrossRunsPercent).toBe(100);

    expect(t3.topChronicFlakyTests[1]?.fullTitle).toBe('intermittent signup');
    expect(t3.topChronicFlakyTests[1]?.flakyRuns).toBe(1);
    expect(t3.topChronicFlakyTests[1]?.runs).toBe(3);
    expect(t3.topChronicFlakyTests[1]?.flakyRateAcrossRunsPercent).toBe(33.33);
  });

  it('rejects corrupted history files instead of silently overwriting them', () => {
    const badPath = path.join(tempDir, 'bad-history.json');
    fs.writeFileSync(badPath, '{not-valid', 'utf8');
    expect(() => loadHistoryFile(badPath)).toThrow(InputFileError);

    const wrongSchemaPath = path.join(tempDir, 'wrong-history.json');
    fs.writeFileSync(wrongSchemaPath, '{"foo":"bar"}', 'utf8');
    expect(() => loadHistoryFile(wrongSchemaPath)).toThrow(InputFileError);

    expect(() => loadHistoryFile(tempDir)).toThrow(InputFileError);
  });

  it('aggregates --repeat-each repetitions within one report as a single CI run per test fingerprint', () => {
    const historyPath = path.join(tempDir, 'repeat-history.json');
    const repeatedReport = analyzePlaywrightReport({
      suites: [
        {
          title: 'repeat.spec.ts',
          file: 'repeat.spec.ts',
          specs: [
            {
              id: 'r1',
              title: 'repeated check',
              file: 'repeat.spec.ts',
              line: 3,
              column: 1,
              tests: [
                {
                  projectName: 'chromium',
                  expectedStatus: 'passed',
                  results: [
                    { retry: 0, status: 'failed', duration: 10 },
                    { retry: 1, status: 'passed', duration: 10 },
                  ],
                },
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

    const summary = applyAndPersistHistory(historyPath, repeatedReport);
    expect(summary.totalRunsRecorded).toBe(1);
    expect(summary.topChronicFlakyTests).toHaveLength(1);
    expect(summary.topChronicFlakyTests[0]?.runs).toBe(1);
    expect(summary.topChronicFlakyTests[0]?.flakyRuns).toBe(1);
    expect(summary.topChronicFlakyTests[0]?.flakyRateAcrossRunsPercent).toBe(100);
  });
});
