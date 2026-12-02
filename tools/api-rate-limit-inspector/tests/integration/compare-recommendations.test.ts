import { describe, expect, it } from 'vitest';
import { analyzeExecutionReport } from '../../src/analyzer/analyze.js';
import { compareExecutionReports } from '../../src/analyzer/compare.js';
import { CliUsageError } from '../../src/domain/errors.js';

function makeSyntheticNewman(options: {
  collectionName?: string | null;
  collectionId?: string;
  envName?: string;
  codes: Array<number | null>;
  durationMs: number;
  withHeaders?: boolean;
  fatalError?: boolean;
}) {
  const start = 1_700_000_000_000;
  return {
    collection: {
      info: {
        ...(options.collectionId ? { _postman_id: options.collectionId } : {}),
        name: options.collectionName === undefined ? 'Orders' : options.collectionName,
      },
      item: [],
    },
    environment: { name: options.envName ?? 'staging' },
    run: {
      timings: { started: start, completed: start + options.durationMs },
      ...(options.fatalError ? { error: { name: 'Error', message: 'aborted' } } : {}),
      executions: options.codes.map((code, idx) => ({
        cursor: { iteration: Math.floor(idx / 2), position: idx % 2 },
        item: { id: `id-${String(idx % 2)}`, name: `Req ${String(idx % 2)}` },
        request: { method: 'GET', url: 'https://api.example.test/v1/items' },
        ...(code === null
          ? { requestError: { code: 'ETIMEDOUT', message: 'timeout' } }
          : {
              response: {
                code,
                status: code === 429 ? 'Too Many Requests' : 'OK',
                responseTime: 20,
                header:
                  options.withHeaders && code === 429 ? [{ key: 'Retry-After', value: '12' }] : [],
              },
            }),
      })),
    },
  };
}

describe('pacing comparisons & confidence calibration', () => {
  it('flags incomparable runs when request counts diverge, fatal abort occurred, or identical delays diverge', () => {
    const p0 = makeSyntheticNewman({
      codes: [200, 429, 429, 200, 429, 429, 200, 429, 200, 429],
      durationMs: 2000,
    });
    const pAborted = makeSyntheticNewman({ codes: [200, 200], durationMs: 400, fatalError: true });

    const abortedCmp = compareExecutionReports([
      { label: 'full', fileName: 'a.json', delayRequestMs: 0, rawData: p0 },
      { label: 'aborted', fileName: 'b.json', delayRequestMs: 250, rawData: pAborted },
    ]);
    expect(abortedCmp.comparable).toBe(false);
    expect(abortedCmp.profiles[1]?.incompleteOrAborted).toBe(true);
    expect(abortedCmp.comparabilityWarnings.some((w) => w.includes('Total execution count'))).toBe(
      true,
    );

    const pSameDelay1 = makeSyntheticNewman({ codes: [200, 429, 429, 429], durationMs: 1000 });
    const pSameDelay2 = makeSyntheticNewman({ codes: [200, 200, 200, 200], durationMs: 1100 });
    const varianceCmp = compareExecutionReports([
      { label: 'run-a', fileName: 'r1.json', delayRequestMs: 100, rawData: pSameDelay1 },
      { label: 'run-b', fileName: 'r2.json', delayRequestMs: 100, rawData: pSameDelay2 },
    ]);
    expect(varianceCmp.findings.some((f) => f.message.includes('identical 100 ms delay'))).toBe(
      true,
    );
  });

  it('aborts --strict-compare when collections differ and marks missing headers as insufficient_evidence', () => {
    const c1 = makeSyntheticNewman({ collectionName: 'Users', codes: [429, 429], durationMs: 500 });
    const c2 = makeSyntheticNewman({
      collectionName: 'Orders',
      codes: [200, 200],
      durationMs: 600,
    });

    expect(() =>
      compareExecutionReports(
        [
          { label: 'a', fileName: 'a.json', rawData: c1 },
          { label: 'b', fileName: 'b.json', rawData: c2 },
        ],
        { strictCompare: true },
      ),
    ).toThrow(CliUsageError);

    const headerless = analyzeExecutionReport(
      makeSyntheticNewman({ codes: [200, 429], durationMs: 500, withHeaders: false }),
    );
    expect(headerless.input.headersOmittedSuspected).toBe(true);
    expect(headerless.recommendations[0]?.basis).toBe('insufficient_evidence');
    expect(
      headerless.findings.some(
        (f) => f.category === 'scope_concentration' && f.message.includes('sole observed host'),
      ),
    ).toBe(true);
  });

  it('detects regression (0 -> N 429s), blocks 100%-transport-error mirage, and catches collectionId mismatch', () => {
    const cleanBase = makeSyntheticNewman({ codes: [200, 200, 200, 200], durationMs: 800 });
    const regressed = makeSyntheticNewman({
      codes: [200, 429, 429, 429],
      durationMs: 400,
      withHeaders: true,
    });
    const regCmp = compareExecutionReports([
      { label: 'base', fileName: 'b.json', delayRequestMs: 100, rawData: cleanBase },
      { label: 'fast', fileName: 'f.json', delayRequestMs: 0, rawData: regressed },
    ]);
    expect(regCmp.findings.some((f) => f.message.includes('regressed'))).toBe(true);
    expect(regCmp.recommendations[0]?.summary).not.toContain('No HTTP 429 throttling observed');

    const throttledBase = makeSyntheticNewman({
      codes: [429, 429, 200, 200],
      durationMs: 500,
      withHeaders: true,
    });
    const allTransportErr = makeSyntheticNewman({
      codes: [null, null, null, null],
      durationMs: 1000,
    });
    const mirageCmp = compareExecutionReports([
      { label: 'base', fileName: 'b.json', delayRequestMs: 0, rawData: throttledBase },
      { label: 'broken-net', fileName: 'n.json', delayRequestMs: 250, rawData: allTransportErr },
    ]);
    expect(mirageCmp.comparable).toBe(false);
    expect(mirageCmp.profiles[1]?.incompleteOrAborted).toBe(true);
    expect(mirageCmp.recommendations[0]?.basis).toBe('insufficient_evidence');

    const idA = makeSyntheticNewman({
      collectionName: 'SameName',
      collectionId: 'col-1',
      codes: [200, 200],
      durationMs: 300,
    });
    const idB = makeSyntheticNewman({
      collectionName: 'SameName',
      collectionId: 'col-2',
      codes: [200, 200],
      durationMs: 300,
    });
    expect(() =>
      compareExecutionReports(
        [
          { label: 'a', fileName: 'a.json', rawData: idA },
          { label: 'b', fileName: 'b.json', rawData: idB },
        ],
        { strictCompare: true },
      ),
    ).toThrow(CliUsageError);
  });
});
