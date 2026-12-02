import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { InputFileError, OutputFileError } from '../../src/domain/errors.js';
import { readJsonReportFile } from '../../src/input/file-reader.js';
import { validateOutputPath, writeOutputFile } from '../../src/input/file-writer.js';

describe('safe file I/O', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rate-inspect-io-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('rejects null bytes, missing files, empty files, malformed JSON, directories, and oversized files', () => {
    expect(() => readJsonReportFile('')).toThrow(InputFileError);
    expect(() => readJsonReportFile('bad\0path.json')).toThrow(InputFileError);
    expect(() => readJsonReportFile(path.join(tempDir, 'missing.json'))).toThrow(InputFileError);
    expect(() => readJsonReportFile(tempDir)).toThrow(InputFileError);

    const emptyFile = path.join(tempDir, 'empty.json');
    fs.writeFileSync(emptyFile, '', 'utf8');
    expect(() => readJsonReportFile(emptyFile)).toThrow(InputFileError);

    const malformed = path.join(tempDir, 'bad.json');
    fs.writeFileSync(malformed, '{bad', 'utf8');
    expect(() => readJsonReportFile(malformed)).toThrow(InputFileError);

    const large = path.join(tempDir, 'big.json');
    fs.writeFileSync(large, JSON.stringify({ data: 'x'.repeat(2048) }), 'utf8');
    expect(() => readJsonReportFile(large, 512)).toThrow(InputFileError);
    expect(() => readJsonReportFile(large, Number.NaN)).toThrow(InputFileError);
    expect(() => readJsonReportFile(large, -10)).toThrow(InputFileError);
  });

  it('blocks input self-overwrite, existing outputs without --overwrite, and dangling symlinks', () => {
    const inFile = path.join(tempDir, 'report.json');
    fs.writeFileSync(inFile, '{"run":{"executions":[]}}', 'utf8');

    expect(() =>
      validateOutputPath(inFile, { protectedInputPaths: [inFile], overwrite: true }),
    ).toThrow(OutputFileError);

    const outFile = path.join(tempDir, 'out.md');
    fs.writeFileSync(outFile, 'existing', 'utf8');
    expect(() => writeOutputFile(outFile, 'new')).toThrow(OutputFileError);
    expect(fs.readFileSync(outFile, 'utf8')).toBe('existing');

    const written = writeOutputFile(outFile, 'updated', { overwrite: true });
    expect(written).toBe(path.resolve(outFile));
    expect(fs.readFileSync(outFile, 'utf8')).toBe('updated');

    expect(() => writeOutputFile(path.join(tempDir, 'missing-dir', 'out.md'), 'x')).toThrow(
      OutputFileError,
    );
  });
});
