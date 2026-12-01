import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { InputFileError, OutputFileError } from '../../src/domain/errors.js';
import { readJsonReportFile } from '../../src/input/file-reader.js';
import { writeOutputFile } from '../../src/input/file-writer.js';

describe('file-reader and file-writer', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-io-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('reads valid JSON files including paths with spaces', () => {
    const dirWithSpaces = path.join(tempDir, 'my reports');
    fs.mkdirSync(dirWithSpaces);
    const filePath = path.join(dirWithSpaces, 'test results.json');
    fs.writeFileSync(filePath, JSON.stringify({ suites: [] }), 'utf8');

    const loaded = readJsonReportFile(filePath);
    expect(loaded.fileName).toBe('test results.json');
    expect(loaded.data).toEqual({ suites: [] });
  });

  it('throws InputFileError on missing, empty, whitespace, directory, oversized, and invalid JSON files', () => {
    expect(() => readJsonReportFile(path.join(tempDir, 'missing.json'))).toThrow(InputFileError);
    expect(() => readJsonReportFile(tempDir)).toThrow(InputFileError);
    expect(() => readJsonReportFile('bad\0path.json')).toThrow(InputFileError);
    expect(() => readJsonReportFile('   ')).toThrow(InputFileError);

    const emptyFile = path.join(tempDir, 'empty.json');
    fs.writeFileSync(emptyFile, '', 'utf8');
    expect(() => readJsonReportFile(emptyFile)).toThrow(InputFileError);

    const wsFile = path.join(tempDir, 'ws.json');
    fs.writeFileSync(wsFile, '   \n\t  ', 'utf8');
    expect(() => readJsonReportFile(wsFile)).toThrow(InputFileError);

    const invalidJson = path.join(tempDir, 'bad.json');
    fs.writeFileSync(invalidJson, '{ "suites": [', 'utf8');
    expect(() => readJsonReportFile(invalidJson)).toThrow(InputFileError);

    const bigFile = path.join(tempDir, 'big.json');
    fs.writeFileSync(bigFile, JSON.stringify({ suites: [], pad: 'a'.repeat(500) }), 'utf8');
    expect(() => readJsonReportFile(bigFile, 100)).toThrow(InputFileError);
  });

  it('prevents overwriting input file (including case variants on Windows/macOS) and requires --overwrite', () => {
    const inputPath = path.join(tempDir, 'input.json');
    fs.writeFileSync(inputPath, '{"suites":[]}', 'utf8');

    expect(() =>
      writeOutputFile(inputPath, 'content', { inputResolvedPath: inputPath, overwrite: true }),
    ).toThrow(OutputFileError);

    if (process.platform === 'win32' || process.platform === 'darwin') {
      const upperInputPath = path.join(tempDir, 'INPUT.JSON');
      expect(() =>
        writeOutputFile(upperInputPath, 'content', {
          inputResolvedPath: inputPath,
          overwrite: true,
        }),
      ).toThrow(OutputFileError);
    }

    const outPath = path.join(tempDir, 'out.md');
    writeOutputFile(outPath, 'first');
    expect(() => writeOutputFile(outPath, 'second')).toThrow(OutputFileError);

    writeOutputFile(outPath, 'second', { overwrite: true });
    expect(fs.readFileSync(outPath, 'utf8')).toBe('second');

    // Ensure atomic rename left no stray temporary files
    const entries = fs.readdirSync(tempDir);
    expect(entries.some((name) => name.startsWith('.pw-flake-tmp-'))).toBe(false);

    expect(() => writeOutputFile(path.join(tempDir, 'no-dir', 'out.md'), 'x')).toThrow(
      OutputFileError,
    );
  });

  it('rejects dangling symbolic links when symlink creation is permitted', () => {
    const symlinkPath = path.join(tempDir, 'dangling-link.md');
    let created = false;
    try {
      fs.symlinkSync(path.join(tempDir, 'missing-target.md'), symlinkPath);
      created = true;
    } catch {
      // Unprivileged Windows environments without Developer Mode cannot create file symlinks.
    }

    if (created) {
      expect(() => writeOutputFile(symlinkPath, 'x', { overwrite: true })).toThrow(OutputFileError);
    }
  });
});
