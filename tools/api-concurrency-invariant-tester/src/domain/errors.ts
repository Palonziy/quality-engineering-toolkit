import { EXIT_CODES, type ExitCode } from '../cli/exit-codes.js';

export class RaceGuardError extends Error {
  readonly exitCode: ExitCode;

  constructor(message: string, exitCode: ExitCode = EXIT_CODES.INTERNAL_ERROR) {
    super(message);
    this.name = new.target.name;
    this.exitCode = exitCode;
  }
}

export class CliUsageError extends RaceGuardError {
  constructor(message: string) {
    super(message, EXIT_CODES.INVALID_ARGUMENTS);
  }
}

export class InputFileError extends RaceGuardError {
  constructor(message: string) {
    super(message, EXIT_CODES.INPUT_ERROR);
  }
}

export class OutputFileError extends RaceGuardError {
  constructor(message: string) {
    super(message, EXIT_CODES.OUTPUT_ERROR);
  }
}
