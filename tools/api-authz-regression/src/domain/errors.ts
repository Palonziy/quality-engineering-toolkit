import { EXIT_CODES, type ExitCode } from '../cli/exit-codes.js';

export class AuthzError extends Error {
  readonly exitCode: ExitCode;

  constructor(message: string, exitCode: ExitCode) {
    super(message);
    this.name = new.target.name;
    this.exitCode = exitCode;
  }
}

export class CliUsageError extends AuthzError {
  constructor(message: string) {
    super(message, EXIT_CODES.INVALID_ARGUMENTS);
  }
}

export class InputFileError extends AuthzError {
  constructor(message: string) {
    super(message, EXIT_CODES.INPUT_ERROR);
  }
}

export class OutputFileError extends AuthzError {
  constructor(message: string) {
    super(message, EXIT_CODES.OUTPUT_ERROR);
  }
}

/**
 * A runtime failure that prevented the suite from running to completion (authentication request
 * failed, setup step failed, auth endpoint unreachable). Distinct from usage errors (exit 3).
 */
export class ExecutionError extends AuthzError {
  constructor(message: string) {
    super(message, EXIT_CODES.EXECUTION_ERROR);
  }
}
