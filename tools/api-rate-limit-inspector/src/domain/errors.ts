export class InspectorError extends Error {
  readonly exitCode: number;

  constructor(message: string, exitCode: number) {
    super(message);
    this.name = new.target.name;
    this.exitCode = exitCode;
  }
}

export class CliUsageError extends InspectorError {
  constructor(message: string) {
    super(message, 3);
  }
}

export class InputFileError extends InspectorError {
  constructor(message: string) {
    super(message, 4);
  }
}

export class OutputFileError extends InspectorError {
  constructor(message: string) {
    super(message, 5);
  }
}
