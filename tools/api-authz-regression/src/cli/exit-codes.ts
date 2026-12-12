export const EXIT_CODES = {
  SUCCESS: 0,
  INTERNAL_ERROR: 1,
  QUALITY_GATE_FAILED: 2,
  INVALID_ARGUMENTS: 3,
  INPUT_ERROR: 4,
  OUTPUT_ERROR: 5,
  EXECUTION_ERROR: 6,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];
