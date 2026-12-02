import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';

const BrunoHeaderValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.array(z.union([z.string(), z.number(), z.boolean()])),
]);

const BrunoAssertionSchema = z.object({
  status: z.string().nullish(),
  error: z.unknown().nullish(),
});

export const BrunoResultEntrySchema = z.object({
  type: z.string().nullish(),
  name: z.string().nullish(),
  filename: z.string().nullish(),
  pathname: z.string().nullish(),
  method: z.string().nullish(),
  url: z.string().nullish(),
  status: z.number().int().min(0).max(599).nullish(),
  statusText: z.string().nullish(),
  responseTime: z.number().nullish(),
  request: z
    .object({
      method: z.string().nullish(),
      url: z.string().nullish(),
    })
    .nullish(),
  response: z
    .object({
      status: z.number().int().min(0).max(599).nullish(),
      statusText: z.string().nullish(),
      headers: z.record(z.string(), BrunoHeaderValueSchema.nullish()).nullish(),
      responseTime: z.number().nullish(),
    })
    .nullish(),
  assertionResults: z.array(BrunoAssertionSchema).nullish(),
  testResults: z.array(BrunoAssertionSchema).nullish(),
  runtimeError: z.unknown().nullish(),
  error: z.unknown().nullish(),
});

export const BrunoSummarySchema = z.object({
  totalRequests: z.number().nullish(),
  failedRequests: z.number().nullish(),
  runDurationMs: z.number().nullish(),
});

export const BrunoIterationBlockSchema = z.object({
  iterationIndex: z.number().int().min(0).nullish(),
  results: z.array(z.unknown()),
  summary: BrunoSummarySchema.nullish(),
});

export type RawBrunoIterationBlock = z.infer<typeof BrunoIterationBlockSchema>;

export function validateBrunoJsonReport(rawData: unknown): RawBrunoIterationBlock[] {
  if (rawData === null || typeof rawData !== 'object') {
    throw new InputFileError(
      'Unsupported Bruno CLI JSON structure: expected JSON object or iteration array.',
    );
  }

  if (Array.isArray(rawData)) {
    const parsedArr = z.array(BrunoIterationBlockSchema).safeParse(rawData);
    if (!parsedArr.success || parsedArr.data.length === 0) {
      const firstIssue = parsedArr.success ? null : parsedArr.error.issues[0];
      const detail = firstIssue
        ? `${firstIssue.path.join('.') || 'root'}: ${firstIssue.message}`
        : 'empty iteration array';
      throw new InputFileError(
        `Unsupported Bruno CLI JSON report (${detail}). Ensure report was generated with "bru run --reporter-json".`,
      );
    }
    return parsedArr.data;
  }

  const parsedSingle = BrunoIterationBlockSchema.safeParse(rawData);
  if (!parsedSingle.success) {
    const firstIssue = parsedSingle.error.issues[0];
    const pathLabel = firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
    const detail = firstIssue ? `${pathLabel}: ${firstIssue.message}` : 'schema mismatch';
    throw new InputFileError(
      `Unsupported Bruno CLI JSON report (${detail}). Ensure report was generated with "bru run --reporter-json".`,
    );
  }

  return [parsedSingle.data];
}
