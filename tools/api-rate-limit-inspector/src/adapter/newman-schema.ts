import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';

// Note: standard Zod strip mode discards heavy response.stream buffers, request.body,
// environment.values, globals.values, and auth payloads during parsing.
const NewmanHeaderEntrySchema = z.object({
  key: z.string().nullish(),
  name: z.string().nullish(),
  value: z.union([z.string(), z.number(), z.boolean()]).nullish(),
  disabled: z.boolean().nullish(),
});

const NewmanResponseSchema = z.object({
  code: z.number().int().min(100).max(599).nullish(),
  status: z.string().nullish(),
  header: z.array(NewmanHeaderEntrySchema).nullish(),
  responseTime: z.number().nullish(),
  responseSize: z.number().nullish(),
});

const NewmanRequestSchema = z.object({
  url: z.unknown().nullish(),
  method: z.string().nullish(),
});

const NewmanCursorSchema = z.object({
  position: z.number().int().min(0).nullish(),
  iteration: z.number().int().min(0).nullish(),
  ref: z.string().nullish(),
});

const NewmanItemSchema = z.object({
  id: z.string().nullish(),
  name: z.string().nullish(),
  request: NewmanRequestSchema.nullish(),
});

const NewmanAssertionSchema = z.object({
  assertion: z.string().nullish(),
  skipped: z.boolean().nullish(),
  error: z.unknown().nullish(),
});

const NewmanErrorSchema = z.object({
  name: z.string().nullish(),
  message: z.string().nullish(),
  code: z.string().nullish(),
});

export const NewmanExecutionSchema = z.object({
  id: z.string().nullish(),
  cursor: NewmanCursorSchema.nullish(),
  item: NewmanItemSchema.nullish(),
  request: NewmanRequestSchema.nullish(),
  response: NewmanResponseSchema.nullish(),
  requestError: NewmanErrorSchema.nullish(),
  assertions: z.array(NewmanAssertionSchema).nullish(),
  timestamp: z.union([z.number(), z.string()]).nullish(),
  startTime: z.union([z.number(), z.string()]).nullish(),
});

const NewmanCollectionInfoSchema = z.object({
  _postman_id: z.string().nullish(),
  id: z.string().nullish(),
  name: z.string().nullish(),
  schema: z.string().nullish(),
});

export const NewmanReportSchema = z.object({
  collection: z
    .object({
      info: NewmanCollectionInfoSchema.nullish(),
      item: z.array(z.unknown()).nullish(),
    })
    .nullish(),
  environment: z
    .object({
      name: z.string().nullish(),
      id: z.string().nullish(),
    })
    .nullish(),
  run: z.object({
    stats: z
      .object({
        iterations: z.record(z.string(), z.unknown()).nullish(),
        requests: z.record(z.string(), z.unknown()).nullish(),
        assertions: z.record(z.string(), z.unknown()).nullish(),
      })
      .nullish(),
    timings: z
      .object({
        started: z.number().nullish(),
        completed: z.number().nullish(),
        responseAverage: z.number().nullish(),
      })
      .nullish(),
    executions: z.array(z.unknown()),
    error: NewmanErrorSchema.nullish(),
  }),
  error: NewmanErrorSchema.nullish(),
});

export type RawNewmanReport = z.infer<typeof NewmanReportSchema>;
export type RawNewmanExecution = z.infer<typeof NewmanExecutionSchema>;

export function validateNewmanJsonReport(rawData: unknown): RawNewmanReport {
  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError(
      'Unsupported Newman JSON structure: expected a top-level JSON object.',
    );
  }

  const parsed = NewmanReportSchema.safeParse(rawData);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const pathLabel = firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
    const detail = firstIssue ? `${pathLabel}: ${firstIssue.message}` : 'schema mismatch';
    throw new InputFileError(
      `Unsupported Newman JSON report structure (${detail}). Ensure the report was generated using "newman -r json" or "postman collection run --reporter-json-structure newman".`,
    );
  }

  return parsed.data;
}
