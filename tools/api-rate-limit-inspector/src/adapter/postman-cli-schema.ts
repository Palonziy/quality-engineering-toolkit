import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';

const HeaderValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.array(z.union([z.string(), z.number(), z.boolean()])),
]);

const PostmanCliHeaderArrayItemSchema = z.object({
  key: z.string().nullish(),
  name: z.string().nullish(),
  value: z.union([z.string(), z.number(), z.boolean()]).nullish(),
  disabled: z.boolean().nullish(),
});

const PostmanCliResponseSchema = z.object({
  code: z.number().int().min(100).max(599).nullish(),
  status: z.string().nullish(),
  headers: z
    .union([
      z.record(z.string(), HeaderValueSchema.nullish()),
      z.array(PostmanCliHeaderArrayItemSchema),
    ])
    .nullish(),
  header: z
    .union([
      z.record(z.string(), HeaderValueSchema.nullish()),
      z.array(PostmanCliHeaderArrayItemSchema),
    ])
    .nullish(),
  time: z.number().nullish(),
  responseTime: z.number().nullish(),
  size: z.number().nullish(),
  responseSize: z.number().nullish(),
});

const PostmanCliRequestSchema = z.object({
  url: z.unknown().nullish(),
  method: z.string().nullish(),
});

const PostmanCliErrorObjectSchema = z.object({
  name: z.string().nullish(),
  message: z.string().nullish(),
  code: z.union([z.string(), z.number()]).nullish(),
  source: z.string().nullish(),
});

export const PostmanCliExecutionSchema = z.object({
  id: z.string().nullish(),
  iteration: z.number().int().min(0).nullish(),
  /** Native "postman collection run -r json" structure: 0-based iteration index. */
  iterationCount: z.number().int().min(0).nullish(),
  /** Native structure: the request as sent (id, name, url, method, headers). */
  requestExecuted: z
    .object({
      id: z.string().nullish(),
      name: z.string().nullish(),
      url: z.unknown().nullish(),
      method: z.string().nullish(),
    })
    .nullish(),
  /** Native structure: test results ({ name, status: "passed" | "failed" | "skipped", error }). */
  tests: z
    .array(
      z.object({
        name: z.string().nullish(),
        status: z.string().nullish(),
        error: z.unknown().nullish(),
      }),
    )
    .nullish(),
  /** Native structure: request/script errors ({ code, name, message, source }). */
  errors: z.array(z.unknown()).nullish(),
  cursor: z
    .object({
      position: z.number().int().min(0).nullish(),
      iteration: z.number().int().min(0).nullish(),
    })
    .nullish(),
  item: z
    .object({
      id: z.string().nullish(),
      name: z.string().nullish(),
      folder: z.string().nullish(),
      folders: z.array(z.string()).nullish(),
      request: PostmanCliRequestSchema.nullish(),
    })
    .nullish(),
  request: PostmanCliRequestSchema.nullish(),
  response: PostmanCliResponseSchema.nullish(),
  timings: z
    .object({
      response: z.number().nullish(),
      started: z.number().nullish(),
      completed: z.number().nullish(),
    })
    .nullish(),
  timestamp: z.union([z.number(), z.string()]).nullish(),
  startTime: z.union([z.number(), z.string()]).nullish(),
  requestError: PostmanCliErrorObjectSchema.nullish(),
  error: z.union([z.string(), PostmanCliErrorObjectSchema]).nullish(),
  assertions: z
    .array(
      z.object({
        assertion: z.string().nullish(),
        skipped: z.boolean().nullish(),
        error: z.unknown().nullish(),
      }),
    )
    .nullish(),
});

export const PostmanCliReportSchema = z.object({
  collection: z
    .object({
      id: z.string().nullish(),
      _postman_id: z.string().nullish(),
      name: z.string().nullish(),
      info: z
        .object({
          _postman_id: z.string().nullish(),
          id: z.string().nullish(),
          name: z.string().nullish(),
          schema: z.string().nullish(),
        })
        .nullish(),
      item: z.array(z.unknown()).nullish(),
    })
    .nullish(),
  environment: z
    .object({
      id: z.string().nullish(),
      name: z.string().nullish(),
    })
    .nullish(),
  run: z.object({
    /** Native structure: collection identity and run timings. */
    meta: z
      .object({
        collectionId: z.string().nullish(),
        collectionName: z.string().nullish(),
        environmentId: z.string().nullish(),
        environmentName: z.string().nullish(),
        started: z.union([z.number(), z.string()]).nullish(),
        completed: z.union([z.number(), z.string()]).nullish(),
        duration: z.number().nullish(),
      })
      .nullish(),
    summary: z.record(z.string(), z.unknown()).nullish(),
    runError: z.unknown().nullish(),
    stats: z.record(z.string(), z.unknown()).nullish(),
    timings: z
      .object({
        started: z.union([z.number(), z.string()]).nullish(),
        completed: z.union([z.number(), z.string()]).nullish(),
      })
      .nullish(),
    executions: z.array(z.unknown()),
    error: z.unknown().nullish(),
  }),
  error: z.unknown().nullish(),
});

export { PostmanCliErrorObjectSchema };
export type RawPostmanCliReport = z.infer<typeof PostmanCliReportSchema>;

export function validatePostmanCliJsonReport(rawData: unknown): RawPostmanCliReport {
  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError(
      'Unsupported Postman CLI JSON structure: expected a top-level JSON object.',
    );
  }

  const parsed = PostmanCliReportSchema.safeParse(rawData);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const pathLabel = firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
    const detail = firstIssue ? `${pathLabel}: ${firstIssue.message}` : 'schema mismatch';
    throw new InputFileError(
      `Unsupported Postman CLI JSON report structure (${detail}). Ensure the report was generated with "postman collection run -r json".`,
    );
  }

  return parsed.data;
}
