import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';

const HarHeaderSchema = z.object({
  name: z.string(),
  value: z.string().nullish(),
});

const HarRequestSchema = z.object({
  method: z.string().nullish(),
  url: z.string().nullish(),
});

const HarResponseSchema = z.object({
  status: z.number().int().min(0).max(599).nullish(),
  statusText: z.string().nullish(),
  headers: z.array(HarHeaderSchema).nullish(),
  _error: z.string().nullish(),
});

export const HarEntrySchema = z.object({
  pageref: z.string().nullish(),
  startedDateTime: z.string().nullish(),
  time: z.number().nullish(),
  request: HarRequestSchema.nullish(),
  response: HarResponseSchema.nullish(),
});

const HarPageSchema = z.object({
  id: z.string(),
  title: z.string().nullish(),
});

export const HarReportSchema = z.object({
  log: z.object({
    version: z.string().nullish(),
    creator: z
      .object({
        name: z.string().nullish(),
        version: z.string().nullish(),
      })
      .nullish(),
    pages: z.array(HarPageSchema).nullish(),
    entries: z.array(z.unknown()),
  }),
});

export type RawHarReport = z.infer<typeof HarReportSchema>;

export function validateHarJsonReport(rawData: unknown): RawHarReport {
  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError('Unsupported HAR JSON structure: expected a top-level JSON object.');
  }

  const parsed = HarReportSchema.safeParse(rawData);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const pathLabel = firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
    const detail = firstIssue ? `${pathLabel}: ${firstIssue.message}` : 'schema mismatch';
    throw new InputFileError(
      `Unsupported HAR JSON structure (${detail}). Expected standard HAR 1.2 JSON ("log.entries").`,
    );
  }

  return parsed.data;
}
