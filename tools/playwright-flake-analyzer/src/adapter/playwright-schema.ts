import { z } from 'zod';
import { InputFileError } from '../domain/errors.js';

const LocationSchema = z.object({
  file: z.string().nullish(),
  line: z.number().nullish(),
  column: z.number().nullish(),
});

const TestErrorSchema = z.object({
  message: z.string().nullish(),
  value: z.string().nullish(),
  location: LocationSchema.nullish(),
});

const AnnotationSchema = z.object({
  type: z.string().nullish(),
  description: z.string().nullish(),
});

// Standard z.object (strip mode) intentionally discards heavy unreferenced fields
// such as attachments[].body, steps, stdout, and stderr during validation.
const ResultSchema = z.object({
  workerIndex: z.number().nullish(),
  parallelIndex: z.number().nullish(),
  status: z.string().nullish(),
  duration: z.number().nullish(),
  error: TestErrorSchema.nullish(),
  errors: z.array(TestErrorSchema).nullish(),
  retry: z.number().nullish(),
  startTime: z.string().nullish(),
  errorLocation: LocationSchema.nullish(),
});

const TestSchema = z.object({
  timeout: z.number().nullish(),
  annotations: z.array(AnnotationSchema).nullish(),
  expectedStatus: z.string().nullish(),
  projectName: z.string().nullish(),
  projectId: z.string().nullish(),
  results: z.array(ResultSchema).nullish(),
  status: z.string().nullish(),
});

const SpecSchema = z.object({
  tags: z.array(z.string()).nullish(),
  title: z.string().nullish(),
  ok: z.boolean().nullish(),
  tests: z.array(TestSchema).nullish(),
  id: z.string().nullish(),
  file: z.string().nullish(),
  line: z.number().nullish(),
  column: z.number().nullish(),
});

export interface RawPlaywrightSuite {
  title?: string | null | undefined;
  file?: string | null | undefined;
  line?: number | null | undefined;
  column?: number | null | undefined;
  specs?: Array<z.infer<typeof SpecSchema>> | null | undefined;
  suites?: RawPlaywrightSuite[] | null | undefined;
}

const SuiteSchema: z.ZodType<RawPlaywrightSuite> = z.lazy(() =>
  z.object({
    title: z.string().nullish(),
    file: z.string().nullish(),
    line: z.number().nullish(),
    column: z.number().nullish(),
    specs: z.array(SpecSchema).nullish(),
    suites: z.array(SuiteSchema).nullish(),
  }),
);

const ProjectConfigSchema = z.object({
  id: z.string().nullish(),
  name: z.string().nullish(),
});

export const PlaywrightJsonReportSchema = z.object({
  config: z
    .object({
      rootDir: z.string().nullish(),
      projects: z.array(ProjectConfigSchema).nullish(),
    })
    .nullish(),
  suites: z.array(SuiteSchema),
  errors: z.array(TestErrorSchema).nullish(),
  stats: z
    .object({
      startTime: z.string().nullish(),
      duration: z.number().nullish(),
      expected: z.number().nullish(),
      unexpected: z.number().nullish(),
      flaky: z.number().nullish(),
      skipped: z.number().nullish(),
    })
    .nullish(),
});

export type RawPlaywrightReport = z.infer<typeof PlaywrightJsonReportSchema>;
export type RawPlaywrightSpec = z.infer<typeof SpecSchema>;
export type RawPlaywrightTest = z.infer<typeof TestSchema>;
export type RawPlaywrightTestResult = z.infer<typeof ResultSchema>;
export type RawPlaywrightError = z.infer<typeof TestErrorSchema>;

/** Deepest `suites` nesting accepted. Real Playwright reports nest a handful of levels. */
export const MAX_SUITE_NESTING_DEPTH = 100;

/**
 * Walks `suites` iteratively and rejects reports nested deeper than the supported limit, so
 * the recursive schema and adapter can never exhaust the call stack on crafted input.
 */
export function assertSuiteNestingWithinLimit(rawData: unknown): void {
  if (rawData === null || typeof rawData !== 'object') {
    return;
  }
  const topSuites = (rawData as { suites?: unknown }).suites;
  if (!Array.isArray(topSuites)) {
    return;
  }
  const pending: Array<{ node: unknown; depth: number }> = topSuites.map((node: unknown) => ({
    node,
    depth: 1,
  }));
  while (pending.length > 0) {
    const current = pending.pop();
    if (!current || current.node === null || typeof current.node !== 'object') {
      continue;
    }
    if (current.depth > MAX_SUITE_NESTING_DEPTH) {
      throw new InputFileError(
        `Unsupported Playwright JSON report structure: suites are nested deeper than ${String(MAX_SUITE_NESTING_DEPTH)} levels.`,
      );
    }
    const children = (current.node as { suites?: unknown }).suites;
    if (Array.isArray(children)) {
      for (const child of children as unknown[]) {
        pending.push({ node: child, depth: current.depth + 1 });
      }
    }
  }
}

/**
 * Depth-checked, stack-safe wrapper around the report schema. Returns `null` when the data
 * does not have the Playwright JSON report shape.
 */
export function tryParsePlaywrightJsonReport(rawData: unknown): RawPlaywrightReport | null {
  assertSuiteNestingWithinLimit(rawData);
  const parsed = PlaywrightJsonReportSchema.safeParse(rawData);
  return parsed.success ? parsed.data : null;
}

export function validatePlaywrightJsonReport(rawData: unknown): RawPlaywrightReport {
  if (rawData === null || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new InputFileError(
      'Unsupported report structure: expected a Playwright JSON report object at top level.',
    );
  }

  assertSuiteNestingWithinLimit(rawData);

  const parsed = PlaywrightJsonReportSchema.safeParse(rawData);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const pathLabel = firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
    const detail = firstIssue ? `${pathLabel}: ${firstIssue.message}` : 'schema mismatch';
    throw new InputFileError(
      `Unsupported Playwright JSON report structure (${detail}). Ensure the file was generated using Playwright's built-in JSON reporter.`,
    );
  }

  return parsed.data;
}
