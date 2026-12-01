import type { AnalyzedTestCase, ErrorGroupSummary } from '../domain/types.js';
import { compareCodeUnits } from './metrics.js';

const UUID_REGEX = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const ISO_DATE_REGEX = /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/g;
const HEX_ID_REGEX = /\b(?:0x)?[0-9a-f]{8,}\b/gi;
const DURATION_MS_REGEX = /\b\d+(?:\.\d+)?\s*ms\b/gi;
const NUMBER_TOKEN_REGEX = /\b\d+(?:\.\d+)?\b/g;

export function normalizeErrorSignature(rawSummary: string): string {
  return rawSummary
    .replace(UUID_REGEX, '<UUID>')
    .replace(ISO_DATE_REGEX, '<TIMESTAMP>')
    .replace(DURATION_MS_REGEX, '<DURATION>')
    .replace(HEX_ID_REGEX, '<HEX>')
    .replace(NUMBER_TOKEN_REGEX, '<NUM>')
    .replace(/\s+/g, ' ')
    .trim();
}

export function groupErrorsBySignature(tests: AnalyzedTestCase[]): ErrorGroupSummary[] {
  const groups = new Map<
    string,
    {
      sampleMessage: string;
      flakyCount: number;
      failedCount: number;
      projects: Set<string>;
      testKeys: string[];
    }
  >();

  for (const test of tests) {
    if (test.outcome !== 'flaky' && test.outcome !== 'failed') {
      continue;
    }
    const rawMsg = test.primaryErrorSummary;
    if (!rawMsg) {
      continue;
    }
    const signature = normalizeErrorSignature(rawMsg);
    if (!signature) {
      continue;
    }

    let bucket = groups.get(signature);
    if (!bucket) {
      bucket = {
        sampleMessage: rawMsg,
        flakyCount: 0,
        failedCount: 0,
        projects: new Set<string>(),
        testKeys: [],
      };
      groups.set(signature, bucket);
    }

    if (test.outcome === 'flaky') {
      bucket.flakyCount += 1;
    } else {
      bucket.failedCount += 1;
    }
    bucket.projects.add(test.projectName);
    bucket.testKeys.push(test.testKey);
  }

  const summaries: ErrorGroupSummary[] = [];
  for (const [signature, bucket] of groups.entries()) {
    summaries.push({
      signature,
      sampleMessage: bucket.sampleMessage,
      count: bucket.flakyCount + bucket.failedCount,
      flakyCount: bucket.flakyCount,
      failedCount: bucket.failedCount,
      projects: Array.from(bucket.projects).sort(compareCodeUnits),
      testKeys: bucket.testKeys,
    });
  }

  return summaries.sort((a, b) => {
    if (b.count !== a.count) {
      return b.count - a.count;
    }
    return compareCodeUnits(a.signature, b.signature);
  });
}
