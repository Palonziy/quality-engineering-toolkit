import util from 'node:util';
import type { ExecutedTestResult, FailureType, ResolvedTestCase } from '../domain/types.js';
import { mapCategoryToOwasp, mapFailureTypeForUnexpectedAccess } from '../matrix/classifier.js';
import { buildSafeReproductionHint } from '../auth/auth-provider.js';
import { formatSafeErrorSummary } from '../security/redaction.js';

export interface HttpResponseCapture {
  status: number;
  contentType: string | null;
  bodyText: string;
  truncated: boolean;
  latencyMs: number;
}

export function getJsonPathValues(
  root: unknown,
  rawPath: string,
): { found: boolean; values: unknown[] } {
  const cleaned = rawPath.trim().replace(/^\$\.?/, '');
  if (!cleaned) {
    return { found: true, values: [root] };
  }
  const segments = cleaned.split('.').filter(Boolean);
  let currentValues: unknown[] = [root];

  for (const seg of segments) {
    const nextValues: unknown[] = [];
    const isArrayIndex = /^\d+$/.test(seg);
    for (const item of currentValues) {
      if (Array.isArray(item)) {
        if (isArrayIndex) {
          const idx = Number(seg);
          if (idx >= 0 && idx < item.length) {
            nextValues.push(item[idx]);
          }
        } else {
          for (const el of item) {
            if (el && typeof el === 'object' && seg in (el as Record<string, unknown>)) {
              nextValues.push((el as Record<string, unknown>)[seg]);
            }
          }
        }
      } else if (item && typeof item === 'object' && seg in (item as Record<string, unknown>)) {
        nextValues.push((item as Record<string, unknown>)[seg]);
      }
    }
    if (nextValues.length === 0) {
      return { found: false, values: [] };
    }
    currentValues = nextValues;
  }

  return { found: true, values: currentValues };
}

function looksLikeHtmlDocument(contentType: string | null, bodyText: string): boolean {
  if (contentType && contentType.toLowerCase().includes('text/html')) {
    return true;
  }
  const trimmed = bodyText.trimStart().slice(0, 200).toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

export function evaluateResponseAssertions(
  tc: ResolvedTestCase,
  capture: HttpResponseCapture,
  redact: boolean,
  secretValues: string[],
): ExecutedTestResult {
  const baseResult: Omit<
    ExecutedTestResult,
    'verdict' | 'failureType' | 'owaspCategory' | 'reason'
  > = {
    caseId: tc.caseId,
    policyId: tc.policyId,
    policyName: tc.policyName,
    actorId: tc.actorId,
    actorRoles: tc.actorRoles,
    actorTenant: tc.actorTenant,
    resourceId: tc.resourceId,
    method: tc.method,
    resolvedPath: tc.resolvedPath,
    operationId: tc.operationId,
    expectedDecision: tc.expectedDecision,
    expectedStatus: tc.expectedStatus,
    inferredCategory: tc.inferredCategory,
    actualStatus: capture.status,
    actualContentType: capture.contentType,
    latencyMs: capture.latencyMs,
    reproductionHint: buildSafeReproductionHint(tc),
    responseTruncated: capture.truncated,
  };

  if (capture.status === 429) {
    return {
      ...baseResult,
      verdict: 'error',
      failureType: 'ERROR_RATE_LIMIT',
      owaspCategory: null,
      reason: 'Target returned HTTP 429 Too Many Requests during regression execution.',
    };
  }

  const statusMatched = tc.expectedStatus.includes(capture.status);
  if (!statusMatched) {
    let failureType: FailureType;
    if (capture.status >= 500) {
      failureType = 'FAIL_UNEXPECTED_STATUS';
    } else if (tc.expectedDecision === 'allow' && capture.status === 401) {
      failureType = 'FAIL_AUTHN';
    } else if (tc.expectedDecision === 'deny' && capture.status === 401) {
      failureType = 'FAIL_UNEXPECTED_STATUS';
    } else if (tc.expectedDecision === 'deny' && capture.status >= 200 && capture.status < 400) {
      failureType = mapFailureTypeForUnexpectedAccess(tc.inferredCategory, 'deny');
    } else if (
      tc.expectedDecision === 'allow' &&
      (capture.status === 403 || capture.status === 404)
    ) {
      failureType = 'FAIL_UNEXPECTED_DENY';
    } else {
      failureType = mapFailureTypeForUnexpectedAccess(tc.inferredCategory, tc.expectedDecision);
    }

    const snippet = capture.bodyText
      ? ` Body snippet: "${formatSafeErrorSummary(capture.bodyText, redact, secretValues, 120)}"`
      : '';
    return {
      ...baseResult,
      verdict: 'fail',
      failureType,
      owaspCategory: mapCategoryToOwasp(tc.inferredCategory, failureType),
      reason: `Expected HTTP [${tc.expectedStatus.join(', ')}] (${tc.expectedDecision}), received ${String(capture.status)}.${snippet}`,
    };
  }

  // Soft-200 HTML guard for JSON/API expectations
  const expectedExplicitHtml = tc.assertions.contentType?.toLowerCase().includes('text/html');
  if (
    tc.expectedDecision === 'allow' &&
    tc.assertions.rejectHtmlOnAllow !== false &&
    !expectedExplicitHtml &&
    looksLikeHtmlDocument(capture.contentType, capture.bodyText)
  ) {
    return {
      ...baseResult,
      verdict: 'fail',
      failureType: 'FAIL_SOFT_200_HTML',
      owaspCategory: 'API2:2023',
      reason: `Expected API response for allowed actor, but received HTML content (${capture.contentType ?? 'html body'}) — possible SSO login page / gateway soft-200 redirect trap.`,
    };
  }

  if (tc.assertions.contentType) {
    const actualCt = (capture.contentType ?? '').toLowerCase();
    if (!actualCt.includes(tc.assertions.contentType.toLowerCase())) {
      return {
        ...baseResult,
        verdict: 'fail',
        failureType: 'FAIL_ASSERTION',
        owaspCategory: null,
        reason: `Expected Content-Type containing "${tc.assertions.contentType}", received "${capture.contentType ?? 'none'}".`,
      };
    }
  }

  const hasJsonAssertions =
    (tc.assertions.forbiddenResponseFields && tc.assertions.forbiddenResponseFields.length > 0) ||
    (tc.assertions.jsonEquals && tc.assertions.jsonEquals.length > 0);

  if (hasJsonAssertions) {
    const trimmedBody = capture.bodyText.trim();
    const expectsJsonExplicitly = Boolean(
      tc.assertions.contentType?.toLowerCase().includes('json'),
    );
    let parsedJson: unknown;
    let hasValidJson = false;

    if (trimmedBody.length > 0) {
      try {
        parsedJson = JSON.parse(capture.bodyText);
        hasValidJson = true;
      } catch {
        hasValidJson = false;
      }
    }

    if (!hasValidJson) {
      if (tc.expectedDecision === 'allow' || expectsJsonExplicitly) {
        return {
          ...baseResult,
          verdict: 'fail',
          failureType: 'FAIL_ASSERTION',
          owaspCategory: null,
          reason:
            'Configured JSON response assertions could not run because response body was not valid JSON.',
        };
      }
    } else {
      for (const forbiddenPath of tc.assertions.forbiddenResponseFields ?? []) {
        const lookup = getJsonPathValues(parsedJson, forbiddenPath);
        if (lookup.found) {
          return {
            ...baseResult,
            verdict: 'fail',
            failureType: 'FAIL_FORBIDDEN_FIELD',
            owaspCategory: 'API3:2023',
            reason: `Response exposed forbidden property "${forbiddenPath}" (potential excessive data exposure / BOPLA).`,
          };
        }
      }

      for (const eqCheck of tc.assertions.jsonEquals ?? []) {
        const lookup = getJsonPathValues(parsedJson, eqCheck.path);
        if (
          !lookup.found ||
          !lookup.values.every((v) => util.isDeepStrictEqual(v, eqCheck.value))
        ) {
          return {
            ...baseResult,
            verdict: 'fail',
            failureType: 'FAIL_ASSERTION',
            owaspCategory: tc.inferredCategory === 'cross_tenant' ? 'API1:2023' : null,
            reason: `JSON assertion failed at "${eqCheck.path}": expected ${JSON.stringify(eqCheck.value)}.`,
          };
        }
      }
    }
  }

  return {
    ...baseResult,
    verdict: 'pass',
    failureType: null,
    owaspCategory: null,
    reason: `Matched expected ${tc.expectedDecision} status ${String(capture.status)}.`,
  };
}
