import util from 'node:util';
import { buildSafeReproductionHint } from '../auth/auth-provider.js';
import type {
  ExecutedTestResult,
  FailureType,
  RedirectHop,
  ResolvedTestCase,
} from '../domain/types.js';
import { mapCategoryToOwasp, mapFailureTypeForUnexpectedAccess } from '../matrix/classifier.js';
import { formatSafeErrorSummary } from '../security/redaction.js';
import { getJsonPathValues } from './json-path.js';

export { getJsonPathValues } from './json-path.js';

export interface HttpResponseCapture {
  /** Status of the final response (after any followed redirect). */
  status: number;
  contentType: string | null;
  bodyText: string;
  truncated: boolean;
  latencyMs: number;
  /** Status of the first response; equals `status` when no redirect was followed. */
  initialStatus?: number;
  /** Redirect hops that were followed. */
  redirectChain?: RedirectHop[];
  /** True when a followed redirect pointed at a login / SSO style location. */
  redirectedToLogin?: boolean;
  /** True when the request was retried after re-authentication. */
  reauthenticated?: boolean;
}

function looksLikeHtmlDocument(contentType: string | null, bodyText: string): boolean {
  if (contentType && contentType.toLowerCase().includes('text/html')) {
    return true;
  }
  const trimmed = bodyText.trimStart().slice(0, 200).toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

export function evaluateResponseAssertions(
  tc: ResolvedTestCase,
  capture: HttpResponseCapture,
  redact: boolean,
  secretValues: string[],
): ExecutedTestResult {
  const chain = capture.redirectChain ?? [];
  const followedRedirect = chain.length > 0;
  const initialStatus = capture.initialStatus ?? capture.status;
  const chainText = followedRedirect
    ? `${chain.map((h) => `${String(h.status)} -> ${h.location}`).join(', ')} (final status ${String(capture.status)})`
    : '';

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
    initialStatus,
    ...(followedRedirect ? { redirectChain: chain } : {}),
    ...(capture.reauthenticated ? { reauthenticated: true } : {}),
  };

  const failWith = (failureType: FailureType, reason: string): ExecutedTestResult => ({
    ...baseResult,
    verdict: 'fail',
    failureType,
    owaspCategory: mapCategoryToOwasp(tc.inferredCategory, failureType, tc.expectedDecision),
    reason,
  });

  const bodySnippet = (): string =>
    capture.bodyText
      ? ` Body snippet: "${formatSafeErrorSummary(capture.bodyText, redact, secretValues, 120)}"`
      : '';

  if (capture.status === 429 || initialStatus === 429) {
    return {
      ...baseResult,
      verdict: 'error',
      failureType: 'ERROR_RATE_LIMIT',
      owaspCategory: null,
      reason: 'Target returned HTTP 429 Too Many Requests during regression execution.',
    };
  }

  const expectedText = `Expected HTTP [${tc.expectedStatus.join(', ')}] (${tc.expectedDecision})`;
  const statusMatched = tc.expectedStatus.includes(capture.status);
  const landingLooksLikeLogin =
    followedRedirect &&
    (capture.redirectedToLogin === true ||
      looksLikeHtmlDocument(capture.contentType, capture.bodyText));

  // A followed redirect is classified as a redirect: the final hop's status alone never turns
  // a bounce to a login page into "access granted".
  if (followedRedirect && tc.expectedDecision === 'allow' && landingLooksLikeLogin) {
    return failWith(
      'FAIL_UNEXPECTED_DENY',
      `${expectedText}, but the request was redirected to a login-like location: ${chainText}. The landing response is not treated as granted access.`,
    );
  }

  if (!statusMatched) {
    if (followedRedirect && tc.expectedDecision === 'deny') {
      if (isSuccessStatus(capture.status) && !landingLooksLikeLogin) {
        return failWith(
          mapFailureTypeForUnexpectedAccess(tc.inferredCategory, 'deny'),
          `${expectedText}, but a followed redirect ended in access: ${chainText}.${bodySnippet()}`,
        );
      }
      return failWith(
        'FAIL_UNEXPECTED_STATUS',
        `${expectedText}, received redirect ${chainText}. A redirect is not one of the expected denial statuses; no resource access was observed. Add ${String(initialStatus)} to expectedStatus if this API denies by redirecting.`,
      );
    }

    let failureType: FailureType;
    if (capture.status >= 500) {
      failureType = 'FAIL_UNEXPECTED_STATUS';
    } else if (tc.expectedDecision === 'allow') {
      if (capture.status === 401) failureType = 'FAIL_AUTHN';
      else if (capture.status === 403 || capture.status === 404) {
        failureType = 'FAIL_UNEXPECTED_DENY';
      } else failureType = 'FAIL_UNEXPECTED_STATUS';
    } else if (isSuccessStatus(capture.status)) {
      // Only an actual 2xx answer to a request that must be denied is an authorization breach.
      failureType = mapFailureTypeForUnexpectedAccess(tc.inferredCategory, 'deny');
    } else {
      failureType = 'FAIL_UNEXPECTED_STATUS';
    }

    const redirectNote = followedRedirect ? ` Redirect chain: ${chainText}.` : '';
    const noAccessNote =
      failureType === 'FAIL_UNEXPECTED_STATUS' && tc.expectedDecision === 'deny'
        ? ' No resource access was observed; this is a status mismatch, not an authorization breach.'
        : '';
    return failWith(
      failureType,
      `${expectedText}, received ${String(capture.status)}.${noAccessNote}${redirectNote}${bodySnippet()}`,
    );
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
      return failWith(
        'FAIL_ASSERTION',
        `Expected Content-Type containing "${tc.assertions.contentType}", received "${capture.contentType ?? 'none'}".`,
      );
    }
  }

  const hasJsonAssertions =
    (tc.assertions.forbiddenResponseFields && tc.assertions.forbiddenResponseFields.length > 0) ||
    (tc.assertions.jsonEquals && tc.assertions.jsonEquals.length > 0);

  if (hasJsonAssertions) {
    if (capture.truncated) {
      return failWith(
        'FAIL_ASSERTION',
        'Response body was truncated at safety.maxResponseBytes, so the configured JSON assertions could not be evaluated. Raise safety.maxResponseBytes or narrow the request.',
      );
    }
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
        return failWith(
          'FAIL_ASSERTION',
          'Configured JSON response assertions could not run because response body was not valid JSON.',
        );
      }
    } else {
      for (const forbiddenPath of tc.assertions.forbiddenResponseFields ?? []) {
        const lookup = getJsonPathValues(parsedJson, forbiddenPath);
        if (lookup.found) {
          return failWith(
            'FAIL_FORBIDDEN_FIELD',
            `Response exposed forbidden property "${forbiddenPath}" (potential excessive data exposure / BOPLA).`,
          );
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

  const redirectNote = followedRedirect ? ` Followed redirect: ${chainText}.` : '';
  const reauthNote = capture.reauthenticated ? ' (after one re-authentication)' : '';
  return {
    ...baseResult,
    verdict: 'pass',
    failureType: null,
    owaspCategory: null,
    reason: `Matched expected ${tc.expectedDecision} status ${String(capture.status)}${reauthNote}.${redirectNote}`,
  };
}
