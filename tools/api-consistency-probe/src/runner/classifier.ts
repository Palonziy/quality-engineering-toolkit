import type { ObservationClassification, ReadProbeConfig } from '../domain/types.js';
import { formatSafeSummary } from '../security/redaction.js';
import { evaluateProbeAssertionRules } from './assertions.js';
import { checkMonotonicityRules, type MonotonicityTrackerState } from './monotonicity.js';

export interface ClassificationInput {
  probe: ReadProbeConfig;
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  runtimeVars: Record<string, string>;
  runtimeTypedVars?: Record<string, unknown>;
  initialEtag: string | null;
  monotonicState: MonotonicityTrackerState;
  redact: boolean;
  secretValues: string[];
}

export interface ClassificationOutcome {
  classification: ObservationClassification;
  terminal: boolean;
  converged: boolean;
  detail: string;
  parsedJson: unknown;
  hasValidJson: boolean;
  staleSummary: string | null;
}

function looksLikeHtmlDocument(contentType: string | undefined, bodyText: string): boolean {
  if (contentType && contentType.toLowerCase().includes('text/html')) {
    return true;
  }
  const trimmed = bodyText.trimStart().slice(0, 200).toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

export function classifyProbeResponse(input: ClassificationInput): ClassificationOutcome {
  const { probe, status, headers, bodyText, runtimeVars, initialEtag, monotonicState } = input;
  const contentType = headers['content-type'];
  const transientSet = new Set(probe.consistency.transientStatuses);
  const expectedSet = new Set(probe.expectedStatus);

  const needsJsonCheck =
    probe.assertions.some((a) => a.header === undefined && a.etagChanged === undefined) ||
    (probe.terminalConditions?.some((t) => t.header === undefined && t.etagChanged === undefined) ??
      false) ||
    Object.values(probe.extract ?? {}).some((s) => {
      const norm = s.trim().toLowerCase();
      return !norm.startsWith('$header.') && norm !== '$status';
    });

  let parsedJson: unknown = undefined;
  let hasValidJson = false;
  if (bodyText.trim().length > 0) {
    try {
      parsedJson = JSON.parse(bodyText);
      hasValidJson = true;
    } catch {
      hasValidJson = false;
    }
  }

  // Always check monotonicity first if JSON/headers present on expected status
  if (expectedSet.has(status)) {
    const mono = checkMonotonicityRules(
      probe.assertions,
      parsedJson,
      hasValidJson,
      headers,
      monotonicState,
    );
    if (mono.regressed) {
      return {
        classification: 'VERSION_REGRESSION',
        terminal: true,
        converged: false,
        detail: mono.eventDetail ?? 'Monotonic version regression detected.',
        parsedJson,
        hasValidJson,
        staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
      };
    }
  }

  // Check explicit terminal conditions (e.g., async job $.state == "FAILED" or terminal header/status)
  if (probe.terminalConditions && probe.terminalConditions.length > 0) {
    const termEval = evaluateProbeAssertionRules(probe.terminalConditions, {
      status,
      headers,
      parsedJson,
      hasValidJson,
      runtimeVars,
      ...(input.runtimeTypedVars ? { runtimeTypedVars: input.runtimeTypedVars } : {}),
      initialEtag,
    });
    if (termEval.passed) {
      return {
        classification: 'TERMINAL_CONDITION_MATCHED',
        terminal: true,
        converged: false,
        detail: 'Response matched configured terminalConditions.',
        parsedJson,
        hasValidJson,
        staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
      };
    }
  }

  // Soft-200 HTML guard for API endpoints
  if (
    expectedSet.has(status) &&
    !probe.consistency.allowHtml &&
    looksLikeHtmlDocument(contentType, bodyText)
  ) {
    return {
      classification: 'TERMINAL_SOFT_200_HTML',
      terminal: true,
      converged: false,
      detail: `Received HTML content (${contentType ?? 'html'}) instead of API payload — possible login/gateway trap.`,
      parsedJson,
      hasValidJson,
      staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
    };
  }

  // Conditional GET (If-None-Match -> 304 Not Modified) means upstream/CDN still returns cached stale representation
  if (!expectedSet.has(status) && status === 304 && probe.consistency.useConditionalEtag) {
    return {
      classification: 'TRANSIENT_STATUS',
      terminal: false,
      converged: false,
      detail: 'Received HTTP 304 Not Modified (cached ETag still unchanged).',
      parsedJson,
      hasValidJson,
      staleSummary: `HTTP 304 Not Modified (ETag ${headers['etag'] ?? 'unchanged'})`,
    };
  }

  // Configured transient status codes (unless expected directly, e.g., 404 for expectAbsent)
  if (!expectedSet.has(status)) {
    if (transientSet.has(status)) {
      return {
        classification: 'TRANSIENT_STATUS',
        terminal: false,
        converged: false,
        detail: `Received configured transient HTTP ${String(status)}.`,
        parsedJson,
        hasValidJson,
        staleSummary: `HTTP ${String(status)}: ${formatSafeSummary(bodyText, input.redact, input.secretValues)}`,
      };
    }

    if (status === 401 || status === 403) {
      return {
        classification: 'TERMINAL_AUTH_ERROR',
        terminal: true,
        converged: false,
        detail: `Terminal authentication/authorization HTTP ${String(status)} received.`,
        parsedJson,
        hasValidJson,
        staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
      };
    }

    if (status === 429) {
      return {
        classification: 'TERMINAL_RATE_LIMITED',
        terminal: true,
        converged: false,
        detail: 'Target returned HTTP 429 Too Many Requests during consistency probe.',
        parsedJson,
        hasValidJson,
        staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
      };
    }

    if (status >= 500) {
      return {
        classification: probe.consistency.stopOn5xx ? 'TERMINAL_SERVER_ERROR' : 'TRANSIENT_STATUS',
        terminal: probe.consistency.stopOn5xx,
        converged: false,
        detail: `Server returned HTTP ${String(status)}.`,
        parsedJson,
        hasValidJson,
        staleSummary: `HTTP ${String(status)}: ${formatSafeSummary(bodyText, input.redact, input.secretValues)}`,
      };
    }

    if (status === 404 || status === 410) {
      return {
        classification: 'TERMINAL_NOT_FOUND',
        terminal: true,
        converged: false,
        detail: `Received HTTP ${String(status)} (not configured in transientStatuses or expectAbsent).`,
        parsedJson,
        hasValidJson,
        staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
      };
    }

    return {
      classification: 'TERMINAL_SERVER_ERROR',
      terminal: true,
      converged: false,
      detail: `Unexpected HTTP ${String(status)}; expected [${probe.expectedStatus.join(', ')}].`,
      parsedJson,
      hasValidJson,
      staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
    };
  }

  // Expected status reached
  if (needsJsonCheck && !hasValidJson) {
    return {
      classification: 'TERMINAL_MALFORMED_BODY',
      terminal: true,
      converged: false,
      detail:
        'Expected JSON body for configured path assertions/extractions, received malformed/empty body.',
      parsedJson,
      hasValidJson,
      staleSummary: formatSafeSummary(bodyText, input.redact, input.secretValues),
    };
  }

  if (probe.assertions.length === 0) {
    return {
      classification: 'CONVERGED',
      terminal: false,
      converged: true,
      detail: `Matched expected HTTP ${String(status)}.`,
      parsedJson,
      hasValidJson,
      staleSummary: null,
    };
  }

  const assertionEval = evaluateProbeAssertionRules(probe.assertions, {
    status,
    headers,
    parsedJson,
    hasValidJson,
    runtimeVars,
    ...(input.runtimeTypedVars ? { runtimeTypedVars: input.runtimeTypedVars } : {}),
    initialEtag,
  });

  if (assertionEval.passed) {
    return {
      classification: 'CONVERGED',
      terminal: false,
      converged: true,
      detail: `All assertions satisfied on HTTP ${String(status)}.`,
      parsedJson,
      hasValidJson,
      staleSummary: null,
    };
  }

  const rawDetail = assertionEval.failedDetail ?? 'Response payload is still stale.';
  const safeDetail = formatSafeSummary(rawDetail, input.redact, input.secretValues);
  return {
    classification: 'TRANSIENT_STALE_DATA',
    terminal: false,
    converged: false,
    detail: safeDetail,
    parsedJson,
    hasValidJson,
    staleSummary: formatSafeSummary(`${rawDetail} | ${bodyText}`, input.redact, input.secretValues),
  };
}
