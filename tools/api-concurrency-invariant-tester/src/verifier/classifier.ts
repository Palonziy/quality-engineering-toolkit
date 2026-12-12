import type { ConcurrentOperationConfig, OperationClassification } from '../domain/types.js';
import type { HttpDispatchResult } from '../scheduler/http1-client.js';
import { extractSelectorTypedValue } from './assertions.js';

export function classifyHttpOperation(
  dispatch: HttpDispatchResult,
  operation: ConcurrentOperationConfig,
): OperationClassification {
  if (dispatch.cancelled) {
    return 'CANCELLED';
  }
  if (dispatch.timedOut) {
    return 'TIMEOUT';
  }
  if (dispatch.transportError !== null || dispatch.status === null) {
    return 'TRANSPORT_ERROR';
  }
  // The policy's explicit status lists win over the generic 5xx rule: an API that signals
  // contention with 503 (listed in expectedConflictStatuses) is not a server error.
  if (operation.expectedSuccessStatuses.includes(dispatch.status)) {
    return dispatch.truncated ? 'MALFORMED_RESPONSE' : 'ACCEPTED';
  }
  if (operation.expectedConflictStatuses.includes(dispatch.status)) {
    return 'EXPECTED_CONFLICT';
  }
  if (dispatch.status >= 500) {
    return 'SERVER_ERROR';
  }
  if (dispatch.truncated) {
    return 'MALFORMED_RESPONSE';
  }
  return 'REJECTED';
}

export function extractOperationFields(
  dispatch: HttpDispatchResult,
  extractMap: Record<string, string> | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!extractMap) {
    return out;
  }

  const status = dispatch.status ?? 0;
  for (const [key, selector] of Object.entries(extractMap)) {
    const extracted = extractSelectorTypedValue(
      selector,
      status,
      dispatch.headers,
      dispatch.parsedJson,
      dispatch.hasValidJson,
    );
    if (extracted !== null) {
      out[key] = extracted.typedValue;
    }
  }
  return out;
}
