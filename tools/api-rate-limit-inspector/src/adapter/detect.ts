import { InputFileError } from '../domain/errors.js';
import type {
  AdapterSelection,
  NormalizedExecutionReport,
  ReportAdapterId,
} from '../domain/types.js';
import { adaptBrunoJsonReport } from './bruno-adapter.js';
import { adaptHarJsonReport } from './har-adapter.js';
import { adaptNewmanJsonReport } from './newman-adapter.js';
import { adaptPostmanCliJsonReport } from './postman-cli-adapter.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const DETECTION_SAMPLE_SIZE = 50;

/**
 * A Bruno iteration block is identified by structure, not merely by a "results" key (which many
 * unrelated tools emit): it needs a Bruno run summary, or result entries that carry request /
 * response data in one of the accepted shapes.
 */
function looksLikeBrunoBlock(block: Record<string, unknown>): boolean {
  const results = block['results'];
  if (!Array.isArray(results)) {
    return false;
  }
  const summary = isRecord(block['summary']) ? block['summary'] : null;
  if (summary && typeof summary['totalRequests'] === 'number') {
    return true;
  }
  return results.slice(0, DETECTION_SAMPLE_SIZE).some((entry: unknown) => {
    if (!isRecord(entry)) {
      return false;
    }
    const request = isRecord(entry['request']) ? entry['request'] : null;
    const response = isRecord(entry['response']) ? entry['response'] : null;
    const hasRequest = request !== null && typeof request['url'] === 'string';
    const hasResponse = response !== null && response['status'] !== undefined;
    const hasFlatShape =
      typeof entry['url'] === 'string' &&
      (typeof entry['method'] === 'string' || entry['status'] !== undefined);
    return hasRequest || hasResponse || hasFlatShape || isRecord(entry['test']);
  });
}

const UNSUPPORTED_RESULTS_MESSAGE =
  'Unsupported report structure: found a "results" array, but its entries do not look like Bruno CLI results (no request/response data and no Bruno run summary). Supported inputs: Newman JSON, Postman CLI JSON, Bruno CLI JSON, HAR 1.2.';

/**
 * Heuristically identifies whether an execution report matches HAR 1.2 JSON,
 * Bruno CLI JSON, Postman CLI native JSON, or Newman JSON. Inputs without the
 * discriminating structure of one of these formats are rejected (exit code 4)
 * instead of being analysed as an empty run.
 */
export function detectReportAdapter(rawData: unknown): ReportAdapterId {
  if (Array.isArray(rawData)) {
    const blocks = rawData.slice(0, DETECTION_SAMPLE_SIZE).filter(isRecord);
    if (blocks.some((block) => Array.isArray(block['results']))) {
      if (blocks.some(looksLikeBrunoBlock)) {
        return 'bruno-json';
      }
      throw new InputFileError(UNSUPPORTED_RESULTS_MESSAGE);
    }
    throw new InputFileError(
      'Unsupported report structure: expected a JSON object or Bruno CLI iteration array.',
    );
  }

  if (!isRecord(rawData)) {
    throw new InputFileError('Unsupported report structure: expected a JSON object at top level.');
  }

  const harLog = isRecord(rawData['log']) ? rawData['log'] : null;
  if (harLog && Array.isArray(harLog['entries'])) {
    return 'har-json';
  }

  if (Array.isArray(rawData['results']) && !isRecord(rawData['run'])) {
    if (looksLikeBrunoBlock(rawData)) {
      return 'bruno-json';
    }
    throw new InputFileError(UNSUPPORTED_RESULTS_MESSAGE);
  }

  if (Array.isArray(rawData['suites']) && !isRecord(rawData['run'])) {
    throw new InputFileError(
      'Unsupported report format: detected a Playwright test report instead of a Postman CLI, Newman, Bruno, or HAR JSON report.',
    );
  }

  const run = rawData['run'];
  if (!isRecord(run) || !Array.isArray(run['executions'])) {
    throw new InputFileError(
      'Unsupported report structure: expected HAR "log.entries", Bruno "results", or Postman/Newman "run.executions".',
    );
  }

  // Check execution-level Postman CLI native markers first:
  // - response.headers object/map (Postman CLI native) vs response.header array (Newman)
  // - response.time (Postman CLI native) vs response.responseTime (Newman)
  // - top-level execution.iteration without cursor (Postman CLI native)
  if (isRecord(run['meta']) || run['runError'] !== undefined) {
    return 'postman-cli-json';
  }
  for (const rawExec of run['executions']) {
    if (!isRecord(rawExec)) {
      continue;
    }
    if (isRecord(rawExec['requestExecuted'])) {
      return 'postman-cli-json';
    }
    const response = isRecord(rawExec['response']) ? rawExec['response'] : null;
    if (response) {
      if (response['headers'] !== undefined && response['header'] === undefined) {
        return 'postman-cli-json';
      }
      if (typeof response['time'] === 'number' && response['responseTime'] === undefined) {
        return 'postman-cli-json';
      }
      if (Array.isArray(response['header'])) {
        return 'newman-json';
      }
    }
    if (typeof rawExec['iteration'] === 'number' && !isRecord(rawExec['cursor'])) {
      return 'postman-cli-json';
    }
    const itemObj = isRecord(rawExec['item']) ? rawExec['item'] : null;
    if (itemObj && (typeof itemObj['folder'] === 'string' || Array.isArray(itemObj['folders']))) {
      return 'postman-cli-json';
    }
  }

  // Check run/collection shape markers
  const stats = isRecord(run['stats']) ? run['stats'] : null;
  if (isRecord(run['transfers']) || (stats && isRecord(stats['prerequests']))) {
    return 'newman-json';
  }
  const collection = isRecord(rawData['collection']) ? rawData['collection'] : null;
  if (collection && typeof collection['id'] === 'string' && !isRecord(collection['info'])) {
    return 'postman-cli-json';
  }

  // No Postman-CLI-specific marker: treat as Newman. The Newman adapter itself rejects inputs
  // whose executions carry no request/response/error data, so arbitrary JSON that merely has
  // a "run.executions" array does not pass as an (empty) Newman report.
  return 'newman-json';
}

export function adaptExecutionReport(
  rawData: unknown,
  options: { adapter?: AdapterSelection; redact?: boolean } = {},
): NormalizedExecutionReport {
  const selected = options.adapter ?? 'auto';
  const redact = options.redact ?? true;
  const resolvedAdapter = selected === 'auto' ? detectReportAdapter(rawData) : selected;

  switch (resolvedAdapter) {
    case 'har-json':
      return adaptHarJsonReport(rawData, { redact });
    case 'bruno-json':
      return adaptBrunoJsonReport(rawData, { redact });
    case 'postman-cli-json':
      return adaptPostmanCliJsonReport(rawData, { redact });
    case 'newman-json':
      return adaptNewmanJsonReport(rawData, { redact });
  }
}
