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

/**
 * Heuristically identifies whether an execution report matches HAR 1.2 JSON,
 * Bruno CLI JSON, Postman CLI native JSON, or Newman JSON.
 */
export function detectReportAdapter(rawData: unknown): ReportAdapterId {
  if (Array.isArray(rawData)) {
    const first: unknown = rawData[0];
    if (isRecord(first) && Array.isArray(first['results'])) {
      return 'bruno-json';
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
    return 'bruno-json';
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
  for (const rawExec of run['executions']) {
    if (!isRecord(rawExec)) {
      continue;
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
