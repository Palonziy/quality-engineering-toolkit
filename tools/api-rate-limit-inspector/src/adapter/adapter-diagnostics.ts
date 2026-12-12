import { InputFileError } from '../domain/errors.js';

/** Maximum number of per-entry adapter warnings kept verbatim; the rest are only counted. */
export const MAX_ENTRY_WARNINGS = 20;

export interface EntryWarningCollector {
  add(message: string): void;
  toWarnings(): string[];
}

/**
 * Collects per-entry warnings with a hard cap so that a report with thousands of malformed
 * entries cannot inflate memory or every rendered output format.
 */
export function createEntryWarningCollector(limit = MAX_ENTRY_WARNINGS): EntryWarningCollector {
  const shown: string[] = [];
  let omitted = 0;
  return {
    add(message: string): void {
      if (shown.length < limit) {
        shown.push(message);
      } else {
        omitted += 1;
      }
    },
    toWarnings(): string[] {
      return omitted > 0
        ? [
            ...shown,
            `${String(omitted)} further per-entry warning(s) of the same kind were omitted.`,
          ]
        : [...shown];
    },
  };
}

/**
 * Rejects inputs in which no entry carries any request, response or error data: such a file is
 * not a report of the selected format, and analysing it would silently report "no throttling".
 * Partially recognisable inputs produce a warning instead.
 */
export function checkRecognisedEntries(params: {
  formatLabel: string;
  entryLabel: string;
  totalEntries: number;
  unrecognisedEntries: number;
  hint: string;
  warnings: string[];
}): void {
  const { totalEntries, unrecognisedEntries } = params;
  if (totalEntries === 0 || unrecognisedEntries === 0) {
    return;
  }
  if (unrecognisedEntries >= totalEntries) {
    throw new InputFileError(
      `Unsupported ${params.formatLabel} report: none of the ${String(totalEntries)} ${params.entryLabel} contain recognisable request, response or error data. ${params.hint}`,
    );
  }
  params.warnings.push(
    `${String(unrecognisedEntries)} of ${String(totalEntries)} ${params.entryLabel} contained no recognisable request, response or error data and were counted as incomplete records.`,
  );
}
