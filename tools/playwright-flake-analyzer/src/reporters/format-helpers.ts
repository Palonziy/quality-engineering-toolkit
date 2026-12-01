import type { AnalyzedTestCase } from '../domain/types.js';

export const DEFAULT_MAX_DISPLAY = 50;

export function formatDuration(ms: number): string {
  if (ms < 1000) {
    return `${String(Math.round(ms))}ms`;
  }
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatLocationPath(file: string, line: number, repeatIndex = 0): string {
  const loc = line > 0 ? `${file}:${String(line)}` : file;
  const repeatSuffix = repeatIndex > 0 ? ` [repeat #${String(repeatIndex + 1)}]` : '';
  return `${loc}${repeatSuffix}`;
}

export function formatTestLocation(test: AnalyzedTestCase): string {
  const loc = formatLocationPath(test.file, test.line);
  const repeatSuffix = test.repeatIndex > 0 ? ` [repeat #${String(test.repeatIndex + 1)}]` : '';
  return `${loc} (${test.projectName})${repeatSuffix}`;
}

export function sliceForDisplay<T>(
  items: T[],
  maxDisplay: number = DEFAULT_MAX_DISPLAY,
): { visible: T[]; omittedCount: number } {
  if (maxDisplay <= 0 || items.length <= maxDisplay) {
    return { visible: items, omittedCount: 0 };
  }
  return {
    visible: items.slice(0, maxDisplay),
    omittedCount: items.length - maxDisplay,
  };
}
