import { sanitizeDisplayText } from '../security/redaction.js';

export const DEFAULT_MAX_DISPLAY = 25;

export function escapeMdText(input: string): string {
  return sanitizeDisplayText(input).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

export function formatInlineCode(input: string): string {
  const clean = sanitizeDisplayText(input).replace(/`/g, "'");
  return `\`${clean}\``;
}

export function formatTableCodeCell(input: string): string {
  return `\`${sanitizeDisplayText(input).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/`/g, "'")}\``;
}

export function escapeHtml(input: string): string {
  return sanitizeDisplayText(input)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatMs(val: number | null): string {
  return val === null ? 'n/a' : `${val.toFixed(1)} ms`;
}

export function sliceForDisplay<T>(
  items: ReadonlyArray<T>,
  maxDisplay: number,
): { visible: ReadonlyArray<T>; omittedCount: number } {
  if (maxDisplay <= 0 || items.length <= maxDisplay) {
    return { visible: items, omittedCount: 0 };
  }
  return {
    visible: items.slice(0, maxDisplay),
    omittedCount: items.length - maxDisplay,
  };
}
