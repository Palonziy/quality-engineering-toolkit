export const DEFAULT_MAX_DISPLAY = 50;

export function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) {
    return 'n/a';
  }
  if (ms < 1000) {
    return `${String(Math.round(ms))}ms`;
  }
  return `${(ms / 1000).toFixed(2)}s`;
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

export function escapeMdText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\r?\n/g, ' ');
}

export function formatInlineCode(value: string): string {
  const sanitized = value.replace(/\r?\n/g, ' ');
  if (!sanitized.includes('`')) {
    return `\`${sanitized}\``;
  }
  const padded =
    sanitized.startsWith('`') || sanitized.endsWith('`') ? ` ${sanitized} ` : sanitized;
  return `\`\`${padded}\`\``;
}

export function formatTableCodeCell(value: string): string {
  return formatInlineCode(value).replace(/\|/g, '\\|');
}
