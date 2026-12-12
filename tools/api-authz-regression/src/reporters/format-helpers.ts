import { sanitizeText } from '../security/redaction.js';

export const DEFAULT_MAX_DISPLAY = 100;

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

const ZERO_WIDTH_SPACE = '\u200b';

/**
 * Renders untrusted text as inert Markdown prose: no HTML, no emphasis/links/images/headings,
 * no table breakout, no control bytes, and no GitHub auto-linking (@mentions, #issue references,
 * bare URLs). Auto-linking is defused with a zero-width space because GitHub applies it to
 * rendered text, where backslash escapes are already gone.
 */
export function escapeMdText(value: string): string {
  return sanitizeText(value)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\\/g, '\\\\')
    .replace(/[|`[\]*_~()#!]/g, '\\$&')
    .replace(/@/g, `@${ZERO_WIDTH_SPACE}`)
    .replace(/:\/\//g, `:${ZERO_WIDTH_SPACE}//`)
    .replace(/\bwww\./gi, (m) => `${m.slice(0, 3)}${ZERO_WIDTH_SPACE}.`)
    .replace(/\\#(?=\d)/g, `\\#${ZERO_WIDTH_SPACE}`)
    .replace(/\b(GH-)(?=\d)/gi, `$1${ZERO_WIDTH_SPACE}`);
}

/**
 * Wraps untrusted text in an inline code span that cannot be broken out of: the fence is always
 * longer than the longest backtick run inside the value, and control bytes are removed.
 */
export function formatInlineCode(value: string): string {
  const sanitized = sanitizeText(value).replace(/[\r\n\t]+/g, ' ');
  if (sanitized.trim() === '') {
    return '` `';
  }
  const longestRun = Math.max(0, ...(sanitized.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longestRun + 1);
  const pad = sanitized.startsWith('`') || sanitized.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${sanitized}${pad}${fence}`;
}

export function formatTableCodeCell(value: string): string {
  return formatInlineCode(value).replace(/\|/g, '\\|');
}
