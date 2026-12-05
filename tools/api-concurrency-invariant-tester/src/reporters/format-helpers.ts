export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function formatNullableMs(value: number | null): string {
  return value === null ? 'n/a' : `${String(value)} ms`;
}

export function formatNullablePercent(value: number | null): string {
  return value === null ? 'n/a' : `${String(value)}%`;
}
