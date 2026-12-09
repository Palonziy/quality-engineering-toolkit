export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function escapeMarkdownCell(value: string): string {
  return value.replaceAll('\r', ' ').replaceAll('\n', ' ').replaceAll('|', '\\|').trim();
}

export function escapeGitHubData(value: string): string {
  return value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

export function escapeGitHubProperty(value: string): string {
  return escapeGitHubData(value).replaceAll(':', '%3A').replaceAll(',', '%2C');
}

export function formatNullableMs(value: number | null): string {
  return value === null ? 'n/a' : `${String(value)} ms`;
}

export function formatNullablePercent(value: number | null): string {
  return value === null ? 'n/a' : `${String(value)}%`;
}
