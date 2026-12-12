/**
 * GitHub Actions scans every line a step prints. A line whose first non-blank characters are
 * `::` is parsed as a workflow command (`::error::`, `::add-mask::`, `::set-env::`, ...), and
 * so is any line that contains the legacy `##[command]` form anywhere. Report text comes from
 * untrusted test output, so reporters that print plain text must never emit either form.
 */

/** Rewrites one plain-text line so the Actions runner cannot read it as a workflow command. */
export function neutralizeWorkflowCommandLine(line: string): string {
  const withoutLegacy = line.includes('##[') ? line.replaceAll('##[', '## [') : line;
  return withoutLegacy.replace(/^(\s*):(?=:)/, '$1: ');
}

/**
 * Escapes the legacy `##[` command prefix inside serialized JSON. `#` is written as its
 * `\u0023` escape, so parsing the JSON yields exactly the original strings.
 */
export function escapeWorkflowCommandsInJson(serializedJson: string): string {
  return serializedJson.includes('##[')
    ? serializedJson.replaceAll('##[', '#\\u0023[')
    : serializedJson;
}
