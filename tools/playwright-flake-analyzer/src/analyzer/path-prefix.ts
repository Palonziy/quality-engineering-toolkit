function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 1 && value.charCodeAt(end - 1) === 0x2f) {
    end -= 1;
  }
  return value.slice(0, end);
}

function toPosixDir(value: string): string {
  return trimTrailingSlashes(value.replace(/\\/g, '/'));
}

/**
 * Normalises a user-supplied repository-relative directory: POSIX separators, no leading
 * `./` or `/`, and no trailing slash. `"."` and `""` both mean "the repository root".
 */
export function normalizePathPrefix(rawPrefix: string): string {
  let prefix = toPosixDir(rawPrefix.trim());
  while (prefix.startsWith('./')) {
    prefix = prefix.slice(2);
  }
  while (prefix.startsWith('/')) {
    prefix = prefix.slice(1);
  }
  return prefix === '.' ? '' : prefix;
}

/**
 * Playwright reports test files relative to `config.rootDir` (usually `testDir`), not to the
 * repository root. Returns the repository-relative directory of `rootDir` when it lies inside
 * `workspaceDir`, `""` when both are the same directory, and `null` when that cannot be
 * determined (for example a report produced on another machine).
 */
export function derivePathPrefix(
  rootDir: string | null | undefined,
  workspaceDir: string | null | undefined,
): string | null {
  if (!rootDir || !workspaceDir) {
    return null;
  }
  const root = toPosixDir(rootDir);
  const workspace = toPosixDir(workspaceDir);
  if (root.length === 0 || workspace.length === 0) {
    return null;
  }
  const caseInsensitive = /^[a-zA-Z]:\//.test(workspace) || workspace.startsWith('//');
  const comparableRoot = caseInsensitive ? root.toLowerCase() : root;
  const comparableWorkspace = caseInsensitive ? workspace.toLowerCase() : workspace;

  if (comparableRoot === comparableWorkspace) {
    return '';
  }
  const workspaceWithSlash = comparableWorkspace.endsWith('/')
    ? comparableWorkspace
    : `${comparableWorkspace}/`;
  if (comparableRoot.startsWith(workspaceWithSlash)) {
    return root.slice(workspaceWithSlash.length);
  }
  return null;
}

/** Joins a repository-relative prefix and a `rootDir`-relative file path. */
export function applyPathPrefix(prefix: string | null | undefined, file: string): string {
  return prefix ? `${prefix}/${file}` : file;
}

/**
 * True when `ruleFile` names the same file as the `rootDir`-relative `testFile`, either
 * verbatim or written relative to the repository (`tests/a.spec.ts` for `a.spec.ts` when
 * `rootDir` ends in `/tests`).
 */
export function matchesReportedFile(
  testFile: string,
  ruleFile: string,
  rootDir: string | null | undefined,
): boolean {
  if (testFile === ruleFile) {
    return true;
  }
  if (!rootDir || !ruleFile.endsWith(`/${testFile}`)) {
    return false;
  }
  const prefix = ruleFile.slice(0, ruleFile.length - testFile.length - 1);
  if (prefix.length === 0) {
    return false;
  }
  const root = toPosixDir(rootDir);
  return root === prefix || root.endsWith(`/${prefix}`);
}
