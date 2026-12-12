import fs from 'node:fs';
import type { AnalysisReport } from '../domain/types.js';
import { DEFAULT_MAX_DISPLAY } from '../reporters/format-helpers.js';
import { renderMarkdownReport } from '../reporters/markdown-reporter.js';

export const PR_COMMENT_MARKER = '<!-- playwright-flake-analyzer-pr-comment -->';

/**
 * GitHub rejects issue comments longer than 65,536 characters. The body is measured in UTF-8
 * bytes, which is never smaller than its character count, and kept below that limit.
 */
export const MAX_PR_COMMENT_BODY_BYTES = 65_000;

export const DEFAULT_GITHUB_REQUEST_TIMEOUT_MS = 15_000;

const COMMENTS_PER_PAGE = 100;
/** Safety stop for pagination: 100 pages of 100 comments. */
const MAX_COMMENT_PAGES = 100;

const TRUNCATION_NOTICE =
  "_Report truncated to fit GitHub's comment size limit. See the workflow step summary or the JSON/HTML report for the complete results._";

export interface PrCommentParams {
  repository: string;
  prNumber: number;
  token: string;
  body: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  /**
   * Login of the account whose marker comment may be updated (for example
   * `github-actions[bot]`). When omitted it is resolved from the token; see
   * {@link upsertPullRequestComment}.
   */
  authorLogin?: string;
  /** Per-request timeout in milliseconds (default 15,000). */
  timeoutMs?: number;
}

export interface PrCommentResult {
  action: 'created' | 'updated';
  commentId: number;
}

export interface PrCommentBodyOptions {
  maxDisplay?: number;
  maxBytes?: number;
}

interface GithubCommentItem {
  id?: unknown;
  body?: unknown;
  user?: { login?: unknown; type?: unknown } | null;
}

export function extractPullRequestNumber(eventPath: string): number | null {
  if (!eventPath || !fs.existsSync(eventPath)) {
    return null;
  }
  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, 'utf8')) as {
      pull_request?: { number?: unknown };
      number?: unknown;
    };
    const prNum = payload.pull_request?.number ?? payload.number;
    return typeof prNum === 'number' && Number.isInteger(prNum) && prNum > 0 ? prNum : null;
  } catch {
    return null;
  }
}

/**
 * Cuts Markdown at a line boundary so that it fits in `maxBytes` UTF-8 bytes, appending a
 * notice that the report was truncated. Text within the limit is returned unchanged.
 */
export function fitMarkdownToLimit(
  markdown: string,
  maxBytes: number = MAX_PR_COMMENT_BODY_BYTES,
): string {
  if (Buffer.byteLength(markdown, 'utf8') <= maxBytes) {
    return markdown;
  }
  const suffix = `\n\n${TRUNCATION_NOTICE}\n`;
  const budget = maxBytes - Buffer.byteLength(suffix, 'utf8');
  const kept: string[] = [];
  let used = 0;
  for (const line of markdown.split('\n')) {
    const cost = Buffer.byteLength(line, 'utf8') + 1;
    if (used + cost > budget) {
      break;
    }
    kept.push(line);
    used += cost;
  }
  while (kept.length > 0 && kept[kept.length - 1]?.trim() === '') {
    kept.pop();
  }
  return `${kept.join('\n')}${suffix}`;
}

/**
 * Renders the Markdown report for a pull request comment. When the report is too long for a
 * GitHub comment, the per-section row limit is lowered step by step; as a last resort the
 * text is cut at a line boundary. The result always carries a notice when anything was
 * shortened and never exceeds `maxBytes`.
 */
export function renderPullRequestCommentBody(
  report: AnalysisReport,
  options: PrCommentBodyOptions = {},
): string {
  const maxBytes = options.maxBytes ?? MAX_PR_COMMENT_BODY_BYTES;
  const requested = options.maxDisplay ?? DEFAULT_MAX_DISPLAY;
  const prefix = `${PR_COMMENT_MARKER}\n`;
  const budget = maxBytes - Buffer.byteLength(prefix, 'utf8');

  const full = renderMarkdownReport(report, { maxDisplay: requested });
  if (Buffer.byteLength(full, 'utf8') <= budget) {
    return `${prefix}${full}`;
  }

  const notice = `\n${TRUNCATION_NOTICE}\n`;
  const noticeBytes = Buffer.byteLength(notice, 'utf8');
  let smallest = full;
  for (const limit of [25, 10, 5, 3, 1]) {
    if (requested > 0 && limit >= requested) {
      continue;
    }
    smallest = renderMarkdownReport(report, { maxDisplay: limit });
    if (Buffer.byteLength(smallest, 'utf8') + noticeBytes <= budget) {
      return `${prefix}${smallest}${notice}`;
    }
  }
  return `${prefix}${fitMarkdownToLimit(smallest, budget)}`;
}

function assertValidRepository(repository: string): void {
  const match = /^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9_.-]{1,100})$/.exec(repository);
  const name = match?.[2];
  if (!match || name === '.' || name === '..') {
    throw new Error(`Invalid repository format "${repository}". Expected "owner/repo".`);
  }
}

function resolveApiBase(rawBase: string | undefined): string {
  const candidate = (rawBase ?? 'https://api.github.com').replace(/\/+$/, '');
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error('Invalid GitHub API base URL.');
  }
  const isLoopback =
    url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
    throw new Error(
      'GitHub API base URL must use https (http is accepted only for loopback hosts).',
    );
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('GitHub API base URL must not contain credentials, a query or a fragment.');
  }
  return candidate;
}

function isTimeoutError(err: unknown): boolean {
  return err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
}

/**
 * Creates the sticky pull request comment, or updates the one this tool created earlier.
 *
 * A comment is only updated when it carries the marker and belongs to the expected author:
 * `authorLogin` when given; otherwise the token's own user (`GET /user`); otherwise, for
 * installation tokens such as `GITHUB_TOKEN` that cannot query `/user`, any bot-authored
 * marker comment that the token is allowed to edit. Marker comments written by other
 * accounts are ignored, and a comment that cannot be edited never blocks posting a new one.
 */
export async function upsertPullRequestComment(params: PrCommentParams): Promise<PrCommentResult> {
  assertValidRepository(params.repository);
  if (!Number.isInteger(params.prNumber) || params.prNumber <= 0) {
    throw new Error(`Invalid pull request number: ${String(params.prNumber)}.`);
  }
  if (!params.token) {
    throw new Error('Missing GitHub token for pull request comment.');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const apiBase = resolveApiBase(params.apiBaseUrl);
  const timeoutMs = params.timeoutMs ?? DEFAULT_GITHUB_REQUEST_TIMEOUT_MS;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${params.token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json',
    'User-Agent': 'playwright-flake-analyzer',
  };

  const request = async (url: string, method: string, body?: string): Promise<Response> => {
    try {
      return await fetchFn(url, {
        method,
        headers,
        signal: AbortSignal.timeout(timeoutMs),
        ...(body !== undefined ? { body } : {}),
      });
    } catch (err) {
      if (isTimeoutError(err)) {
        throw new Error(`GitHub API request timed out after ${String(timeoutMs)} ms.`, {
          cause: err,
        });
      }
      throw new Error(
        `GitHub API request failed: ${err instanceof Error ? err.message : 'network error'}.`,
        { cause: err },
      );
    }
  };

  const withMarker = params.body.includes(PR_COMMENT_MARKER)
    ? params.body
    : `${PR_COMMENT_MARKER}\n${params.body}`;
  const fullBody = fitMarkdownToLimit(withMarker, MAX_PR_COMMENT_BODY_BYTES);
  const payload = JSON.stringify({ body: fullBody });

  let expectedLogin: string | null = params.authorLogin?.trim() ? params.authorLogin.trim() : null;
  if (expectedLogin === null) {
    const userRes = await request(`${apiBase}/user`, 'GET');
    if (userRes.ok) {
      const user = (await userRes.json()) as { login?: unknown };
      if (typeof user.login === 'string' && user.login.length > 0) {
        expectedLogin = user.login;
      }
    }
  }

  const isOwnComment = (item: GithubCommentItem): boolean => {
    const login = typeof item.user?.login === 'string' ? item.user.login : '';
    if (expectedLogin !== null) {
      return login.toLowerCase() === expectedLogin.toLowerCase();
    }
    return item.user?.type === 'Bot';
  };

  const candidateIds: number[] = [];
  const issuePath = `${apiBase}/repos/${params.repository}/issues/${String(params.prNumber)}/comments`;
  for (let page = 1; page <= MAX_COMMENT_PAGES; page += 1) {
    const listRes = await request(
      `${issuePath}?per_page=${String(COMMENTS_PER_PAGE)}&page=${String(page)}`,
      'GET',
    );
    if (!listRes.ok) {
      throw new Error(`Failed to list PR comments (HTTP ${String(listRes.status)}).`);
    }
    const items = (await listRes.json()) as GithubCommentItem[] | null;
    if (!Array.isArray(items)) {
      throw new Error('Unexpected response while listing PR comments.');
    }
    for (const item of items) {
      if (
        typeof item.id === 'number' &&
        typeof item.body === 'string' &&
        item.body.includes(PR_COMMENT_MARKER) &&
        isOwnComment(item)
      ) {
        candidateIds.push(item.id);
      }
    }
    if (items.length < COMMENTS_PER_PAGE) {
      break;
    }
  }

  for (const commentId of candidateIds) {
    const patchRes = await request(
      `${apiBase}/repos/${params.repository}/issues/comments/${String(commentId)}`,
      'PATCH',
      payload,
    );
    if (patchRes.ok) {
      const updated = (await patchRes.json()) as { id?: unknown };
      return {
        action: 'updated',
        commentId: typeof updated.id === 'number' ? updated.id : commentId,
      };
    }
    // Not editable with this token (someone else's comment) or deleted meanwhile: try the next
    // candidate, then fall back to creating a new comment.
    if (patchRes.status !== 403 && patchRes.status !== 404) {
      throw new Error(`Failed to update PR comment (HTTP ${String(patchRes.status)}).`);
    }
  }

  const postRes = await request(issuePath, 'POST', payload);
  if (!postRes.ok) {
    throw new Error(`Failed to create PR comment (HTTP ${String(postRes.status)}).`);
  }
  const created = (await postRes.json()) as { id?: unknown };
  if (typeof created.id !== 'number') {
    throw new Error('Unexpected response while creating PR comment.');
  }
  return { action: 'created', commentId: created.id };
}
