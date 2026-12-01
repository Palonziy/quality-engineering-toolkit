import fs from 'node:fs';

export const PR_COMMENT_MARKER = '<!-- playwright-flake-analyzer-pr-comment -->';

export interface PrCommentParams {
  repository: string;
  prNumber: number;
  token: string;
  body: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface PrCommentResult {
  action: 'created' | 'updated';
  commentId: number;
}

interface GithubCommentItem {
  id: number;
  body?: string;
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

export async function upsertPullRequestComment(params: PrCommentParams): Promise<PrCommentResult> {
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(params.repository)) {
    throw new Error(`Invalid repository format "${params.repository}". Expected "owner/repo".`);
  }
  if (!Number.isInteger(params.prNumber) || params.prNumber <= 0) {
    throw new Error(`Invalid pull request number: ${String(params.prNumber)}.`);
  }
  if (!params.token) {
    throw new Error('Missing GitHub token for pull request comment.');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const apiBase = (params.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${params.token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json',
    'User-Agent': 'playwright-flake-analyzer',
  };

  const fullBody = params.body.includes(PR_COMMENT_MARKER)
    ? params.body
    : `${PR_COMMENT_MARKER}\n${params.body}`;

  let existingCommentId: number | null = null;
  for (let page = 1; page <= 5; page += 1) {
    const listUrl = `${apiBase}/repos/${params.repository}/issues/${String(params.prNumber)}/comments?per_page=100&page=${String(page)}`;
    const listRes = await fetchFn(listUrl, { method: 'GET', headers });
    if (!listRes.ok) {
      throw new Error(`Failed to list PR comments (HTTP ${String(listRes.status)}).`);
    }
    const items = (await listRes.json()) as GithubCommentItem[];
    for (const item of items) {
      if (typeof item.body === 'string' && item.body.includes(PR_COMMENT_MARKER)) {
        existingCommentId = item.id;
        break;
      }
    }
    if (existingCommentId !== null || items.length < 100) {
      break;
    }
  }

  if (existingCommentId !== null) {
    const updateUrl = `${apiBase}/repos/${params.repository}/issues/comments/${String(existingCommentId)}`;
    const patchRes = await fetchFn(updateUrl, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ body: fullBody }),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment (HTTP ${String(patchRes.status)}).`);
    }
    const updated = (await patchRes.json()) as { id: number };
    return { action: 'updated', commentId: updated.id };
  }

  const createUrl = `${apiBase}/repos/${params.repository}/issues/${String(params.prNumber)}/comments`;
  const postRes = await fetchFn(createUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ body: fullBody }),
  });
  if (!postRes.ok) {
    throw new Error(`Failed to create PR comment (HTTP ${String(postRes.status)}).`);
  }
  const created = (await postRes.json()) as { id: number };
  return { action: 'created', commentId: created.id };
}
