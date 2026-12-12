import fs from 'node:fs';
import type { AuthzRegressionReport } from '../domain/types.js';
import { sanitizeText } from '../security/redaction.js';

export const STICKY_COMMENT_MARKER = '<!-- api-authz-regression -->';

function escapeWorkflowMessage(value: string): string {
  return sanitizeText(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeWorkflowProperty(value: string): string {
  return escapeWorkflowMessage(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function renderGithubAnnotations(report: AuthzRegressionReport): string {
  const lines: string[] = [];

  for (const r of report.results.filter((item) => item.verdict === 'fail').slice(0, 15)) {
    const title = `${r.failureType ?? 'FAIL'}${r.owaspCategory ? ` (${r.owaspCategory})` : ''}`;
    lines.push(
      `::error title=${escapeWorkflowProperty(title)}::${escapeWorkflowMessage(
        `${r.actorId} -> ${r.method} ${r.resolvedPath}: ${r.reason}`,
      )}`,
    );
  }

  for (const r of report.results.filter((item) => item.verdict === 'error').slice(0, 10)) {
    lines.push(
      `::warning title=${escapeWorkflowProperty(r.failureType ?? 'EXECUTION_ERROR')}::${escapeWorkflowMessage(
        `${r.actorId} -> ${r.method} ${r.resolvedPath}: ${r.reason}`,
      )}`,
    );
  }

  if (report.uncoveredOperations.length > 0) {
    lines.push(
      `::warning title=${escapeWorkflowProperty('Uncovered OpenAPI Operations')}::${escapeWorkflowMessage(
        `${String(report.uncoveredOperations.length)} OpenAPI endpoint(s) lack authorization regression policies.`,
      )}`,
    );
  }

  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

export function extractPullRequestNumber(eventPath: string): number | null {
  if (!eventPath || !eventPath.trim()) {
    return null;
  }
  try {
    const raw = JSON.parse(fs.readFileSync(eventPath, 'utf8')) as {
      pull_request?: { number?: unknown };
      issue?: { number?: unknown; pull_request?: unknown };
    };
    const prNum = raw.pull_request?.number;
    if (typeof prNum === 'number' && Number.isInteger(prNum) && prNum > 0) {
      return prNum;
    }
    if (raw.issue?.pull_request && typeof raw.issue.number === 'number' && raw.issue.number > 0) {
      return raw.issue.number;
    }
    return null;
  } catch {
    return null;
  }
}

export async function upsertPullRequestComment(options: {
  repository: string;
  prNumber: number;
  token: string;
  body: string;
  apiBaseUrl?: string;
}): Promise<{ action: 'created' | 'updated'; commentId: number }> {
  if (!/^[^/\s]+\/[^/\s]+$/.test(options.repository)) {
    throw new Error(`Invalid repository slug "${options.repository}".`);
  }
  if (!Number.isInteger(options.prNumber) || options.prNumber <= 0) {
    throw new Error(`Invalid pull request number: ${String(options.prNumber)}.`);
  }

  const base = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const listUrl = `${base}/repos/${options.repository}/issues/${String(options.prNumber)}/comments?per_page=100`;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${options.token}`,
    'User-Agent': 'api-authz-regression',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  const markedBody = `${STICKY_COMMENT_MARKER}\n${options.body}`;

  let existing: { id?: unknown; body?: unknown } | undefined;
  for (let page = 1; page <= 10; page += 1) {
    const pageUrl = `${listUrl}&page=${String(page)}`;
    const listRes = await fetch(pageUrl, { headers, signal: AbortSignal.timeout(15000) });
    if (!listRes.ok) {
      throw new Error(`GitHub comments lookup failed with HTTP ${String(listRes.status)}.`);
    }
    const comments = (await listRes.json()) as Array<{ id?: unknown; body?: unknown }>;
    existing = comments.find(
      (c) =>
        typeof c.id === 'number' &&
        typeof c.body === 'string' &&
        c.body.includes(STICKY_COMMENT_MARKER),
    );
    if (existing || comments.length < 100) {
      break;
    }
  }

  if (existing && typeof existing.id === 'number') {
    const patchUrl = `${base}/repos/${options.repository}/issues/comments/${String(existing.id)}`;
    const patchRes = await fetch(patchUrl, {
      method: 'PATCH',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: markedBody }),
      signal: AbortSignal.timeout(15000),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment (HTTP ${String(patchRes.status)}).`);
    }
    return { action: 'updated', commentId: existing.id };
  }

  const createRes = await fetch(listUrl.split('?')[0] ?? listUrl, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: markedBody }),
    signal: AbortSignal.timeout(15000),
  });
  if (!createRes.ok) {
    throw new Error(`Failed to create PR comment (HTTP ${String(createRes.status)}).`);
  }
  const created = (await createRes.json()) as { id?: unknown };
  return { action: 'created', commentId: typeof created.id === 'number' ? created.id : 0 };
}
