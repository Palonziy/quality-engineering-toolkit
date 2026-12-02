import fs from 'node:fs';
import type { RateLimitAnalysisReport } from '../domain/types.js';

export const STICKY_COMMENT_MARKER = '<!-- api-rate-limit-inspector -->';

function escapeWorkflowMessage(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeWorkflowProperty(value: string): string {
  return escapeWorkflowMessage(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function renderGithubAnnotations(report: RateLimitAnalysisReport): string {
  const lines: string[] = [];

  if (report.qualityGate.configured && !report.qualityGate.passed) {
    for (const check of report.qualityGate.checks) {
      if (!check.passed) {
        lines.push(
          `::error title=${escapeWorkflowProperty(`Rate Limit Quality Gate (${check.rule})`)}::${escapeWorkflowMessage(check.message)}`,
        );
      }
    }
  }

  for (const ep of report.affectedEndpoints.slice(0, 5)) {
    const waits =
      ep.retryAfterValuesSeconds.length > 0
        ? ` Retry-After: [${ep.retryAfterValuesSeconds.join(', ')}]s.`
        : '';
    lines.push(
      `::warning title=${escapeWorkflowProperty('HTTP 429 Rate Limit Trigger')}::${escapeWorkflowMessage(
        `${ep.endpointKey} triggered ${String(ep.rateLimitedCount)}x (${ep.rateLimitedPercent.toFixed(2)}%) in folder "${ep.sampleFolder}".${waits}`,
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
    'User-Agent': 'api-rate-limit-inspector',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  const markedBody = `${STICKY_COMMENT_MARKER}\n${options.body}`;

  const listRes = await fetch(listUrl, { headers });
  if (!listRes.ok) {
    throw new Error(`GitHub comments lookup failed with HTTP ${String(listRes.status)}.`);
  }
  const comments = (await listRes.json()) as Array<{ id?: unknown; body?: unknown }>;
  const existing = comments.find(
    (c) =>
      typeof c.id === 'number' &&
      typeof c.body === 'string' &&
      c.body.includes(STICKY_COMMENT_MARKER),
  );

  if (existing && typeof existing.id === 'number') {
    const patchUrl = `${base}/repos/${options.repository}/issues/comments/${String(existing.id)}`;
    const patchRes = await fetch(patchUrl, {
      method: 'PATCH',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: markedBody }),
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
  });
  if (!createRes.ok) {
    throw new Error(`Failed to create PR comment (HTTP ${String(createRes.status)}).`);
  }
  const created = (await createRes.json()) as { id?: unknown };
  return { action: 'created', commentId: typeof created.id === 'number' ? created.id : 0 };
}
