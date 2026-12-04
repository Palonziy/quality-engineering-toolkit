import fs from 'node:fs';
import type { ConsistencyReport } from '../domain/types.js';
import { sanitizeDisplayText } from '../security/redaction.js';

export const STICKY_COMMENT_MARKER = '<!-- api-consistency-probe:sticky-report -->';
const MAX_GITHUB_COMMENT_CHARS = 65_000;

function escapeWorkflowCommandValue(input: string): string {
  return sanitizeDisplayText(input)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeWorkflowCommandProperty(input: string): string {
  return escapeWorkflowCommandValue(input).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function renderGithubAnnotations(report: ConsistencyReport): string {
  const lines: string[] = [];
  for (const probe of Object.values(report.probes)) {
    if (probe.counts.versionRegressions > 0) {
      lines.push(
        `::error title=Non-Monotonic Version Regression (${escapeWorkflowCommandProperty(probe.probeName)})::Detected ${String(probe.counts.versionRegressions)} stale-version regression(s).`,
      );
    }
    if (probe.counts.timedOut > 0) {
      lines.push(
        `::warning title=Consistency Timeout (${escapeWorkflowCommandProperty(probe.probeName)})::${String(probe.counts.timedOut)}/${String(probe.counts.executed)} sample(s) timed out past ${String(probe.consistencyConfig.overallTimeoutMs)}ms.`,
      );
    }
  }
  for (const check of report.qualityGate.checks) {
    if (!check.passed) {
      lines.push(
        `::error title=Consistency Quality Gate Failed (${escapeWorkflowCommandProperty(check.rule)})::${escapeWorkflowCommandValue(check.message)}`,
      );
    }
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

export function extractPullRequestNumber(eventPath: string): number | null {
  if (!eventPath || !fs.existsSync(eventPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(eventPath, 'utf8')) as {
      pull_request?: { number?: unknown };
      number?: unknown;
    };
    const prNum = parsed.pull_request?.number ?? parsed.number;
    return typeof prNum === 'number' && Number.isInteger(prNum) && prNum > 0 ? prNum : null;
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
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(options.repository)) {
    throw new Error(`Invalid repository format "${options.repository}". Expected "owner/repo".`);
  }

  const base = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const listUrl = `${base}/repos/${options.repository}/issues/${String(options.prNumber)}/comments?per_page=100`;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${options.token}`,
    'User-Agent': 'api-consistency-probe',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  const rawMarked = `${STICKY_COMMENT_MARKER}\n${options.body}`;
  const truncationSuffix =
    '\n\n*(Report truncated to fit GitHub 65,536-character comment limit.)*\n';
  const markedBody =
    rawMarked.length > MAX_GITHUB_COMMENT_CHARS
      ? `${rawMarked.slice(0, MAX_GITHUB_COMMENT_CHARS - truncationSuffix.length)}${truncationSuffix}`
      : rawMarked;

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
    if (existing || comments.length < 100) break;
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
