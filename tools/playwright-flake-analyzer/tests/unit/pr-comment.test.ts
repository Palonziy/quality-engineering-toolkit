import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  PR_COMMENT_MARKER,
  extractPullRequestNumber,
  upsertPullRequestComment,
} from '../../src/github/pr-comment.js';

function resolveInputUrl(input: string | URL | Request): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.href;
  }
  return input.url;
}

describe('pr-comment helper', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-pr-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('extracts pull request number from GitHub event payload safely', () => {
    const eventPath = path.join(tempDir, 'event.json');
    fs.writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 42 } }), 'utf8');
    expect(extractPullRequestNumber(eventPath)).toBe(42);
    expect(extractPullRequestNumber(path.join(tempDir, 'missing.json'))).toBeNull();
  });

  it('creates a new sticky PR comment when none exists', async () => {
    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const fakeFetch = ((input: string | URL | Request, init?: RequestInit) => {
      const url = resolveInputUrl(input);
      const method = init?.method ?? 'GET';
      calls.push({
        url,
        method,
        ...(typeof init?.body === 'string' ? { body: init.body } : {}),
      });
      if (method === 'GET' && url.endsWith('/user')) {
        return Promise.resolve(
          new Response(JSON.stringify({ login: 'github-actions[bot]' }), { status: 200 }),
        );
      }
      if (method === 'GET') {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              { id: 10, body: 'unrelated comment', user: { login: 'other', type: 'User' } },
            ]),
            {
              status: 200,
            },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ id: 99 }), { status: 201 }));
    }) as typeof fetch;

    const result = await upsertPullRequestComment({
      repository: 'Palonziy/playwright-flake-analyzer',
      prNumber: 7,
      token: 'tok',
      body: '## Reliability Summary',
      fetchImpl: fakeFetch,
    });

    expect(result).toEqual({ action: 'created', commentId: 99 });
    const postCall = calls.find((c) => c.method === 'POST');
    expect(postCall).toBeDefined();
    expect(postCall?.body).toContain(PR_COMMENT_MARKER);
  });

  it('updates an existing sticky PR comment in place when marker is found', async () => {
    const calls: Array<{ url: string; method: string }> = [];
    const fakeFetch = ((input: string | URL | Request, init?: RequestInit) => {
      const url = resolveInputUrl(input);
      const method = init?.method ?? 'GET';
      calls.push({ url, method });
      if (method === 'GET' && url.endsWith('/user')) {
        return Promise.resolve(
          new Response(JSON.stringify({ login: 'github-actions[bot]' }), { status: 200 }),
        );
      }
      if (method === 'GET') {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: 55,
                body: `${PR_COMMENT_MARKER}\nold body`,
                user: { login: 'github-actions[bot]', type: 'Bot' },
              },
            ]),
            {
              status: 200,
            },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ id: 55 }), { status: 200 }));
    }) as typeof fetch;

    const result = await upsertPullRequestComment({
      repository: 'Palonziy/playwright-flake-analyzer',
      prNumber: 7,
      token: 'tok',
      body: '## Updated Summary',
      fetchImpl: fakeFetch,
    });

    expect(result).toEqual({ action: 'updated', commentId: 55 });
    const patchCall = calls.find((c) => c.method === 'PATCH');
    expect(patchCall?.url).toContain('/issues/comments/55');
  });
});
