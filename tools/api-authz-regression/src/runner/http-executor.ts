import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { buildSafeReproductionHint, type ResolvedActorMaterial } from '../auth/auth-provider.js';
import type {
  AuthzPolicyDocument,
  ExecutedTestResult,
  FailureType,
  ResolvedTestCase,
} from '../domain/types.js';
import { formatSafeErrorSummary } from '../security/redaction.js';
import {
  verifyTargetAddressPreConnect,
  type VerifiedTargetAddress,
} from '../security/safety-guards.js';
import { evaluateResponseAssertions, type HttpResponseCapture } from './assertions.js';
import { RateLimiter } from './rate-limiter.js';

const MAX_REDIRECT_HOPS = 3;

interface RawHttpResponse {
  status: number;
  contentType: string | null;
  location: string | null;
  bodyText: string;
  truncated: boolean;
}

function createPinnedLookup(pinned: VerifiedTargetAddress): LookupFunction {
  return (_hostname, options, callback) => {
    if ('all' in options && options.all) {
      callback(null, [{ address: pinned.address, family: pinned.family }]);
      return;
    }
    callback(null, pinned.address, pinned.family);
  };
}

async function dispatchPinnedHttpRequest(options: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxResponseBytes: number;
  pinnedAddress: VerifiedTargetAddress | null;
}): Promise<RawHttpResponse> {
  const { url, method, headers, body, timeoutMs, maxResponseBytes, pinnedAddress } = options;
  const isHttps = url.protocol === 'https:';
  const transport = isHttps ? https : http;

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const signal = AbortSignal.timeout(timeoutMs);
    const reqHeaders: Record<string, string> = { ...headers };
    if (body !== undefined) {
      reqHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    }

    const req = transport.request(
      url,
      {
        method,
        headers: reqHeaders,
        signal,
        ...(pinnedAddress ? { lookup: createPinnedLookup(pinnedAddress) } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          const merged = Buffer.concat(chunks, totalBytes);
          const ctHeader = res.headers['content-type'];
          const locHeader = res.headers['location'];
          resolve({
            status: res.statusCode ?? 0,
            contentType: typeof ctHeader === 'string' ? ctHeader : null,
            location: typeof locHeader === 'string' ? locHeader : null,
            bodyText: merged.toString('utf8'),
            truncated,
          });
        };

        res.on('data', (chunk: Buffer) => {
          if (truncated) return;
          if (totalBytes + chunk.byteLength > maxResponseBytes) {
            const remaining = maxResponseBytes - totalBytes;
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining));
              totalBytes += remaining;
            }
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
          totalBytes += chunk.byteLength;
        });

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => {
          if (settled) return;
          settled = true;
          reject(err);
        });
      },
    );

    req.on('error', (err) => {
      reject(err);
    });

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

function makeErrorResult(
  tc: ResolvedTestCase,
  failureType: FailureType,
  reason: string,
  latencyMs: number | null,
): ExecutedTestResult {
  return {
    caseId: tc.caseId,
    policyId: tc.policyId,
    policyName: tc.policyName,
    actorId: tc.actorId,
    actorRoles: tc.actorRoles,
    actorTenant: tc.actorTenant,
    resourceId: tc.resourceId,
    method: tc.method,
    resolvedPath: tc.resolvedPath,
    operationId: tc.operationId,
    expectedDecision: tc.expectedDecision,
    expectedStatus: tc.expectedStatus,
    inferredCategory: tc.inferredCategory,
    verdict: 'error',
    failureType,
    owaspCategory: null,
    actualStatus: null,
    actualContentType: null,
    latencyMs,
    reason,
    reproductionHint: buildSafeReproductionHint(tc),
    responseTruncated: false,
  };
}

async function executeSingleTestCase(
  tc: ResolvedTestCase,
  actorMaterial: ResolvedActorMaterial,
  policy: AuthzPolicyDocument,
  limiter: RateLimiter,
  redact: boolean,
): Promise<ExecutedTestResult> {
  const startMs = Date.now();
  await limiter.waitTurn();

  let pinnedAddress: VerifiedTargetAddress | null;
  try {
    pinnedAddress = await verifyTargetAddressPreConnect(
      tc.fullUrl,
      policy.safety,
      policy.target.environment,
    );
  } catch (err) {
    return makeErrorResult(
      tc,
      'ERROR_SAFETY_BLOCKED',
      `Safety pre-connect check blocked request: ${(err as Error).message}`,
      Date.now() - startMs,
    );
  }

  let currentUrl = new URL(tc.fullUrl);
  for (const [qk, qv] of Object.entries(actorMaterial.queryParams)) {
    currentUrl.searchParams.set(qk, qv);
  }

  let currentMethod = tc.method;
  let headers: Record<string, string> = {
    accept: 'application/json, text/plain, */*',
    ...tc.extraHeaders,
    ...actorMaterial.headers,
  };

  let bodyStr: string | undefined;
  if (tc.requestBody !== undefined && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
    bodyStr = typeof tc.requestBody === 'string' ? tc.requestBody : JSON.stringify(tc.requestBody);
    if (!Object.keys(headers).some((h) => h.toLowerCase() === 'content-type')) {
      headers['content-type'] = 'application/json';
    }
  }

  try {
    let response: RawHttpResponse | null = null;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      response = await dispatchPinnedHttpRequest({
        url: currentUrl,
        method: currentMethod,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        timeoutMs: policy.safety.timeoutMs,
        maxResponseBytes: policy.safety.maxResponseBytes,
        pinnedAddress,
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      if (!isRedirect || policy.safety.followRedirects === 'never') {
        break;
      }

      const loc = response.location;
      if (!loc) break;

      let nextUrl: URL;
      try {
        nextUrl = new URL(loc, currentUrl);
      } catch {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked malformed redirect location header.`,
          Date.now() - startMs,
        );
      }

      if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked redirect to disallowed protocol "${nextUrl.protocol}".`,
          Date.now() - startMs,
        );
      }

      if (nextUrl.origin !== currentUrl.origin) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked cross-origin redirect from "${currentUrl.origin}" to "${nextUrl.origin}".`,
          Date.now() - startMs,
        );
      }

      try {
        pinnedAddress = await verifyTargetAddressPreConnect(
          nextUrl.toString(),
          policy.safety,
          policy.target.environment,
        );
      } catch (err) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Blocked redirect to unapproved/unsafe destination: ${(err as Error).message}`,
          Date.now() - startMs,
        );
      }

      if (response.status === 301 || response.status === 302 || response.status === 303) {
        currentMethod = 'GET';
        bodyStr = undefined;
        const nextHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(headers)) {
          if (k.toLowerCase() !== 'content-type' && k.toLowerCase() !== 'content-length') {
            nextHeaders[k] = v;
          }
        }
        headers = nextHeaders;
      }

      currentUrl = nextUrl;
      if (hop === MAX_REDIRECT_HOPS) {
        return makeErrorResult(
          tc,
          'ERROR_REDIRECT_BLOCKED',
          `Exceeded maximum safe redirect hops (${String(MAX_REDIRECT_HOPS)}).`,
          Date.now() - startMs,
        );
      }
    }

    if (!response) {
      return makeErrorResult(
        tc,
        'ERROR_NETWORK',
        'No HTTP response received.',
        Date.now() - startMs,
      );
    }

    const capture: HttpResponseCapture = {
      status: response.status,
      contentType: response.contentType,
      bodyText: response.bodyText,
      truncated: response.truncated,
      latencyMs: Date.now() - startMs,
    };
    return evaluateResponseAssertions(tc, capture, redact, actorMaterial.secretValues);
  } catch (err) {
    const isTimeout =
      (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) ||
      (err instanceof Error && err.name === 'TimeoutError');
    return makeErrorResult(
      tc,
      isTimeout ? 'ERROR_TIMEOUT' : 'ERROR_NETWORK',
      formatSafeErrorSummary(
        isTimeout
          ? `Request timed out after ${String(policy.safety.timeoutMs)}ms`
          : (err as Error).message,
        redact,
        actorMaterial.secretValues,
      ),
      Date.now() - startMs,
    );
  }
}

export async function executeAuthorizationSuite(
  cases: ResolvedTestCase[],
  secretsMap: Map<string, ResolvedActorMaterial>,
  policy: AuthzPolicyDocument,
  options: { redact?: boolean } = {},
): Promise<ExecutedTestResult[]> {
  const redact = options.redact ?? true;
  const limiter = new RateLimiter(policy.safety.rateLimitRps);
  const results: ExecutedTestResult[] = new Array<ExecutedTestResult>(cases.length);
  let nextIdx = 0;

  const workerCount = Math.min(policy.safety.concurrency, Math.max(1, cases.length));

  async function worker(): Promise<void> {
    while (nextIdx < cases.length) {
      const current = nextIdx;
      nextIdx += 1;
      const tc = cases[current];
      if (!tc) continue;
      const actorMat = secretsMap.get(tc.actorId) ?? {
        headers: {},
        queryParams: {},
        secretValues: [],
      };
      results[current] = await executeSingleTestCase(tc, actorMat, policy, limiter, redact);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results.sort((a, b) => a.caseId.localeCompare(b.caseId));
}
