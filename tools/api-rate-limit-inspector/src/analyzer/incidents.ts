import type {
  AnalyzedExecution,
  RateLimitIncidentCluster,
  RateLimitTriggerInfo,
} from '../domain/types.js';

export function extractFirstRateLimitTrigger(
  executions: AnalyzedExecution[],
): RateLimitTriggerInfo | null {
  const first = executions.find((e) => e.outcomeClass === 'rate_limited_429');
  if (!first) {
    return null;
  }
  return {
    executionIndex: first.executionIndex,
    iteration: first.iteration,
    itemId: first.itemId,
    requestName: first.requestName,
    folderLabel: first.folderLabel,
    host: first.host,
    endpointKey: first.endpointKey,
    requestsBeforeTrigger: first.executionIndex,
    retryAfterWaitSeconds: first.retryAfter.valid ? first.retryAfter.waitSeconds : null,
  };
}

/**
 * Groups consecutive HTTP 429 occurrences into contiguous throttling incident clusters.
 */
export function buildIncidentClusters(executions: AnalyzedExecution[]): RateLimitIncidentCluster[] {
  const clusters: RateLimitIncidentCluster[] = [];
  let current: AnalyzedExecution[] = [];

  function flush(): void {
    if (current.length === 0) {
      return;
    }
    const first = current[0] as AnalyzedExecution;
    const last = current[current.length - 1] as AnalyzedExecution;
    let minIter = Infinity;
    let maxIter = -Infinity;
    const hostSet = new Set<string>();
    const endpointSet = new Set<string>();
    const waitSet = new Set<number>();

    for (const e of current) {
      const displayIter = e.iteration + 1;
      if (displayIter < minIter) minIter = displayIter;
      if (displayIter > maxIter) maxIter = displayIter;
      hostSet.add(e.host);
      endpointSet.add(e.endpointKey);
      if (e.retryAfter.valid && e.retryAfter.waitSeconds !== null) {
        waitSet.add(e.retryAfter.waitSeconds);
      }
    }

    const hosts = Array.from(hostSet).sort();
    const endpoints = Array.from(endpointSet).sort();
    const waits = Array.from(waitSet).sort((a, b) => a - b);

    clusters.push({
      incidentNumber: clusters.length + 1,
      startIndex: first.executionIndex,
      endIndex: last.executionIndex,
      streakLength: current.length,
      iterationRange:
        minIter === maxIter ? String(minIter) : `${String(minIter)}–${String(maxIter)}`,
      hosts,
      endpoints,
      validRetryAfterSeconds: waits,
    });
    current = [];
  }

  for (const exec of executions) {
    if (exec.outcomeClass === 'rate_limited_429') {
      current.push(exec);
    } else {
      flush();
    }
  }
  flush();

  return clusters;
}
