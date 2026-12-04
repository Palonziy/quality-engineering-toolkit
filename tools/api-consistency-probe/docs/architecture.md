# Architecture — API Consistency Probe

## Execution Pipeline

```text
consistency.yaml ──► policy-loader (Zod + env check + no-prod + budget estimate)
                           │
                           ▼
                     auth-provider (env vars / OAuth2 client_credentials / login)
                           │
                           ▼
                     sample-executor (samples 1..N with ${SAMPLE_UUID})
                       ├─► write-executor (single non-retried write -> extract ID/ETag/version)
                       ├─► probe-poller (DAG batches -> deadline AbortSignal.any -> classifier -> monotonicity)
                       └─► cleanup hook (explicit opt-in)
                           │
                           ▼
                     stats-aggregator (NIST R-7 percentiles excluding timeouts)
                           │
                           ▼
                     Terminal | JSON (v1.0.0) | Markdown | HTML Timeline | compare | GitHub Action
```

## Core Design Invariants

1. **Monotonic Clock Only:** All elapsed convergence measurements and remaining deadline calculations use `process.hrtime.bigint()`. System wall-clock (`Date.now()`) never enters latency math.
2. **Zero Automatic Write Retries:** Mutating write triggers execute strictly once per sample, preventing duplicate writes from poisoning lag baselines.
3. **Budget-Bounded Network Calls:** Every read attempt receives `AbortSignal.any([userAbortSignal, AbortSignal.timeout(Math.min(requestTimeoutMs, remainingMs))])` so socket waits cannot overrun `overallTimeoutMs`.
4. **Honest Statistics:** Non-converged timeouts and terminal errors are strictly excluded from latency quantile arrays $L$ and reported separately via `timeoutRatePercent`; `P90`, `P95`, and `P99` require at least `10`, `20`, and `100` converged samples respectively unless `--force-percentiles` is passed explicitly.
5. **Defense-in-Depth SSRF & Secret Redaction:** Hostnames are matched against `safety.allowedHosts`, IPv4/IPv6 metadata/private IPs are blocked pre-connect, DNS resolutions are socket-pinned via custom lookup, and tokens/secrets are masked before emitting stale payload snippets.
