# API Consistency Probe (`consistency-probe`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Local-first CLI, TypeScript library, and GitHub Composite Action for verifying API read-after-write consistency, measuring multi-surface convergence latencies (`min`, `P50`, `P90`, `P95`, `P99`), detecting monotonicity/stale-version regressions, and enforcing freshness SLOs across releases.**

---

## Why This Exists

Distributed applications routinely decouple writes from read projections using database read replicas, Redis caches, search indexes (Elasticsearch/OpenSearch), message queues, and `202 Accepted` async jobs:

- A `POST /orders` succeeds (`201 Created`), while `GET /orders/{id}`, `GET /orders`, and `GET /orders/search` converge at completely different latencies (`100ms` vs `600ms` vs `2,400ms`).
- Teams paper over replication lag with blind `sleep(2000)` calls that either fail under CI load or waste build minutes.
- Stale caches or out-of-sync replicas occasionally serve an older version (`v1`) after `v2` was already visible (**non-monotonic read regression**).
- Release-over-release search indexing slowdowns go unnoticed until production SLOs burn.

`consistency-probe` turns consistency expectations into deterministic, repeatable regression gates.

## Core Capabilities

- **Independent Multi-Surface Probing:** Triggers one controlled write and simultaneously monitors `detail`, `list`, `search`, `read-model`, and `async job` (`dependsOn`) read surfaces without blurring latencies into one misleading average.
- **Two-Tier Deadline Semantics:** Separates **`maxStalenessMs`** (your freshness SLO) from **`overallTimeoutMs`** (measurement cutoff), capturing exact convergence times even when an endpoint breaches its SLO.
- **Monotonic Clock & Budget Capping:** Measures latency strictly using `process.hrtime.bigint()` (immune to NTP wall-clock jumps) and caps every HTTP request signal via `AbortSignal.any` so requests never overrun remaining deadline budget.
- **Explicit Response Classification:** Distinguishes configured transient states (`transientStatuses: [404]` for async creation, stale `200`, or conditional `304 Not Modified` with `useConditionalEtag: true`) from terminal failures (`401`, `403`, `5xx`, `429`, `soft-200 HTML`, or `terminalConditions`).
- **Cache & Conditional Telemetry:** Tracks `X-Cache`, `CF-Cache-Status`, `Age`, `304 Not Modified`, and distinct `ETag` transitions so teams see when CDN/replica caching caused staleness.
- **Pre-Seed `setup`, `extends`/`defaults`, GraphQL (`readOnly`), & Multi-Scenario Suites:** Chains pre-test setup requests (`setup` -> `write` -> `probes` -> `cleanup`), inherits shared base configs via `extends` + `defaults`, supports `POST` read-only queries (`body` + `readOnly: true`), and aggregates globbed suites via `consistency-probe suite`.
- **Zero-Boilerplate Onboarding:** Run 1-line ad-hoc checks with `consistency-probe quick` without writing YAML, or auto-generate configs from OpenAPI 3.x specs via `consistency-probe init --from-openapi`.
- **Monotonicity & Stability Regression Detection:** Tracks `integer`, `isoTimestamp`, and `semver` ordering plus optional `stabilityWindowChecks` to catch `v2 -> v1` or delete-resurrection flip-flops.
- **Statistically Disciplined Metrics & Release Comparison:** Computes NIST R-7 quantiles (`P50`, `P90`, `P95`, `P99` gated on sufficient converged samples `n >= 10/20/100`), never contaminates latency stats with timeout caps, and diffs `baseline.json` vs `current.json` via `consistency-probe compare`.
- **Safe-by-Default Execution:** Writes disabled by default (`scenario.write.enabled: true` + `--allow-writes`), zero automatic write retries, `safety.allowedHosts`, no-production checks, IPv4/IPv6 SSRF blocking + DNS IP pinning, TLS custom CA/mTLS, and secret redaction.

## Requirements

- **Node.js:** `>= 22.12.0` (`22.x`, `24.x`, `26.x` LTS)

## Installation (From Source)

```bash
git clone https://github.com/Palonziy/api-consistency-probe.git
cd api-consistency-probe
npm ci
npm run build
```

## Example Scenario (`consistency.yaml`)

```yaml
version: 1

target:
  baseUrl: ${API_BASE_URL}
  environment: staging

safety:
  allowedHosts:
    - staging-api.internal.example
  followRedirects: never
  maxTotalRequests: 5000

auth:
  default:
    type: bearer
    tokenEnv: API_TOKEN

scenario:
  id: order-read-consistency
  samples: 20

  write:
    enabled: true # Also pass --allow-writes at runtime
    method: POST
    path: /api/orders
    body:
      clientOrderId: ord-${SAMPLE_UUID}
      status: CREATED
    expectedStatus: [201, 202]
    extract:
      orderId: $.id
      writeVersion: $.version

  probes:
    - name: order-detail
      method: GET
      path: /api/orders/${orderId}
      consistency:
        maxStalenessMs: 500
        pollIntervalMs: 50
        requestTimeoutMs: 400
        overallTimeoutMs: 1500
        transientStatuses: [404]
        stabilityWindowChecks: 2
      assertions:
        - path: $.status
          equals: CREATED
        - path: $.version
          monotonicIncrease: integer

    - name: order-search
      method: GET
      path: /api/orders/search?q=${orderId}
      consistency:
        maxStalenessMs: 2500
        pollIntervalMs: 150
        requestTimeoutMs: 800
        overallTimeoutMs: 3500
      assertions:
        - path: $.items
          containsItem:
            fields:
              id: ${orderId}

qualityGate:
  maxTimeoutRatePercent: 2
  failOnWriteErrors: true
  failOnMonotonicityRegression: true
```

## CLI Commands

```bash
# Zero-YAML 1-line consistency probe
consistency-probe quick POST https://staging-api.example/orders \
  --body '{"status":"CREATED"}' \
  --extract orderId=$.id \
  --read detail=/orders/${orderId}@expect:$.status=CREATED@slo:500@timeout:2000 \
  --samples 20 --allow-writes

# Generate starter YAML (from scratch or OpenAPI 3.x spec)
consistency-probe init --output consistency.yaml
consistency-probe init --from-openapi openapi.yaml --output consistency.yaml

# Validate, run single scenario, execute multi-file suite, and compare releases
consistency-probe validate consistency.yaml
consistency-probe run consistency.yaml --allow-writes --format html --output report.html
consistency-probe suite "scenarios/*.yaml" --allow-writes --format markdown --output suite.md
consistency-probe compare baseline.json current.json --max-p95-delta-ms 250 --format markdown
```

### Exit Codes

| Code | Meaning                                                                                                            |
| ---- | ------------------------------------------------------------------------------------------------------------------ |
| `0`  | Success (`validate` passed, `run` or `compare` passed quality gates)                                               |
| `1`  | Unexpected internal error                                                                                          |
| `2`  | Quality gate failure (timeout rate, SLO breach, P95 delta regression, write failure, or monotonicity regression)   |
| `3`  | CLI usage error, missing env var, or safety guardrail refusal (`allowedHosts`, production block, write gate, SSRF) |
| `4`  | Missing, malformed, empty, oversized, or schema-invalid config/report file                                         |
| `5`  | Output write error (input self-overwrite protection, existing output without `--overwrite`, dangling symlink)      |

## Documentation

- [Architecture & Metric Design](docs/architecture.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

## License

[MIT](LICENSE)
