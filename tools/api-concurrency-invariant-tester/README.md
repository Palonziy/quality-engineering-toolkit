# api-concurrency-invariant-tester (`raceguard`)

Declarative CLI and TypeScript library for testing API business correctness under controlled concurrent execution.

## Why RaceGuard?

Load testers measure throughput and latency, while functional API tests run sequentially. Concurrency bugs—inventory overselling, coupon TOCTOU reuse, wallet overdraws, duplicate orders, and broken idempotency—only surface when competing requests overlap inside a narrow server-side window and violate business invariants.

RaceGuard pairs coordinated concurrent request release (`barrier`, `http2-single-packet`, `http1-last-byte`) with declarative `setup` -> `initialState` -> concurrent `operation` -> `reconcile` -> `finalState` -> `invariants` verification across repeated trials.

## Installation

```bash
npm install -g api-concurrency-invariant-tester
# or run without global install
npx api-concurrency-invariant-tester --help
```

Requires Node.js `>=22.12.0`.

## Quick Start

```bash
# 1. Generate a starter policy (or bootstrap from OpenAPI)
raceguard init --out raceguard.yaml
raceguard init --from-openapi openapi.yaml --out raceguard.yaml

# 2. Validate policy schema, env vars, and safety rules (no traffic sent)
raceguard validate raceguard.yaml

# 3. Run against local/staging target (mutations require explicit --allow-writes)
raceguard run --config raceguard.yaml --allow-writes

# 4. Run multiple policies via glob
raceguard suite "policies/**/*.yaml" --allow-writes --format markdown --out raceguard-report.md --overwrite

# 5. Compare against saved baseline report
raceguard compare --baseline baseline.json --current current.json

# 6. Ad-hoc authenticated check without a YAML file
export API_TOKEN="your-staging-token"
raceguard quick http://127.0.0.1:3000/api/orders \
  --method POST \
  --workers 10 \
  --trials 5 \
  --max-success 1 \
  --auth-bearer-env API_TOKEN \
  --body '{"productId":"sku-1","quantity":1}' \
  --allow-writes
```

## Policy Reference

### Complete Example

```yaml
version: 1

target:
  baseUrl: http://127.0.0.1:3000
  environment: local # local | dev | development | test | ci | staging | sandbox

safety:
  allowedHosts: [127.0.0.1]
  allowPrivateNetworkHosts: true
  allowHttpInsecure: true
  followRedirects: never
  maxWorkers: 20
  maxTotalRequests: 250

auth:
  buyerA:
    type: bearer
    tokenEnv: BUYER_A_TOKEN
  buyerB:
    type: bearer
    tokenEnv: BUYER_B_TOKEN

scenario:
  id: inventory-reservation-race
  concurrency:
    workers: 10
    iterationsPerWorker: 1
    releaseMode: barrier # barrier | http2-single-packet | http1-last-byte
    synchronizedStart: true
    trials: 5
    requestTimeoutMs: 5000
    trialTimeoutMs: 30000

  setup:
    - name: reset-fixture
      method: POST
      path: /api/reset
      expectedStatus: [200]

  initialState:
    request:
      method: GET
      path: /api/inventory/sku-1
    expectedStatus: [200]
    assertions:
      - path: $.available
        equals: 1

  operation:
    method: POST
    path: /api/orders
    authPool: [buyerA, buyerB]
    body:
      productId: sku-1
      quantity: 1
      requestId: ${OP_ID}
    expectedSuccessStatuses: [201]
    expectedConflictStatuses: [409]
    idempotency:
      mode: unique-per-operation # none | same-key | unique-per-operation | same-key-different-payload
      headerName: Idempotency-Key
    extract:
      orderId: $.orderId

  reconcile:
    request:
      method: GET
      path: /api/inventory/sku-1
    expectedStatus: [200]
    settleDelayMs: 100
    effectCountPath: $.orderCount

  finalState:
    request:
      method: GET
      path: /api/inventory/sku-1
    expectedStatus: [200]
    poll:
      intervalMs: 50
      timeoutMs: 1000
    assertions: []

  invariants:
    - name: inventory-never-negative
      type: numeric-minimum
      source: finalState
      path: $.available
      minimum: 0
    - name: accepted-orders-within-stock
      type: max-successful-operations
      maximum: 1

qualityGate:
  maxViolationTrials: 0
  maxServerErrors: 0
  failOnPreconditionFailure: true
  failOnUnknownOutcomes: true
  failOnIncompleteTrials: true
```

### Supported Invariant Types (12)

| Type                          | Purpose                                                                         |
| ----------------------------- | ------------------------------------------------------------------------------- |
| `max-successful-operations`   | Cap accepted operations (`<= maximum`)                                          |
| `min-successful-operations`   | Require minimum accepted operations (`>= minimum`)                              |
| `exact-successful-operations` | Require exact accepted count (`== expected`)                                    |
| `numeric-minimum`             | Assert JSONPath numeric field `>= minimum`                                      |
| `numeric-maximum`             | Assert JSONPath numeric field `<= maximum`                                      |
| `numeric-equals`              | Assert JSONPath numeric field `== expected`                                     |
| `balance-conservation`        | Verify `initial + deltaPerAcceptedOperation * accepted == final`                |
| `unique-values`               | Assert uniqueness across `acceptedResponses` or `finalState` arrays/projections |
| `no-duplicate-logical-effect` | Cap persisted side effects via `finalState` path or `reconcile`                 |
| `state-transition`            | Validate `initialState` (`allowedFrom`) and `finalState` (`allowedTo`)          |
| `idempotency-consistency`     | Require identical extracted results for duplicate `Idempotency-Key` calls       |
| `json-assertion`              | Full declarative assertion rule over `initialState` or `finalState`             |

### Auth Profiles & Template Variables

- **Auth types:** `none`, `bearer`, `basic`, `apiKey`, `customHeaders`, `oauth2ClientCredentials` (auto-refresh), `login` (JSON token extract or `Set-Cookie` capture).
- **Per-worker identities & data:** Configure `operation.authPool` and `operation.workerData` to assign distinct users/payloads per worker index.
- **Built-in template variables:** `${TRIAL_UUID}`, `${TRIAL_INDEX}`, `${TIMESTAMP_MS}`, `${ISO_NOW}`, `${WORKER_INDEX}`, `${ITERATION_INDEX}`, `${OP_ID}`, `${IDEMPOTENCY_KEY}`.

## Release Modes & Timing Honesty

- `barrier`: Pre-resolves DNS and pre-warms keep-alive connections before `ReleaseBarrier`, then dispatches concurrent requests simultaneously.
- `http2-single-packet`: Multiplexes streams onto a single HTTP/2 session, stages prefixes, and cork/flushes final `END_STREAM` bytes together.
- `http1-last-byte`: Pre-sends HTTP/1.1 headers and payload minus 1 byte across open sockets, synchronizes at a barrier, and flushes the final byte simultaneously.

RaceGuard records client invocation timestamps (`invokedAtMs`) and reports per-iteration `clientStartSkewMs`. Client-side synchronization reduces local scheduling variance, but network jitter and server queuing mean RaceGuard cannot guarantee exact server arrival simultaneity.

## Safety Guards

- **No production targets:** `target.environment` allows only `local`, `dev`, `development`, `test`, `ci`, `staging`, `sandbox`, and hostnames matching production patterns are rejected.
- **Host allowlisting & SSRF protection:** `safety.allowedHosts` is required, DNS resolution is pinned pre-connect, and cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, and NAT64/mapped equivalents) are blocked.
- **Explicit write authorization:** Mutating concurrent operations require `--allow-writes` (unless `operation.readOnly: true`).
- **Zero `eval()`:** All JSONPath selectors and invariants use a safe, bounded parser.
- **Secret redaction:** Auth tokens, JWTs, API keys, and sensitive headers are masked in reports, terminal output, and GitHub annotations.

## Exit Codes

| Code | Meaning                                                                                            |
| ---- | -------------------------------------------------------------------------------------------------- |
| `0`  | Success (all quality gate checks passed)                                                           |
| `1`  | Unexpected internal error                                                                          |
| `2`  | Quality gate failed (invariant violation, server error threshold, or precondition/unknown failure) |
| `3`  | Invalid CLI arguments or flags                                                                     |
| `4`  | Invalid input file, policy schema, or safety violation                                             |
| `5`  | Output path or write failure                                                                       |

## License

MIT
