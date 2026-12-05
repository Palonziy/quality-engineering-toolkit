# api-concurrency-invariant-tester (`raceguard`)

Declarative CLI and TypeScript library for testing API business correctness under controlled concurrent execution.

## Why RaceGuard?

Load testers measure throughput and latency, while functional API tests run sequentially. Concurrency bugs—inventory overselling, coupon TOCTOU reuse, wallet overdraws, duplicate orders, and broken idempotency—only surface when competing requests overlap inside a narrow server-side window and violate business invariants.

RaceGuard pairs coordinated concurrent request release (`barrier`, `http2-single-packet`, `http1-last-byte`) with declarative `setup` -> `initialState` -> concurrent `operation` -> `reconcile` -> `finalState` -> `invariants` verification across repeated trials.

## Installation

```bash
npm install -g api-concurrency-invariant-tester
# or run locally
npx raceguard --help
```

Requires Node.js `>=22.12.0`.

## Quick Start

```bash
# 1. Generate a starter policy (or bootstrap from OpenAPI)
raceguard init --out raceguard.yaml
raceguard init --from-openapi openapi.yaml --out raceguard.yaml

# 2. Validate policy and safety rules (no traffic sent)
raceguard validate raceguard.yaml

# 3. Run against local/staging target (writes require explicit --allow-writes)
raceguard run --config raceguard.yaml --allow-writes

# 4. Ad-hoc check without writing a YAML file
raceguard quick http://127.0.0.1:3000/api/orders \
  --method POST \
  --workers 10 \
  --trials 5 \
  --max-success 1 \
  --body '{"productId":"sku-1","quantity":1}' \
  --allow-writes
```

## Release Modes & Timing Honesty

- `barrier`: Coordinates client workers in-process with `ReleaseBarrier` before `dispatchPinnedHttpRequest`.
- `http2-single-packet`: Multiplexes all worker streams onto one HTTP/2 session and flushes them in a tight synchronous loop.
- `http1-last-byte`: Pre-sends HTTP/1.1 headers and payload minus 1 byte across open sockets, synchronizes at a barrier, and flushes the final byte simultaneously.

RaceGuard records actual client invocation timestamps (`invokedAtMs`) and reports `clientStartSkewMs`. Client-side synchronization reduces local scheduling skew, but network jitter and server-side queuing mean RaceGuard cannot guarantee exact server-side arrival simultaneity.

## Safety Guards

- **No production targets:** `target.environment` only accepts `local`, `dev`, `development`, `test`, `ci`, `staging`, `sandbox`.
- **Host allowlisting & SSRF protection:** `safety.allowedHosts` is required, DNS resolution is pinned pre-connect, and cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) are unconditionally blocked.
- **Explicit write authorization:** Mutating concurrent operations require `--allow-writes` (unless `operation.readOnly: true`).
- **Zero `eval()`:** All JSONPath selectors and invariants use a safe, bounded parser.
- **Secret redaction:** Auth tokens, API keys, and sensitive headers are masked in reports and error output.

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
