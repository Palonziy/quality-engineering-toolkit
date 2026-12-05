# Architecture

## Execution Pipeline

1. **Policy Load & Validation (`src/config/`)**: Parses YAML/JSON, resolves `extends` and `defaults` inheritance, validates with Zod (`policy-schema.ts`), and enforces safety pre-flight checks (`safety-guards.ts`).
2. **Auth Material Resolution (`src/auth/auth-provider.ts`)**: Resolves environment-backed credentials (`bearer`, `basic`, `apiKey`, `customHeaders`, `oauth2ClientCredentials`, `login`) and tracks secret values for redaction.
3. **Trial Execution (`src/scheduler/trial-runner.ts`)**:
   - `setup`: Optional sequential preparation requests (e.g., reset test fixture, extract dynamic IDs).
   - `initialState`: Optional precondition check; fails fast as `precondition_failed` if expectations do not hold.
   - Concurrent `operation` batch: Dispatches `workers` concurrent requests per iteration via `barrier`, `http2-single-packet`, or `http1-last-byte` with DNS pinning and request budget enforcement.
   - `reconcile`: Optional state query when any operation returns `TIMEOUT`, `TRANSPORT_ERROR`, or `MALFORMED_RESPONSE` to distinguish applied vs not-applied side effects.
   - `finalState`: Optional post-execution state snapshot and assertions.
   - `invariants`: Evaluates all 12 declarative invariant rules (`src/verifier/invariant-engine.ts`).
   - `cleanup`: Optional teardown request.
4. **Aggregation & Quality Gate (`src/metrics/stats-aggregator.ts`)**: Summarizes operation classifications, trial verdicts, start skew, latency distributions (omitting `p90`/`p95` when sample counts are `<10`/`<20`), and evaluates `qualityGate`.
5. **Reporting (`src/reporters/`)**: Renders Terminal, JSON, Markdown, HTML, and GitHub Actions annotations.
