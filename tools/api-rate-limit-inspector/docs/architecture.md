# Architecture — API Rate Limit Inspector

## Processing Pipeline

`api-rate-limit-inspector` enforces a strict local-first, adapter-decoupled pipeline:

```text
Newman / Postman CLI JSON -> Adapters (Zod Strip) -> Classifier & Header Parser -> Incidents & Metrics -> Confidence & Recommendations -> Reporters
```

## Module Responsibilities

- `src/input/`: Size-guarded file and `stdin` JSON readers (`file-reader.ts`) and atomic file writers (`file-writer.ts`) preventing input/comparison self-overwrites, dangling symlinks, and accidental overwrites without `--overwrite`.
- `src/adapter/`: Auto-detection (`detect.ts`), Newman JSON schema/adapter (`newman-schema.ts`, `newman-adapter.ts`), Postman CLI native JSON schema/adapter (`postman-cli-schema.ts`, `postman-cli-adapter.ts`), and shared safe URL/header/collection-folder normalizers (`normalize-helpers.ts`). Body buffers (`response.stream`) and `environment`/`globals` secrets are stripped at schema validation time.
- `src/analyzer/`:
  - `header-parser.ts`: Parses RFC `Retry-After`, IETF `RateLimit`/`RateLimit-Policy`, `X-RateLimit-*`, vendor profiles (`github`, `openai`, `cloudflare`, `shopify`), custom header mappings, and header conflicts.
  - `endpoint-normalizer.ts`: Resolves custom configured rate-limit bucket rules (`rateLimitScopes`).
  - `classifier.ts`: Separates `rate_limited_429` from unrelated `403`/`503` and transport errors (`requestError`) with calibrated `DiagnosticConfidence` levels.
  - `incidents.ts` & `metrics.ts`: Pinpoints the first trigger, contiguous 429 incident streaks, host/endpoint/folder/iteration breakdowns, latency distributions, and `Retry-After` distributions.
  - `recommendations.ts` & `compare.ts`: Produces evidence-grounded next steps (`evidence_based`, `empirical`, `insufficient_evidence`) and multi-run pacing profile comparisons with comparability parity guards.
  - `quality-gate.ts`: Evaluates CI failure thresholds cleanly.
- `src/reporters/` & `src/cli/`: Terminal, JSON (`1.0.0`), and Markdown formatters paired with Commander CLI subcommands (`analyze`, `explain`, `compare`), config loading (`.rateinspectrc.json`), and exit codes (`0`–`5`).
