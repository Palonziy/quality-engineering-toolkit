# Changelog

All notable changes to `api-rate-limit-inspector` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-02

### Added

- Offline execution-report forensics CLI (`rate-inspect`) and TypeScript library API supporting both **Newman JSON** (including Postman CLI `--reporter-json-structure newman`) and **Postman CLI native JSON** reports via Zod schema adapters and auto-detection.
- `rate-inspect analyze`, `rate-inspect explain`, and `rate-inspect compare` subcommands with Terminal, versioned JSON (`schemaVersion: "1.0.0"`), and GitHub-flavored Markdown outputs.
- HTTP status and transport failure classifier cleanly separating `429 Too Many Requests` from plain `403`/`503`, `408`, and response-less `requestError` failures, with optional `suspectedThrottleNon429` correlation and 4-tier confidence tags.
- Case-insensitive rate-limit header parser supporting RFC 9110 `Retry-After` (delta seconds, decimal quirks, HTTP-dates with past/clock-skew checks), IETF Structured `RateLimit` / `RateLimit-Policy`, legacy `RateLimit-*`, `X-RateLimit-*`, provider recognizers (`github`, `openai`, `cloudflare`, `shopify`), custom `.rateinspectrc.json` header/bucket mappings, and `--reporter-json-omitHeaders` detection.
- Safe endpoint & folder attribution reconstructing collection hierarchies (`collection.item`), normalizing UUIDs/numeric/hex path IDs, stripping sensitive query values, and redacting credentials by default.
- Controlled multi-profile pacing comparisons (`compare`) with collection/execution-count/abort comparability guards and CI quality gates (`--max-429-count`, `--max-429-rate`, `--fail-on-429`, `--fail-on-suspected-throttle`) returning deterministic exit codes (`0`–`5`).
