# API Rate Limit Inspector (`rate-inspect`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Post-run forensics for HTTP 429 rate limiting across Postman CLI, Newman, Bruno CLI, and HAR HTTP captures—identify offending endpoints, inspect `Retry-After` and quota headers, generate HTML/Markdown/JSON reports, and enforce CI quality gates offline.**

`api-rate-limit-inspector` (`rate-inspect`) is a local-first CLI tool, GitHub Composite Action, and TypeScript library built specifically for traffic & collection-run diagnostics—**not** an active HTTP load generator. It analyzes report artifacts you export offline, makes zero outbound network requests during analysis, and separates confirmed observations from missing telemetry.

---

## Why This Exists

Large API test collections (hundreds of requests across multiple folders, environments, iterations, and downstream API hosts) often pass cleanly at first and then break mid-run with `HTTP 429 Too Many Requests`. Common diagnostic blind spots include:

- Not knowing which folder, iteration, host, or normalized endpoint started triggering `429`s.
- Overlooking server-sent `Retry-After`, IETF `RateLimit`, or `X-RateLimit-*` hints inside JSON dumps.
- Conflating plain `403`/`503` errors or connection timeouts with rate limiting.
- Adding an uncalibrated global `--delay-request 1000` that slows every CI job without comparing actual 429 reduction vs. duration cost.
- Lacking explicit warnings when `--reporter-json-omitHeaders` or missing per-request timestamps hide key evidence.

## Key Capabilities

- **Multi-Format Adapters (`auto` detected):** Supports **Newman JSON** (`newman -r json`), **Postman CLI** (`postman collection run -r json` and `--reporter-json-structure newman`), **Bruno CLI** (`bru run --reporter-json`), and **HAR 1.2** (`.har` exports from Chrome DevTools, Playwright `recordHar`, Insomnia, or proxies).
- **Honest Classification & Confidence:** Separates `rate_limited_429` (`confirmed_observation`) from plain `403 Forbidden`, `503 Service Unavailable`, `408`, and response-less transport errors; surfaces throttle-annotated `403`/`503` separately as `suspectedThrottleCount`.
- **RFC & Vendor Header Forensics:** Case-insensitive parsing of RFC 9110 `Retry-After` (delta seconds, decimal quirks, HTTP-dates with response `Date` clock-skew alignment), IETF `RateLimit` / `RateLimit-Policy`, `X-RateLimit-*`, built-in recognizers for **GitHub**, **OpenAI** (requests & tokens), **Cloudflare**, **Shopify**, custom header rules (`limit`, `remaining`, `reset`, `policy`, `retry_after`), and aggregated `quotaTelemetry` summaries.
- **Terminal, JSON, Markdown, HTML & GitHub Action:** Generates versioned JSON, PR-friendly Markdown tables, self-contained offline interactive HTML dashboards (`--format html` with burst timelines), and GitHub Actions workflow annotations / sticky PR comments via [action.yml](action.yml).
- **Endpoint & Folder Attribution:** Reconstructs nested `collection.item` folders, normalizes dynamic UUID/numeric/hex path IDs, retains only safe query parameter names, and supports custom `scopeRules` buckets.
- **Controlled Pacing Comparisons (`compare`):** Evaluates 2+ execution profiles across `--delay-request` settings with comparability checks (abort/early-exit parity, collection mismatches, duplicate-delay variance).
- **Privacy & Safety by Default:** Strips `response.stream` body buffers, `request.body`, `environment.values`, and `globals` on ingestion; redacts sensitive headers/URLs/JWTs/tokens; strips ANSI control characters; and blocks accidental input self-overwrites.

## Requirements

- **Node.js:** `>= 22.12.0` (tested on Node `24.14.0`; targets Maintenance & Active LTS `22.x`, `24.x`, `26.x`)
- **Input Artifacts:** JSON reports exported by **Newman**, **Postman CLI**, **Bruno CLI**, or standard **HAR 1.2** (`.har`) archives

## Installation

### From Source (GitHub)

```bash
git clone https://github.com/Palonziy/api-rate-limit-inspector.git
cd api-rate-limit-inspector
npm ci
npm run build
```

Run directly with Node or link locally:

```bash
node dist/cli/bin.js analyze ./newman-report.json

# Or link rate-inspect globally
npm link
rate-inspect --help
```

## Exporting Compatible Reports

**Using Postman CLI:**

```bash
postman collection run collection.json \
  -r cli,json \
  --reporter-json-export ./reports/report.json
```

_(Note: Avoid `--reporter-json-omitHeaders` if you want `Retry-After` and `RateLimit-*` header inspection. `postman` also supports `--reporter-json-structure newman`.)_

**Using Bruno CLI:**

```bash
bru run --reporter-json ./reports/bruno-results.json
rate-inspect analyze ./reports/bruno-results.json
```

**Using HAR Captures (Chrome DevTools / Playwright / Insomnia):**

```bash
rate-inspect analyze ./captures/session.har --format html --output rate-report.html
```

## CLI Usage

```text
rate-inspect --help
rate-inspect --version
rate-inspect analyze <report-path|-> [options]     # Default command
rate-inspect explain <report-path|-> [options]     # Concise diagnostic narrative
rate-inspect compare <report-paths...> [options]   # Multi-run pacing comparison
```

### Quick Examples

Analyze a report in the terminal (`-` reads from `stdin`):

```bash
rate-inspect analyze ./reports/newman-report.json
```

Generate versioned JSON (`schemaVersion: "1.0.0"`), Markdown for CI pull request summaries, or a self-contained HTML dashboard:

```bash
rate-inspect analyze ./reports/newman-report.json --format json --output diagnostics.json
rate-inspect analyze ./reports/newman-report.json --format markdown --output rate-limit-report.md
rate-inspect analyze ./reports/newman-report.json --format html --output rate-limit-report.html
```

## GitHub Actions Integration (`action.yml`)

```yaml
- name: Analyze API Rate Limits
  uses: Palonziy/api-rate-limit-inspector@v0.1.0
  with:
    report-path: ./reports/newman-report.json
    max-429-count: 0
    fail-on-suspected-throttle: true
    html-output: ./rate-limit-report.html
    post-summary: true
    emit-annotations: true
```

Print a concise diagnostic explanation:

```bash
rate-inspect explain ./reports/newman-report.json
```

Compare pacing experiments cleanly:

```bash
rate-inspect compare ./reports/delay-0.json ./reports/delay-250.json ./reports/delay-500.json \
  --profile 0:delay=0,label=baseline \
  --profile 1:delay=250,label=250ms \
  --profile 2:delay=500,label=500ms \
  --format markdown
```

Enforce a CI quality gate (exits `2` on breach while still emitting the report):

```bash
rate-inspect analyze ./reports/newman-report.json --max-429-count 0 --fail-on-suspected-throttle
```

### Options Reference

| Flag                           | Default       | Description                                                                          |
| ------------------------------ | ------------- | ------------------------------------------------------------------------------------ |
| `-c, --config <path>`          | _auto_        | Load `.rateinspectrc.json` or `rate-inspect.config.json`                             |
| `--adapter <type>`             | `auto`        | Force or auto-detect `auto`, `newman`, `postman-cli`, `har`, or `bruno`              |
| `--provider <profile>`         | `auto`        | Provider header rules: `auto`, `github`, `openai`, `cloudflare`, `shopify`, `custom` |
| `-f, --format <format>`        | `terminal`    | Output format (`terminal`, `json`, `markdown`, `html`)                               |
| `-o, --output <path>`          | `stdout`      | Write formatted report to file                                                       |
| `--overwrite`                  | `false`       | Allow replacing an existing `--output` file (never overwrites input files)           |
| `--max-429-count <n>`          | _unset_       | Quality gate: fail (`exit 2`) if HTTP 429 count exceeds `n`                          |
| `--max-429-rate <pct>`         | _unset_       | Quality gate: fail (`exit 2`) if HTTP 429 % of HTTP responses exceeds limit          |
| `--fail-on-429`                | `false`       | Shortcut for `--max-429-count 0`                                                     |
| `--fail-on-suspected-throttle` | `false`       | Fail (`exit 2`) if 403/503 responses carry explicit throttle headers                 |
| `--max-display <n>`            | `50`          | Max table rows in terminal/markdown output (`0` = unlimited)                         |
| `--max-input-mb <mb>`          | `100`         | Maximum allowed report file size in MB (`0.001`–`512`)                               |
| `--profile <spec>`             | `[]`          | For `compare`: `<indexOrFile>:delay=<ms>,label=<name>,env=<env>,concurrency=<n>`     |
| `--profiles-file <path>`       | _unset_       | For `compare`: JSON manifest array `{ report, label?, delayRequestMs?, ... }`        |
| `--strict-compare`             | `false`       | Fail (`exit 3`) if compared reports ran different collections                        |
| `--no-redact`                  | `redact=true` | Disable conservative redaction of sensitive headers/tokens                           |
| `--no-color`                   | auto          | Disable ANSI color sequences (honors `NO_COLOR`)                                     |
| `-q, --quiet`                  | `false`       | Suppress header/footer banners                                                       |

## Configuration File Example (`.rateinspectrc.json`)

```json
{
  "format": "markdown",
  "provider": "auto",
  "max429Count": 0,
  "scopeRules": [
    {
      "name": "partner-export-quota",
      "hostPattern": "partner\\.example\\.test$",
      "method": "POST",
      "pathPattern": "/export$",
      "bucketName": "partner-exports",
      "identityLabel": "ci-worker"
    }
  ],
  "customHeaderRules": [
    {
      "header": "X-Custom-Reset-Ms",
      "role": "reset",
      "resetUnit": "ms"
    }
  ]
}
```

## Exit Codes

| Code | Meaning                                                                                                     |
| ---- | ----------------------------------------------------------------------------------------------------------- |
| `0`  | Success (and configured quality gates passed)                                                               |
| `1`  | Unexpected internal error                                                                                   |
| `2`  | Configured CI quality gate failed                                                                           |
| `3`  | Invalid CLI usage, config schema error, or strict comparison mismatch                                       |
| `4`  | Input file error (missing, empty, oversized, malformed JSON, unsupported format)                            |
| `5`  | Output write error (matches input file, exists without `--overwrite`, dangling symlink, invalid parent dir) |

## Privacy, Security & Limitations

- **Zero network traffic:** Never sends active API requests or telemetry.
- **Best-effort redaction:** Sensitive headers and common secret patterns are redacted by default, but users must still verify reports before publishing to public CI logs or PR comments. See [SECURITY.md](SECURITY.md).
- **Timing & header limits in source reports:** Standard Newman JSON exports run boundary timestamps (`started`, `completed`) and per-request `responseTime`—not per-request start timestamps (`timingPrecision: "run_bounded_only"`). Accordingly, `rate-inspect` never invents inter-request client gaps or exact magic `--delay-request` values when telemetry is absent.

## Development & Testing

```bash
npm ci
npm run verify
npm run test:coverage
```

See [docs/architecture.md](docs/architecture.md) for module responsibilities and adapter extension points.

## License

[MIT](LICENSE)
