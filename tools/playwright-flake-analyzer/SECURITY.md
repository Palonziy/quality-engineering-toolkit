# Security Policy

## Local-First Privacy Model

`playwright-flake-analyzer` runs 100% locally against files on your machine or CI runner:

- It makes **zero** outbound network requests.
- It collects **zero** telemetry or usage analytics.
- It omits `stdout`, `stderr`, file attachments, and full stack traces from generated analysis reports.

## Conservative Error Redaction

Playwright error messages can sometimes contain URLs with tokens or authorization headers. By default (disable with `--no-redact`), `playwright-flake-analyzer` strips ANSI/control escape sequences and applies conservative pattern-based redaction for:

- `Bearer`, `Basic`, and `Token` authorization values
- Embedded URL userinfo across protocols (`https://user:pass@host`, `postgres://user:pass@host`, `redis://`, `wss://`, etc.)
- Sensitive query parameters (`token`, `access_token`, `id_token`, `refresh_token`, `api_key`, `secret`, `password`, `signature`, `x-amz-signature`, `sas`, `code`, etc.)
- JSON/quoted/unquoted key-value secret strings, raw JWTs (`eyJ...`), and known token prefixes (`ghp_`, `github_pat_`, `xoxb-`, `sk_live_`, `AKIA...`)

**Important limitation:** Pattern-based redaction is best-effort and cannot guarantee detection of every secret format. Always review reports before sharing them publicly or uploading them as public CI artifacts.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability (for example, ReDoS on crafted reports, path handling bugs, or unsafe terminal rendering), please report it privately to the repository maintainers via GitHub Security Advisories instead of opening a public issue.
