# Test Artifact Privacy Guard (`artifact-guard`)

Offline-first, format-aware privacy and secret scanner for software testing artifacts, written in Rust.

## Why `artifact-guard`?

Automated test suites produce rich diagnostic evidence—Playwright `.zip` traces, HAR 1.2 network captures, Newman/Postman JSON reports, Allure results, JUnit XML suites, and application logs. These artifacts frequently capture active bearer tokens, JWTs, session cookies, database URLs, and personal data before failing in CI and getting uploaded as build artifacts.

`artifact-guard` understands the internal structure of QA artifacts so it can:

- Pinpoint **where** sensitive data was captured (e.g., `HAR entry #2 (request.headers)`, `trace.network entry #4 (response.body)`, `JUnit Suite::Test (failure)`).
- Inspect Playwright trace `.zip` archives safely with strict decompression, ratio, entry-count, and Zip Slip guards.
- Produce **safe, sanitized copies** in a separate output directory (`sanitize`) while preserving JSON, XML, and trace ZIP validity and emitting a `redaction-manifest.json` without ever storing raw secret values.
- Clearly report **coverage limitations** (binary screenshots, video, PDFs, skipped or errored files) instead of silently marking unscanned media as safe.
- Enforce deterministic **CI quality gates** with machine-readable JSON, Markdown, SARIF 2.1.0, HTML, and terminal reports.

## Security & Offline Guarantee

- **100% offline execution:** Zero network dependencies, zero telemetry, zero external credential verification.
- **No unsafe Rust:** `#![forbid(unsafe_code)]` across workspace crates.
- **Non-destructive by default:** `scan` is read-only; `sanitize` refuses to overwrite existing non-empty directories without `--overwrite` and refuses overlapping input/output paths.
- **Zero raw secrets in reports:** Reports and manifests only include masked previews and deterministic fingerprints.

## Installation

### Prebuilt Binaries (No Rust Toolchain Required)

Download the latest archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Palonziy/test-artifact-privacy-guard/releases):

**Linux (`x86_64`):**
```bash
curl -fsSL https://github.com/Palonziy/test-artifact-privacy-guard/releases/latest/download/artifact-guard-linux-x86_64.tar.gz -o artifact-guard.tar.gz
tar -xzf artifact-guard.tar.gz artifact-guard
chmod +x artifact-guard
./artifact-guard --version
```

**macOS (`arm64`):**
```bash
curl -fsSL https://github.com/Palonziy/test-artifact-privacy-guard/releases/latest/download/artifact-guard-macos-aarch64.tar.gz -o artifact-guard.tar.gz
tar -xzf artifact-guard.tar.gz artifact-guard
chmod +x artifact-guard
./artifact-guard --version
```

**Windows (`x86_64` PowerShell):**
```powershell
Invoke-WebRequest -Uri https://github.com/Palonziy/test-artifact-privacy-guard/releases/latest/download/artifact-guard-windows-x86_64.zip -OutFile artifact-guard.zip
Expand-Archive -Path artifact-guard.zip -DestinationPath .\artifact-guard-bin -Force
.\artifact-guard-bin\artifact-guard.exe --version
```

### GitHub Actions

```yaml
- name: Guard test artifacts before upload
  uses: Palonziy/test-artifact-privacy-guard@v0.1.0
  with:
    paths: ./test-results
    format: sarif
    fail-on: critical,high
    sanitize-output: ./safe-artifacts
```

### Build from Source (Rust 1.88+)

```bash
cargo install --git https://github.com/Palonziy/test-artifact-privacy-guard
# or locally:
cargo build --release
```

## Quick Start

```bash
# Scan a test-results directory
artifact-guard scan ./test-results/

# Emit SARIF 2.1.0 or Markdown for CI
artifact-guard scan ./test-results/ --format markdown --out privacy-report.md
artifact-guard scan ./test-results/ --format sarif --out privacy-report.sarif

# Generate sanitized copies in a separate directory
artifact-guard sanitize ./test-results/ --output ./safe-artifacts/

# Initialize and validate a custom policy
artifact-guard policy init --out privacy-policy.yaml
artifact-guard policy validate privacy-policy.yaml

# List built-in detector rules
artifact-guard rules list
```

## Supported Formats

| Format | Detection | Sanitization Support |
| --- | --- | --- |
| Playwright Trace (`.zip`) | `*.trace` / `*.network` NDJSON + `resources/*` | Rewrites NDJSON & text/JSON resources into a valid `.zip` |
| HAR 1.2 (`.har`, `.json`) | Request/response headers, cookies, query string, POST data, base64 bodies | AST-aware JSON redaction + base64 body re-encoding |
| Newman / Postman (`.json`) | `run.executions[]` including `Buffer` streams | AST-aware JSON redaction + `Buffer` byte-array re-encoding |
| Allure Results (`*-result.json`, `*-container.json`) | Steps, parameters, statusDetails, attachment references | AST-aware JSON redaction |
| JUnit XML (`.xml`) | Attributes, `<failure>`, `<error>`, `<system-out>`, `<system-err>` | Streaming XML event rewriter (XXE-safe) |
| Generic Text / Logs (`.log`, `.txt`, etc.) | Line-by-line & multiline PEM private keys | Span-based redaction |
| Binary / Media (`.png`, `.mp4`, `.pdf`, etc.) | Explicitly reported as `uninspected` | Copied or omitted per `uninspected_media` policy |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (all checks passed) |
| `1` | Internal error |
| `2` | Quality gate failed (findings or uninspected media policy violation) |
| `3` | Invalid CLI arguments or policy validation error |
| `4` | Input parse/read error |
| `5` | Output directory safety or write error |

## Documentation

- [Architecture & Module Boundaries](docs/architecture.md)
- [Privacy Guarantees & Detector Limitations](docs/privacy-and-limitations.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
