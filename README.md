# Quality Engineering Toolkit

[![Toolkit CI](https://github.com/Palonziy/quality-engineering-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Palonziy/quality-engineering-toolkit/actions/workflows/ci.yml)

An open-source collection of focused, deterministic CLI tools and diagnostic utilities built for software engineering and quality engineering teams.

## Vision

Engineering teams routinely lose time to silent test flakiness, brittle CI pipelines, slow feedback loops, and fragmented failure signals. This repository serves as the central engineering hub and single source of truth for independent, production-oriented tools that solve concrete test and quality engineering problems.

Each tool in `tools/` is designed as a standalone product:

- Solves a single, well-defined engineering problem.
- Ships with its own repository identity, CLI, documentation, automated tests, and CI workflow.
- Has zero runtime dependency on the toolkit root files or other tools' `node_modules`.
- Can be exported cleanly to its own standalone GitHub repository.

## Products

| Product | Category | CLI | Status | Standalone Repo | Location |
| --- | --- | --- | --- | --- | --- |
| **Playwright Flake Analyzer** | Test Reliability & Diagnostics | `pw-flake` | Active (`0.1.1`) | [Palonziy/playwright-flake-analyzer](https://github.com/Palonziy/playwright-flake-analyzer) | [`tools/playwright-flake-analyzer`](tools/playwright-flake-analyzer/README.md) |
| **API Rate Limit Inspector** | API Reliability & HTTP 429 Forensics | `rate-inspect` | Active (`0.1.0`) | [Palonziy/api-rate-limit-inspector](https://github.com/Palonziy/api-rate-limit-inspector) | [`tools/api-rate-limit-inspector`](tools/api-rate-limit-inspector/README.md) |
| **API Authorization Regression Tester** | API Security & AuthZ Regression | `authz-check` | Active (`0.1.0`) | [Palonziy/api-authz-regression](https://github.com/Palonziy/api-authz-regression) | [`tools/api-authz-regression`](tools/api-authz-regression/README.md) |
| **API Consistency Probe** | Distributed Consistency & SLO Testing | `consistency-probe` | Active (`0.1.0`) | [Palonziy/api-consistency-probe](https://github.com/Palonziy/api-consistency-probe) | [`tools/api-consistency-probe`](tools/api-consistency-probe/README.md) |
| **API Concurrency Invariant Tester** | API Concurrency & Race Condition Verification | `raceguard` | Active (`0.1.0`) | [Palonziy/api-concurrency-invariant-tester](https://github.com/Palonziy/api-concurrency-invariant-tester) | [`tools/api-concurrency-invariant-tester`](tools/api-concurrency-invariant-tester/README.md) |
| **Test Artifact Privacy Guard** | QA Artifact Security & Privacy Protection | `artifact-guard` | Active (`0.1.0`) | [Palonziy/test-artifact-privacy-guard](https://github.com/Palonziy/test-artifact-privacy-guard) | [`tools/test-artifact-privacy-guard`](tools/test-artifact-privacy-guard/README.md) |

### Playwright Flake Analyzer (`pw-flake`)

Analyzes native Playwright JSON execution reports locally to uncover flaky tests masked by retries, separate transient instability from persistent failures, compute reliability metrics, rank slow tests, and enforce optional CI quality gates.

See the [Playwright Flake Analyzer README](tools/playwright-flake-analyzer/README.md) for installation, CLI usage, metrics definitions, and CI examples.

### API Rate Limit Inspector (`rate-inspect`)

Local-first CLI, TypeScript library, and GitHub Action for forensic analysis of HTTP 429 rate limiting, `Retry-After` / `Date` clock-skew alignment, IETF & vendor quota headers, interactive HTML dashboards, and pacing comparisons across Newman, Postman CLI, Bruno CLI, and HAR 1.2 captures.

See the [API Rate Limit Inspector README](tools/api-rate-limit-inspector/README.md) for installation, adapters, CI quality gates, and examples.

### API Authorization Regression Tester (`authz-check`)

Configuration-driven CLI, TypeScript library, and GitHub Action for deterministic API authorization regression testing across BOLA (OWASP API1), BFLA (OWASP API5), cross-tenant isolation, and OpenAPI endpoint coverage with SSRF, DNS-pinning, and token-redaction safeguards.

See the [API Authorization Regression Tester README](tools/api-authz-regression/README.md) for `init`, policy matrices, CI quality gates, and examples.

### API Consistency Probe (`consistency-probe`)

Local-first CLI, TypeScript library, and GitHub Action for verifying API read-after-write consistency across multiple independent read surfaces (detail, list, search, projections, and 202 async jobs), measuring monotonic convergence latencies (`P50`/`P90`/`P95`/`P99`), detecting stale-version regressions, comparing release baselines, and enforcing freshness SLO gates.

See the [API Consistency Probe README](tools/api-consistency-probe/README.md) for `init`, policy schemas, GraphQL/search read probes, release baseline comparison, and CI integration.

### API Concurrency Invariant Tester (`raceguard`)

Configuration-driven CLI, TypeScript library, and GitHub Action for verifying business invariants under controlled concurrent HTTP execution—detecting oversold inventory, negative balances, duplicate coupon redemptions, lost updates, and idempotency failures with coordinated release barriers, initial/final state reconciliation, and CI quality gates.

See the [API Concurrency Invariant Tester README](tools/api-concurrency-invariant-tester/README.md) for scenario definitions, safety allowlists, invariants, and CI examples.

### Test Artifact Privacy Guard (`artifact-guard`)

Offline-first, format-aware Rust CLI, library, and GitHub Action that inspects Playwright `.zip` traces, HAR 1.2 captures, Newman/Postman reports, Allure results, JUnit XML, and logs for secrets, credentials, and PII; reports coverage limitations for binary media; enforces CI gates (SARIF 2.1.0, JSON, Markdown, HTML); and produces safe sanitized copies with redaction manifests.

See the [Test Artifact Privacy Guard README](tools/test-artifact-privacy-guard/README.md) for prebuilt binaries, policy configuration, redaction modes, and CI workflows.

## Repository Layout

```text
quality-engineering-toolkit/
├── .github/
│   ├── workflows/               # Toolkit CI (ci.yml) and per-product sync workflows
│   ├── ISSUE_TEMPLATE/          # Bug report and feature request forms
│   ├── CODEOWNERS
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml           # Dependency updates for every tool, action, and workflow
├── docs/
│   ├── architecture/            # Ecosystem, sync, and product architecture documents
│   └── engineering-standards/   # Shared engineering, security, and testing standards
├── tools/
│   ├── playwright-flake-analyzer/   # Standalone product package
│   ├── api-rate-limit-inspector/    # Standalone product package
│   ├── api-authz-regression/        # Standalone product package
│   ├── api-consistency-probe/       # Standalone product package
│   ├── api-concurrency-invariant-tester/ # Standalone product package
│   └── test-artifact-privacy-guard/ # Standalone product package (Rust)
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE
└── README.md
```

## Architecture & Standards

- [Ecosystem & Synchronization Architecture](docs/architecture/ecosystem-architecture.md)
- [Engineering Standards](docs/engineering-standards/standards.md)
- [Playwright Flake Analyzer Technical Specification](docs/architecture/playwright-flake-analyzer-plan.md)
- [Test Artifact Privacy Guard Architecture](tools/test-artifact-privacy-guard/docs/architecture.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

## Synchronization Model

`quality-engineering-toolkit` is the **Single Source of Truth**. Standalone product repositories (such as `playwright-flake-analyzer` and `test-artifact-privacy-guard`) are downstream distribution mirrors generated from `tools/<product>/` via `git subtree split` with fast-forward-only pushes—never force-pushed and never silently bidirectional. Synchronization is a manually dispatched workflow per product and publishes the `main` branch only; release tags are created in the standalone repository after the sync (see [Ecosystem & Synchronization Architecture](docs/architecture/ecosystem-architecture.md)). External contributions target this repository (or are cherry-picked back here if opened downstream).

## License

This repository is licensed under the [MIT License](LICENSE). Individual tools also carry their own `LICENSE` file inside `tools/<product>/` so each standalone repository remains self-contained.
