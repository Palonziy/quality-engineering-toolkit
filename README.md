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
| **Playwright Flake Analyzer** | Test Reliability & Diagnostics | `pw-flake` | Active (`0.1.0`) | [Palonziy/playwright-flake-analyzer](https://github.com/Palonziy/playwright-flake-analyzer) | [`tools/playwright-flake-analyzer`](tools/playwright-flake-analyzer/README.md) |

### Playwright Flake Analyzer (`pw-flake`)

Analyzes native Playwright JSON execution reports locally to uncover flaky tests masked by retries, separate transient instability from persistent failures, compute reliability metrics, rank slow tests, and enforce optional CI quality gates.

See the [Playwright Flake Analyzer README](tools/playwright-flake-analyzer/README.md) for installation, CLI usage, metrics definitions, and CI examples.

## Repository Layout

```text
quality-engineering-toolkit/
├── .github/
│   └── workflows/               # Ecosystem synchronization workflows
├── docs/
│   ├── architecture/            # Ecosystem, sync, and product architecture documents
│   └── engineering-standards/   # Shared engineering, security, and testing standards
├── tools/
│   └── playwright-flake-analyzer/   # Standalone product package
└── README.md
```

## Architecture & Standards

- [Ecosystem & Synchronization Architecture](docs/architecture/ecosystem-architecture.md)
- [Engineering Standards](docs/engineering-standards/standards.md)
- [Playwright Flake Analyzer Technical Specification](docs/architecture/playwright-flake-analyzer-plan.md)

## Synchronization Model

`quality-engineering-toolkit` is the **Single Source of Truth**. Standalone product repositories (such as `playwright-flake-analyzer`) are downstream distribution mirrors generated from `tools/<product>/` via `git subtree split` with fast-forward-only pushes—never force-pushed and never silently bidirectional. External contributions target this repository (or are cherry-picked back here if opened downstream).

## License

Individual tools declare their own `LICENSE` file inside their respective `tools/<product>/` directory so each standalone repository remains self-contained.
