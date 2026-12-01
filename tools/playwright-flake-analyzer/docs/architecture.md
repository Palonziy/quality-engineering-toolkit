# Architecture — Playwright Flake Analyzer

## Pipeline Overview

`playwright-flake-analyzer` processes reports through a strict unidirectional pipeline decoupled from the CLI layer:

```text
Input File -> Schema Validation -> Playwright Adapter -> Classifier -> Metrics & Slowest -> Quality Gate -> Reporters
```

## Module Responsibilities

- `src/input/`: Safe filesystem reading (`file-reader.ts`) with null-byte checks, regular-file checks, size limits (`DEFAULT_MAX_INPUT_BYTES`), and JSON parsing; safe writing (`file-writer.ts`) preventing input file clobbering and accidental overwrites unless `--overwrite` is supplied.
- `src/adapter/`: Zod schema validation (`playwright-schema.ts`) and normalization (`playwright-adapter.ts`) translating Playwright `JSONReport` structures into internal `NormalizedReport` objects with unique logical test keys (`specId/location + projectId + repeatIndex`).
- `src/domain/`: Canonical internal types (`types.ts`), typed exit-code errors (`errors.ts`), and ANSI/credential sanitization (`redaction.ts`).
- `src/analyzer/`:
  - `classifier.ts`: Evaluates `expectedStatus` alongside individual attempt statuses to separate `passed`, `flaky`, `failed` (`persistent_failure` | `unexpected_pass`), `expected_failure`, `skipped` (`explicit_skip` | `cascade_skip`), `interrupted` (`execution_interrupted` | `not_executed`), and `inconclusive`.
  - `metrics.ts`: Computes counts, denominators (`executedLogicalTests`), reliability percentages, retry totals, and slowest test rankings.
  - `error-grouping.ts`: Normalizes dynamic tokens (`UUID`, timestamps, durations, numbers) into deterministic failure signatures.
  - `baseline.ts`: Compares current runs against previous reports or quarantine files (`newFlakyTests`, `knownFlakyTests`, `resolvedFlakyTests`).
  - `history.ts`: Persists bounded multi-run flake history ledgers and ranks chronic flaky tests across runs.
- `src/github/`: Opt-in GitHub Actions helpers (`pr-comment.ts`) for updating sticky pull request reliability summaries.
  - `quality-gate.ts`: Evaluates configured CI thresholds independently of normal analysis.
  - `analyze.ts`: Orchestrates the pure analysis pipeline.
- `src/reporters/`: Deterministic formatters for Terminal (`terminal-reporter.ts`), versioned JSON (`json-reporter.ts`), GitHub-flavored Markdown (`markdown-reporter.ts`), GitHub Workflow Annotations (`github-annotations-reporter.ts`), and self-contained interactive HTML (`html-reporter.ts`).
- `src/server/`: Localhost-only (`127.0.0.1`) live-reloading HTTP + SSE server (`live-server.ts`) watching report updates for `pw-flake serve`.
- `src/cli/`: Commander CLI definition (`program.ts`), argument validation, stdout/stderr separation, and deterministic exit codes (`exit-codes.ts`).

## Supporting Additional Report Formats

Because `src/analyzer/` and `src/reporters/` consume only `NormalizedReport` (never raw Playwright types), adding future adapters (such as Playwright blob/JUnit adapters or alternative test runners) requires implementing a new adapter returning `NormalizedReport` without modifying the analysis or reporting engines.
