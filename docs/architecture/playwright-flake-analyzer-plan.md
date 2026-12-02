# Playwright Flake Analyzer — Technical Implementation Plan

**Product:** Playwright Flake Analyzer (`playwright-flake-analyzer` / `pw-flake`)
**Toolkit Repository:** `quality-engineering-toolkit` (`tools/playwright-flake-analyzer/`)
**Target Runtime:** Node.js `>= 22.12.0` (LTS 22, 24, 26), TypeScript strict ESM

---

## 1. Executive Summary

`Playwright Flake Analyzer` (`pw-flake`) is an independent, local-first CLI tool and TypeScript library that analyzes native Playwright JSON execution reports (`@playwright/test` `json` reporter) to surface flaky tests masked by retries, separate transient flakiness from persistent failures, compute reliability metrics and slow-test rankings, and optionally enforce CI quality gates.

## 2. Problem Statement

Automated browser suites rely on Playwright retries (`retries: N`) to tolerate transient environment or timing glitches. Because Playwright reports a retried test that eventually passes as an overall passing run (`ok: true`), teams lose visibility into accumulating test instability, misallocate triage time, and incur hidden CI duration overhead.

## 3. Product Definition

- **Name:** Playwright Flake Analyzer
- **Package / Standalone Repository:** `playwright-flake-analyzer`
- **CLI Binary:** `pw-flake`
- **Category:** Test Reliability & Test Automation Diagnostics
- **Philosophy:** Deterministic, evidence-grounded local analysis; distinguish observed execution outcomes from diagnostic notes; never guess or fabricate classifications when report evidence is incomplete.

## 4. User Personas & Use Cases

| Persona | Primary Problem | Existing Workflow Gap | Value Added | Adoption Barriers & Mitigations |
| --- | --- | --- | --- | --- |
| **SDET / QA Automation** | Flaky tests hidden by retries | Manual HTML report inspection | Ranked flaky test list + retry sequences | Zero-config CLI (`pw-flake analyze report.json`) |
| **Software Engineer** | Unsure if PR failure is code defect or test flake | Re-running CI blindly | PR-ready Markdown summary separating flakes vs persistent failures | Clean Markdown tables for GitHub Job Summaries |
| **Test Infra / CI Engineer** | No automated flakiness budget gate | Custom brittle `jq` scripts | Deterministic `--max-flaky-rate` / `--max-failed-count` gates + exit code `2` | Clear exit-code contract separating gate failure from input errors |
| **Engineering Lead** | Tracking suite reliability & slow tests | No unified summary from JSON | Executed-denominator rates & slow test duration rankings | Self-contained, zero external SaaS dependency |

## 5. Existing Solution & Competitive Analysis

- **Playwright HTML / List Reporters:** Good for single-run visual browsing, poor for automated CI gating, Markdown PR summaries, or custom JSON downstream integration.
- **Hosted SaaS Dashboards (Currents, ReportPortal, Datadog CI):** Powerful historical analytics, but require paid accounts, outbound data upload, API tokens, and pipeline changes.
- **Differentiation:** `pw-flake` is local-first, zero-cost, zero-telemetry, deterministic, privacy-conservative, and drops into any Playwright pipeline in one command.

## 6. Technical Research Findings (Verified 2026-12-01 against `@playwright/test@1.65.1`)

Direct inspection of `playwright/types/testReporter.d.ts`, `playwright/lib/runner/index.js` (`JSONReporter`), and `playwright/lib/common/index.js` (`computeTestCaseOutcome`) plus live Playwright test runs verified:

1. **Suite Merging:** `JSONReporter._mergeSuites` merges per-project suites by file, nested suites by `title + file + line + column`, and specs by `title + file + line + column`, pushing `spec.tests`.
2. **`--repeat-each` Representation:** `JSONReportTest` does **not** carry a `repeatEachIndex` field. Instead, `spec.tests` contains multiple entries with the same `(spec.id, projectId)`. Test identity must include a per-`(spec, project)` repeat index.
3. **`test.fail()` Semantics:** `expectedStatus === 'failed'` causes failing attempts to yield `status: 'expected'` (expected failure), whereas passing attempts yield `status: 'unexpected'` and trigger retries!
4. **Interrupted & Aborted Runs:** `computeTestCaseOutcome` returns `"skipped"` when `expected === 0 && unexpected === 0`—even if attempts had `status === "interrupted"` or `results` is empty (`--max-failures` abort). Relying naively on `test.status` would misclassify interrupted tests as skipped.
5. **Serial Cascade Skips:** A test skipped due to a prior failure in `test.describe.serial` has `expectedStatus: "passed"`, `status: "skipped"`, and `results: [{ status: "skipped" }]`.
6. **ANSI Codes in Errors:** `error.message` contains raw ANSI color escape codes (e.g., `\u001b[31m...\u001b[39m`) which must be stripped before terminal/JSON/Markdown rendering.

## 7. Verified Technical Assumptions

- **Verified:** Node.js `v24.14.0`, npm `11.9.0`, Git `2.54.0` available locally; `@playwright/test@1.65.1` runs without browser binaries for pure test-runner JSON fixture verification.
- **Verified:** `typescript-eslint@8.74.0` requires `typescript < 6.1.0`; `typescript@^5.9.3` resolves cleanly with zero peer conflicts.
- **Verified:** `zod@4.6.7` supports `z.lazy` + `.loose()` for recursive Playwright suites while preserving forward compatibility with unknown extra properties.

## 8. Scope and Non-Scope

- **In Scope (`0.1.0`):** Native Playwright JSON parsing & validation, attempt-level classification, logical test identity (`specId + projectId + repeatIndex`), reliability metrics, slow test ranking, terminal/JSON/Markdown formatters, configurable CI quality gates, safe file I/O, conservative redaction, full automated tests, standalone packaging & docs.
- **Out of Scope (`0.1.0`):** Multi-run historical database/analytics, automatic root-cause claims, web UI/dashboard, LLM integration, outbound telemetry, direct parsing of binary Playwright `.zip` blob reports (users merge via `playwright merge-reports --reporter=json`).

## 9. Functional Requirements

1. Parse and validate Playwright JSON reports via `pw-flake analyze <report-path>`.
2. Group attempts by logical test identity without merging across files, suites, projects, or repeats.
3. Classify outcomes: `passed`, `flaky`, `failed` (`persistent_failure` | `unexpected_pass`), `expected_failure`, `skipped` (`explicit_skip` | `cascade_skip`), `interrupted` (`execution_interrupted` | `not_executed`), `inconclusive`.
4. Compute metrics, rates (over `executedLogicalTests`), retry totals, and top-N slowest tests.
5. Render Terminal, JSON (`schemaVersion: "1.0.0"`), and Markdown outputs to `stdout` or `--output`.
6. Evaluate optional CI quality gates and return deterministic exit codes.

## 10. Non-Functional Requirements

- **Determinism:** Identical inputs produce identical sorted outputs and metrics.
- **Performance:** Process 2,500+ logical tests in `< 2s` locally.
- **Safety:** Guard input size (`--max-input-mb`, default 50 MB), prevent overwriting input or existing outputs without `--overwrite`, strip ANSI/control characters, redact common secrets conservatively.
- **Portability:** Cross-platform paths (Windows & POSIX), UTF-8 test titles, paths with spaces.

## 11. Full Scenario Matrix

| # | Scenario | Classification / Behavior | Exit Code | Release |
| --- | --- | --- | --- | --- |
| 1 | Pass on 1st attempt | `passed` (`first_attempt_passed`) | `0` | `0.1.0` |
| 2 | Fail then pass on retry | `flaky` (`passed_after_retry`) | `0` (or `2` if gate fails) | `0.1.0` |
| 3 | Fail all attempts | `failed` (`persistent_failure`) | `0` (or `2` if gate fails) | `0.1.0` |
| 4 | Multiple failed retries | `failed` (`attemptCount` = total executed) | `0` (or `2`) | `0.1.0` |
| 5 | No retries configured & fails | `failed` (`retryCount: 0`) | `0` (or `2`) | `0.1.0` |
| 6 | Explicit `test.skip()` / `test.fixme()` | `skipped` (`explicit_skip`) | `0` | `0.1.0` |
| 7 | Interrupted / aborted run (`max-failures`) | `interrupted` (`execution_interrupted` / `not_executed`) | `0` (or `2` with `--fail-on-interrupted`) | `0.1.0` |
| 8 | `test.fail()` that passes | `failed` (`unexpected_pass`) | `0` (or `2`) | `0.1.0` |
| 9 | `test.fail()` that fails | `expected_failure` (`expected_failure_matched`) | `0` | `0.1.0` |
| 10 | Incomplete / unknown status | `inconclusive` (`incomplete_or_unknown`) + warning | `0` (or `2` with `--fail-on-inconclusive`) | `0.1.0` |
| 11–17 | Identical titles across files, suites, projects, browsers, `repeatEach` | Distinct `testKey` per `(specId/loc, projectId, repeatIndex)` | `0` | `0.1.0` |
| 18–25 | Valid / invalid JSON, empty file, missing file, unsupported schema, null/missing fields, unknown status | Explicit `InputFileError` for bad inputs; tolerant parsing for optional/nulls; `inconclusive` for unknown attempt status | `4` on invalid input; `0` on tolerant/inconclusive | `0.1.0` |
| 26–31 | Large report (2,500+ tests), UTF-8 titles, spaces in paths, Playwright v2 JSON, failures-only, aborted runs | Handled deterministically without crash or OOM | `0` (or `2`) | `0.1.0` |
| 32–43 | Terminal / JSON / Markdown / existing output / invalid output / input==output / bad CLI args / gates / piping | `stdout` for reports, `stderr` for diagnostics, `--overwrite` guard | `0`, `2`, `3`, `4`, `5` | `0.1.0` |

## 12. Data Model

Defined in `src/domain/types.ts`: `NormalizedAttempt`, `NormalizedTestCase`, `NormalizedReport`, `AnalyzedTestCase`, `SlowTestEntry`, `ReliabilityMetrics`, `QualityGateConfig`, `QualityGateResult`, and `AnalysisReport` (`schemaVersion: "1.0.0"`).

## 13. Classification & Metrics Definitions

- `executedLogicalTests = passedTests + flakyTests + failedTests + expectedFailureTests`
- `flakyRatePercent = round2((flakyTests / executedLogicalTests) * 100)` (`0` when denominator is `0`)
- `failureRatePercent = round2((failedTests / executedLogicalTests) * 100)` (`0` when denominator is `0`)
- `passRatePercent = round2(((passedTests + expectedFailureTests) / executedLogicalTests) * 100)`
- `totalAttempts = sum(executed attempts across all tests)` (skipped placeholders excluded)
- `totalRetries = sum(max(0, attemptCount - 1))`
- `averageTestDurationMs = round2(sum(executed test totalDurationMs) / executedLogicalTests)`

## 14. Proposed Architecture & Decisions

| Decision | Alternatives Considered | Advantages | Disadvantages | Reason for Selection |
| --- | --- | --- | --- | --- |
| **Adapter -> Domain -> Analyzer -> Reporter pipeline** | Parse Playwright JSON directly in analyzer/CLI | Clean separation; future formats only need a new adapter | Slight upfront boilerplate | Prevents Playwright-specific coupling across core logic |
| **Commander + Zod** | Hand-rolled argv parser / Ajv | Strong TypeScript inference, crisp validation messages | 2 small runtime deps | Standard, well-maintained, safer than hand-rolled CLI parsing |
| **Zero-dep ANSI color helper** | `chalk` | Eliminates transitive dependency; respects `NO_COLOR` | Basic color set only | Minimal supply-chain footprint for CLI |
| **Unidirectional `git subtree split`** | Submodules / file-copy / bidirectional sync | Preserves authentic history; single source of truth | Requires CI secret for downstream push | Avoids split-brain sources of truth |

## 15–16. Folder Structure & Module Responsibilities

See `tools/playwright-flake-analyzer/docs/architecture.md` for the exact implemented directory layout and module responsibilities.

## 17–19. CLI, Output, and Exit Code Specifications

- Command: `pw-flake analyze <report-path> [--format terminal|json|markdown] [--output <path>] [--overwrite] [--max-flaky-rate N] [--max-flaky-count N] [--max-failure-rate N] [--max-failed-count N] [--fail-on-interrupted] [--fail-on-inconclusive] [--slow-limit N] [--slow-threshold ms] [--max-input-mb N] [--no-redact] [--no-color] [-q|--quiet]`
- Exit codes: `0` success, `1` internal error, `2` quality gate failed, `3` invalid CLI options, `4` input/schema error, `5` output write error.

## 20. Security & Privacy Design

Local-first offline execution; no `stdout`/`stderr`/attachments/stack traces in output; size-capped input read; null-byte and symlink-aware input/output conflict check; ANSI/control char sanitization; conservative best-effort regex redaction (documented as non-exhaustive).

## 21–23. Testing, CI/CD, and Dependency Selection

- **Testing:** Vitest unit tests (classifier, metrics, gates, redaction, schema, file I/O), integration tests (identity collisions, large reports, pipe escaping), genuine Playwright compatibility fixture generated via `@playwright/test@1.65.1`, and CLI process tests.
- **CI:** GitHub Actions matrix on Node 22/24/26 with pinned commit SHAs, least-privilege `contents: read`, Prettier check, strict ESLint, `tsc`, Vitest coverage, `npm pack --dry-run`, and `npm audit --omit=dev`.
- **Dependencies:** Runtime: `commander`, `zod`. Dev: `typescript` (`5.9.x`), `vitest`, `@vitest/coverage-v8`, `eslint`, `typescript-eslint`, `prettier`, `@types/node`, `@playwright/test`.

## 24–25. Repository Synchronization & Documentation

- `quality-engineering-toolkit` (`tools/playwright-flake-analyzer/`) is authoritative; `.github/workflows/sync-playwright-flake-analyzer.yml` performs manual `workflow_dispatch` `git subtree split` fast-forward sync (no force-push, dry-run default).
- Product documentation includes `README.md`, `LICENSE` (MIT), `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, and `docs/architecture.md`.

## 26. Risk Register

| Risk | Prob. | Impact | Mitigation | Verification |
| --- | --- | --- | --- | --- |
| Playwright JSON schema changes in future minor/major release | Medium | High | Loose Zod schema + unknown status fallback to `inconclusive` | Schema unit tests + genuine fixture test |
| Interrupted tests misclassified as skipped | High | High | Inspect `expectedStatus` and `results[]` statuses instead of `test.status` alone | Classifier unit tests + Playwright probe verification |
| Secret leakage in error messages | Medium | Medium | Default conservative redaction + no stdout/stderr/stacks in report | Redaction unit tests + compatibility fixture test |
| Accidental overwrite of report or existing artifact | Medium | High | `realpath` input/output equality guard + require `--overwrite` | File I/O unit tests + CLI exit code `5` tests |
| `--repeat-each` test collisions | Medium | High | Include per-`(spec, project)` `repeatIndex` in `testKey` | Integration test with duplicate `(specId, projectId)` entries |

## 27–30. Extensibility, Acceptance Criteria, Tasks & Release Checklist

- **Extensibility:** Additional report adapters (JUnit, merged blob summaries, or other frameworks) can emit `NormalizedReport` without touching `src/analyzer/` or `src/reporters/`.
- **Release Checklist:** Clean `npm ci`, `format:check`, `lint`, `typecheck`, `test:coverage`, `build`, `npm pack --dry-run`, `npm audit --omit=dev`, clean copy validation in isolated temp directory, zero internal schedule references, zero committed secrets.
