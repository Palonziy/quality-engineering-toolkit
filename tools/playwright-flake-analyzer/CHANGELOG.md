# Changelog

All notable changes to `playwright-flake-analyzer` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-02

### Fixed

- Fixed partial quarantine matching in `baseline.ts` so entries like `{ file, title }` without `project` scope accurately to that file/project instead of falling back to global title matching, and deduplicated resolved flaky keys.
- Fixed multi-run history ledger (`history.ts`) so `--repeat-each=N` repetitions within one Playwright execution report aggregate as a single run per test fingerprint rather than inflating run counts.
- Fixed `pw-flake serve --history` to pass `historyPath` and `historyLimit` for read-only historical trend previews in the live dashboard, and guarded `--baseline -` / `--history -` in `serve`.
- Fixed CLI validation so `--history-limit 0` exits with code `3` (`INVALID_ARGUMENTS`) instead of silently resetting to `30`.
- Fixed missing `.chip-passed` CSS rule and added keyboard (`Enter`/`Space`) row expansion accessibility in `html-reporter.ts`.
- Fixed composite `action.yml` cross-platform temp path handling on Windows bash runners, added `node_modules` existence check alongside `dist/cli/bin.js`, guarded unset `$GITHUB_OUTPUT`, and ensured nested `html-output` parent directories exist.
- Added regular-file (`isFile()`) and byte-size guards in `loadHistoryFile` and `loadCliConfig`.
- Updated `engines.node` to `>=22.12.0` (matching maintained Node 22/24/26 LTS and runtime `commander` requirements) and upgraded CI / sync GitHub Action dependencies to Node 24 runtimes (`actions/checkout@v7.0.1`, `actions/setup-node@v7.2.0`).

## [0.1.0] - 2026-12-01

### Added

- `pw-flake analyze <report-path|->` CLI for local analysis of native Playwright JSON execution reports (file or `stdin` pipe), with `--project` and `--tag` filtering and `analyzeNormalizedReport` library API.
- Deterministic test case normalization preserving distinct identities across files (cross-platform Windows/POSIX paths), nested suites, projects, and `--repeat-each` executions.
- Attempt-level classification separating `passed`, `flaky` (including dynamic `test.skip()` on retry), `failed` (`persistent_failure` and `unexpected_pass`), `expected_failure`, `skipped` (`explicit_skip` and `cascade_skip`), `interrupted` (`execution_interrupted` and `not_executed`), and `inconclusive` outcomes.
- Reliability metrics engine calculating flaky rate, failure rate, pass rate, attempt counts, retry counts, average test duration, executed duration, wasted retry duration, and slowest test rankings.
- Error signature grouping (`errorGroups`) normalizing dynamic UUIDs, timestamps, durations, and numeric IDs to pinpoint shared root causes across flaky and failed tests.
- Baseline and quarantine regression comparison (`--baseline`, `--max-new-flaky-count`, `--max-new-flaky-rate`) supporting previous `pw-flake` JSON reports, Playwright JSON reports, or `{ "quarantined": [...] }` files.
- Configuration file support (`.pwflakerc.json` / `pw-flake.config.json` / `--config`) with strict schema validation and CLI flag precedence, plus default `analyze` command (`pw-flake <report-path>`).
- Multi-run flake history ledger (`--history`, `--history-limit`) tracking per-test chronic flake frequency (`topChronicFlakyTests`) across recent runs without external database dependencies.
- GitHub Actions integration: `--format github-annotations` for inline PR file diff warnings/errors and a composite `action.yml` supporting `$GITHUB_STEP_SUMMARY`, annotations, sticky PR comments (`pr-comment: 'true'`), HTML artifacts, and gate outputs.
- Terminal, versioned JSON (`schemaVersion: "1.1.0"`), GitHub-flavored Markdown, GitHub Annotations, and self-contained interactive HTML (`--format html`) output formatters with `--max-display` section capping and XSS/HTML/Markdown-safe escaping.
- Localhost-only (`127.0.0.1`) live-reloading dashboard server (`pw-flake serve <report-path>`) using Server-Sent Events (`/events`) to refresh automatically when Playwright updates the report file.
- Configurable CI quality gates (`--max-flaky-rate`, `--max-flaky-count`, `--max-failure-rate`, `--max-failed-count`, `--fail-on-interrupted`, `--fail-on-inconclusive`) with deterministic exit codes (`0`–`5`).
- Local-first privacy safeguards: input size guard, atomic output writing, case-insensitive input-file and dangling-symlink protection (`--overwrite` required to replace existing files), full C0/C1 ANSI escape stripping across all report identifiers, and conservative default redaction of common credential patterns in error summaries.
