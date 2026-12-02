# Quality Engineering Toolkit — Engineering Standards

Every product in `quality-engineering-toolkit` adheres to these baseline engineering, security, and quality standards.

## 1. Language & Runtime Baseline

- **TypeScript**: `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true` (where practical), `noImplicitOverride: true`, zero unjustified `any` or `@ts-ignore`.
- **Node.js**: Target maintained LTS releases (`>= 22.12.0` minimum supported; `22.x`, `24.x`, and `26.x`).
- **Module Format**: Native ESM (`"type": "module"`) or clean dual-compatible NodeNext compilation with explicit `.js` relative import specifiers or bundler-free `tsc` output.

## 2. Deterministic Analysis & Evidence Discipline

- Tools must separate **observed execution facts** from **diagnostic signals** and **hypotheses**.
- Never fabricate classifications or root causes when input evidence is incomplete—emit explicit `inconclusive` states and structured warnings.
- Never silently mask failed or interrupted runs as passed or skipped.

## 3. CLI & Exit Code Contract

- Informational/report output goes to `stdout` (unless `--output` is specified) so commands compose cleanly with UNIX pipes.
- Errors, warnings, and diagnostic logs go to `stderr`.
- Normal analysis exits `0` even when issues are found; non-zero quality-gate exit codes (`2`) only trigger when the user explicitly configures a threshold or gate flag.
- Distinct exit codes differentiate internal errors (`1`), quality gate failures (`2`), invalid CLI arguments (`3`), input/schema errors (`4`), and output write errors (`5`).

## 4. Local-First Privacy & Security

- Zero telemetry, zero external network calls by default.
- Validate and size-limit all untrusted inputs before parsing.
- Reject null bytes in paths and prevent accidental overwriting of input or existing output files.
- Strip ANSI/control sequences from untrusted input strings before rendering to terminal or Markdown.
- Apply conservative secret redaction by default, and explicitly document that automated redaction is best-effort rather than exhaustive.

## 5. Testing & CI Requirements

Every product must include:
- Unit tests (core logic, edge cases, formulas, error handling).
- Integration tests (realistic inputs and boundary cases).
- Compatibility tests (against genuine tool-generated output, never only hand-written mocks).
- CLI process tests (exit codes, stdout/stderr, flags, file I/O).
- CI verification: formatting, linting, type checking, tests, build, and `npm audit` / package packing check (`npm pack --dry-run`).

## 6. Public Communication Standards

- Product names, READMEs, commits, tags, and changelogs describe the engineering problem and solution.
- Internal schedules, milestone numbering, or exercise labels never appear in public-facing artifacts.
