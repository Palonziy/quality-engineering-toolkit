# Contributing to Playwright Flake Analyzer

Thank you for contributing to `playwright-flake-analyzer`.

## Repository Model

`playwright-flake-analyzer` is maintained from the `quality-engineering-toolkit` repository (under `tools/playwright-flake-analyzer/`) and synchronized unidirectionally to the standalone `playwright-flake-analyzer` repository.

- Please open pull requests and bug reports against `quality-engineering-toolkit` when working across the toolkit, or reference the standalone repository issues tracker for product-specific bugs.
- Do not include proprietary Playwright reports, internal URLs, credentials, or personal data in issues, pull requests, or test fixtures.

## Local Development Setup

Prerequisites:

- Node.js `>= 22.12.0` (Node 22, 24, and 26 LTS lines)
- npm `>= 10.0.0`

```bash
npm ci
npm run verify
```

`npm run verify` runs formatting checks, ESLint strict type-checked rules, TypeScript type checking, the full Vitest suite, and the production TypeScript build.

## Commit Conventions

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat(analyzer): ...`
- `fix(cli): ...`
- `test(metrics): ...`
- `docs(readme): ...`
- `chore(ci): ...`

## Pull Request Checklist

- All new behavior is covered by unit, integration, or CLI tests.
- Classification changes preserve deterministic behavior and do not mask failed/interrupted tests.
- Public CLI changes, exit codes, and JSON output schema changes are documented in `README.md` and `CHANGELOG.md`.
- `npm run verify` passes with zero errors or warnings.
