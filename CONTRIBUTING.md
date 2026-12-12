# Contributing to Quality Engineering Toolkit

Thank you for your interest in contributing to `quality-engineering-toolkit`.

## Repository Model

This repository is the **Single Source of Truth** for all tools under `tools/`. Standalone product repositories are downstream mirrors synchronized from `tools/<product>/` via `git subtree split`.

Please open issues and pull requests here rather than in downstream mirror repositories.

## Pull Request Guidelines

1. Keep changes scoped to a single tool under `tools/<product>/` or shared root governance/CI files.
2. Do not introduce cross-tool runtime dependencies; every tool must remain independently buildable and testable.
3. Run the tool's verification suite before opening a PR:
   - TypeScript tools (`tools/playwright-flake-analyzer`, `tools/api-rate-limit-inspector`, `tools/api-authz-regression`, `tools/api-consistency-probe`, `tools/api-concurrency-invariant-tester`):
     ```bash
     npm ci
     npm run verify
     npm run test:coverage
     ```
   - Rust tools (`tools/test-artifact-privacy-guard`):
     ```bash
     cargo fmt --all -- --check
     cargo clippy --workspace --all-targets --locked -- -D warnings
     cargo test --workspace --all-targets --locked
     ```
4. Follow [Engineering Standards](docs/engineering-standards/standards.md).
5. Use clear, conventional commit messages (e.g., `feat(tool-name): ...`, `fix(tool-name): ...`), one tool per commit so each product's `git subtree split` history stays self-contained.
6. Every bug fix ships with a regression test that fails without the fix, and every behavior change updates the tool's `README.md` and `CHANGELOG.md`.
7. Pin any GitHub Action you add to a full commit SHA with the version in a trailing comment.
