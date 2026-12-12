# Ecosystem & Repository Synchronization Architecture

## 1. Purpose

`quality-engineering-toolkit` is the central engineering repository and **Single Source of Truth** for independent Quality Engineering tools. Each tool lives under `tools/<product-name>/` and must also operate as a completely self-contained standalone repository when exported.

## 2. Standalone Isolation Rules

Every directory under `tools/<product-name>/` MUST satisfy:

1. **Zero upward imports**: No source file, test file, or build script may reference `../../` outside its own product root.
2. **Independent dependency graph**: Its own `package.json` and `package-lock.json` (or language equivalent) with no workspace hoisting dependency on the toolkit root.
3. **Self-contained tooling**: Its own `tsconfig.json`, linter config, formatter config, `.gitignore`, `LICENSE`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `.github/workflows/ci.yml`.
4. **Root-relative paths**: All documentation, scripts, and CI workflows inside `tools/<product-name>/` must assume the product directory becomes `/` when split into its standalone repository.

## 3. Synchronization Strategy Evaluation

### Options Evaluated

| Approach | Git History | Security & Least Privilege | Operational Complexity | Verdict |
| --- | --- | --- | --- | --- |
| **Git Subtree Split (`git subtree split`)** | Preserves linear, authentic commit history scoped strictly to `tools/<product>/` | Runs via CI with a dedicated fine-grained PAT or GitHub App token scoped to the single target repo | Low; built into Git, deterministic split SHA | **Selected** |
| **Raw File Copy Action** | Loses commit history or synthesizes artificial mirror commits | Same token model | Low, but poor provenance and awkward release tagging | Rejected |
| **Git Submodules** | Split history across repos, complex developer DX | Standard | High friction for PRs, CI, and cross-tool standards | Rejected |
| **Bidirectional Sync** | High conflict risk and two competing sources of truth | Broad write permissions required in both directions | Fragile | Explicitly Rejected |

### Decision

Use **unidirectional `git subtree split` via a manually dispatched GitHub Actions workflow** (`.github/workflows/sync-<product>.yml`, `workflow_dispatch` only, dry-run by default):

- Source of truth: `quality-engineering-toolkit` (`main` branch).
- Export command: `git subtree split --prefix=tools/<product> -b split/<product>`.
- Push rule: Fast-forward only (`git push <target-remote> split/<product>:main`). **Never** use `--force` as a routine synchronization strategy.
- Concurrency: Workflow `concurrency` group per target product (`sync-<product>`) with `cancel-in-progress: false` to serialize sync runs safely.
- Authentication: A dedicated GitHub App installation token or fine-grained personal access token per product, stored as the repository secret `<PRODUCT>_SYNC_TOKEN` and scoped strictly to `contents:write` on the single target repository. The target is named by the repository variable `<PRODUCT>_TARGET_REPO` (`owner/repo`). The checkout step does not persist the workflow's own `GITHUB_TOKEN`, so the downstream push can only authenticate with the sync token. No credentials in source files.
- Live pushes are refused unless the workflow runs from `refs/heads/main`; a live run with a missing secret or variable fails before pushing.
- Failure handling: If a fast-forward push fails (for example, due to an unexpected commit on the downstream repository), the workflow fails loudly and blocks until a maintainer resolves the divergence in `quality-engineering-toolkit` first.

## 4. Handling External Contributions

1. Standalone repositories direct contributors to open issues and pull requests in `quality-engineering-toolkit` (documented in each product's `CONTRIBUTING.md`), or maintainers cherry-pick approved downstream patches into `tools/<product>/` in `quality-engineering-toolkit` before the next fast-forward sync.
2. No automated bidirectional sync is permitted, preventing split-brain history.

## 5. Continuous Integration Layout

- `.github/workflows/ci.yml` in this repository is the only workflow GitHub executes for the monorepo. It verifies each changed tool on its supported runtimes and operating systems and exposes one aggregate status check (`Toolkit CI result`) for branch protection.
- `tools/<product>/.github/workflows/*.yml` are **inert here**. They become active only in the standalone mirror, where the product directory is the repository root. Both must be kept equivalent: a check added to one belongs in the other.
- Dependabot is configured once, in this repository, for the root workflows, every tool's dependency manifest, every tool's `action.yml`, and the tool-local workflows. Standalone mirrors do not run their own dependency automation.

## 6. Release & Publishing Separation

- Repository synchronization (`sync-*.yml`) and package/release publishing (e.g., `npm publish`, GitHub Release creation) are strictly separated.
- Neither synchronization nor publishing runs automatically without explicit maintainer trigger and credentials.
- Synchronization pushes the `main` branch only; it never creates or moves tags. A release is cut in three explicit steps:
  1. Land the version bump and changelog entry for `tools/<product>/` on `main` here and tag it `<product>-vX.Y.Z`.
  2. Run the product's sync workflow with `dry_run: false`.
  3. Create the `vX.Y.Z` tag in the standalone repository on the synchronized commit. Product documentation that references `@vX.Y.Z` is only valid after this step.
- Published release tags and their assets are immutable; a faulty release is superseded by a new patch version, never overwritten.
