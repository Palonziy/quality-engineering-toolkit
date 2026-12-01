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

Use **unidirectional `git subtree split` via a manually dispatched / tag-gated GitHub Actions workflow**:

- Source of truth: `quality-engineering-toolkit` (`main` branch).
- Export command: `git subtree split --prefix=tools/<product> -b split/<product>`.
- Push rule: Fast-forward only (`git push <target-remote> split/<product>:main`). **Never** use `--force` as a routine synchronization strategy.
- Concurrency: Workflow `concurrency` group per target product (`sync-<product>`) with `cancel-in-progress: false` to serialize sync runs safely.
- Authentication: Dedicated GitHub App installation token or fine-grained secret (`SYNC_REPO_TOKEN`) stored in GitHub Actions environment/repository secrets, scoped strictly to `contents:write` on the target standalone repository. No credentials in source files.
- Failure handling: If a fast-forward push fails (for example, due to an unexpected commit on the downstream repository), the workflow fails loudly and blocks until a maintainer resolves the divergence in `quality-engineering-toolkit` first.

## 4. Handling External Contributions

1. Standalone repositories direct contributors to open issues and pull requests in `quality-engineering-toolkit` (documented in each product's `CONTRIBUTING.md`), or maintainers cherry-pick approved downstream patches into `tools/<product>/` in `quality-engineering-toolkit` before the next fast-forward sync.
2. No automated bidirectional sync is permitted, preventing split-brain history.

## 5. Release & Publishing Separation

- Repository synchronization (`sync-*.yml`) and package/release publishing (e.g., `npm publish`, GitHub Release creation) are strictly separated.
- Neither synchronization nor publishing runs automatically without explicit maintainer trigger and credentials.
