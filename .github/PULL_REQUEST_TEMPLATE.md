## Summary

<!-- Describe what changed and why. -->

## Affected Scope

- [ ] `tools/playwright-flake-analyzer`
- [ ] `tools/api-rate-limit-inspector`
- [ ] `tools/api-authz-regression`
- [ ] `tools/api-consistency-probe`
- [ ] `tools/api-concurrency-invariant-tester`
- [ ] `tools/test-artifact-privacy-guard`
- [ ] Root docs / CI / governance

## Verification Checklist

- [ ] Ran the affected tool's lint, typecheck/clippy, and full test suite locally
- [ ] No cross-tool runtime dependencies introduced
- [ ] Documentation updated where behavior or CLI flags changed
- [ ] No secrets or unredacted sensitive data included in tests or fixtures
