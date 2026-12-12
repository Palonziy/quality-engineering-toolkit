# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch of `quality-engineering-toolkit` and synchronized to the latest release of each standalone product repository under `tools/`.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/Palonziy/quality-engineering-toolkit/security/advisories/new

Include:
1. Affected tool (e.g., `test-artifact-privacy-guard`, `api-concurrency-invariant-tester`).
2. Clear reproduction steps or a minimal proof-of-concept.
3. Expected vs. actual security boundary behavior.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

If the advisory form is unavailable, open a public issue that says only that you have a security report to share (no technical details) and a maintainer will arrange a private channel.

## Security Principles Across Toolkit Products

- Local-first execution with zero hidden telemetry.
- Explicit host allowlisting and bounded concurrency for network-facing tools.
- Safe archive/parser resource limits and non-destructive defaults for artifact inspection tools.
- Secret redaction in reports, logs, and manifests. Automated redaction is best-effort; treat generated reports as sensitive until reviewed.
- Quality gates fail closed: a run that inspected or executed nothing is reported as a failure, not a pass.
- Workflows and composite actions pin third-party actions to full commit SHAs and pass untrusted inputs through environment variables, never through inline shell interpolation.
