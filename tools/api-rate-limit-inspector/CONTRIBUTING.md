# Contributing to API Rate Limit Inspector

Thank you for contributing to `api-rate-limit-inspector`.

## Local Development Setup

Prerequisites:

- Node.js `>= 22.12.0` (Node 22, 24, and 26 LTS lines)
- npm `>= 10.0.0`

```bash
npm ci
npm run verify
```

`npm run verify` runs Prettier checks, strict type-checked ESLint rules, `tsc --noEmit`, the production build, and the full Vitest unit, integration, compatibility, and CLI test suites.

## Engineering Expectations

- Keep `api-rate-limit-inspector` strictly offline as a report forensics tool (never add load-generation or outbound target calls without an explicit security design review).
- Distinguish directly observed facts (`confirmed_observation`) from missing telemetry (`insufficient_evidence`).
- Document CLI, exit-code, or JSON schema changes in `README.md` and `CHANGELOG.md`.
- Never include live credentials or proprietary API traces in fixtures or pull requests.
