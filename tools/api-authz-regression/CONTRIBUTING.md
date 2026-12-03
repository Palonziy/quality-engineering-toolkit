# Contributing to API Authorization Regression Tester

Issues and pull requests are welcomed in the authoritative toolkit repository (`quality-engineering-toolkit` under `tools/api-authz-regression/`).

## Local Development Requirements

- Node.js `>= 22.12.0`
- npm `>= 10.0.0`

## Workflow

```bash
npm ci
npm run verify
npm run test:coverage
```

All changes must keep TypeScript `strict` compilation, ESLint rules, Prettier formatting, unit/integration/security tests, and secret redaction checks passing cleanly. Never add real customer tokens, internal hostnames, or live external scan targets to repository fixtures.
