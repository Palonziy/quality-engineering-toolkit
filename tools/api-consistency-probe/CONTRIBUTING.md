# Contributing to API Consistency Probe

This tool is developed inside `quality-engineering-toolkit` (`tools/api-consistency-probe/`) as the single source of truth and synchronized downstream to `Palonziy/api-consistency-probe`.

## Development Checks

```bash
npm ci
npm run verify
npm run test:coverage
```

All pull requests should target `Palonziy/quality-engineering-toolkit` and pass formatting, ESLint strict type-checked rules, TypeScript compilation, build, and automated tests.
