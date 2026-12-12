import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    // Builds dist/ once before any test runs, so CLI tests never execute a stale or missing build.
    globalSetup: ['./tests/global-setup.ts'],
    testTimeout: 30_000,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      // bin.ts is a three-line process entry point exercised through child processes.
      exclude: ['src/cli/bin.ts'],
      reporter: ['text', 'text-summary'],
    },
  },
});
