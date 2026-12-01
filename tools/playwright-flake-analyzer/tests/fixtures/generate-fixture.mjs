import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(currentDir, '..', '..');
const outputFixturePath = path.join(currentDir, 'genuine-playwright-report.json');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-flake-fixture-'));
const testsDir = path.join(tempDir, 'tests');
fs.mkdirSync(testsDir, { recursive: true });
fs.symlinkSync(path.join(pkgRoot, 'node_modules'), path.join(tempDir, 'node_modules'), 'junction');

fs.writeFileSync(
  path.join(tempDir, 'playwright.config.mjs'),
  `export default {
  testDir: './tests',
  testMatch: '**/*.spec.mjs',
  retries: 2,
  workers: 2,
  reporter: [['json', { outputFile: 'raw-report.json' }]],
  projects: [
    { name: 'chromium' },
    { name: 'firefox' },
  ],
};
`,
  'utf8',
);

fs.writeFileSync(
  path.join(testsDir, 'auth.spec.mjs'),
  `import { test, expect } from '@playwright/test';

test('authenticates user on first attempt', async () => {
  expect(200).toBe(200);
});

test('retries intermittent token refresh and passes', async ({}, testInfo) => {
  if (testInfo.retry === 0) {
    throw new Error('Request failed against https://api.example.test/auth?access_token=demo_secret_123');
  }
  expect(true).toBe(true);
});

test('persists failure across all retries', async () => {
  expect('ready').toBe('error');
});

test('認証チェック — ユーザー登録', async () => {
  expect(true).toBe(true);
});
`,
  'utf8',
);

fs.writeFileSync(
  path.join(testsDir, 'checkout.spec.mjs'),
  `import { test, expect } from '@playwright/test';

test.skip('skips legacy payment provider', async () => {
  expect(true).toBe(true);
});

test('tracks known failing discount rule', async () => {
  test.fail();
  expect(10).toBe(20);
});

test('flags stale expected failure that now passes', async () => {
  test.fail();
  expect(10).toBe(10);
});

test.describe('cart summary', () => {
  test('renders line items', async () => {
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(3).toBe(3);
  });
});

test('renders line items', async () => {
  expect(1).toBe(1);
});
`,
  'utf8',
);

const pwCliPath = path.join(pkgRoot, 'node_modules', '@playwright', 'test', 'cli.js');
try {
  execFileSync(process.execPath, [pwCliPath, 'test', '--config', 'playwright.config.mjs'], {
    cwd: tempDir,
    env: {
      ...process.env,
      NODE_PATH: path.join(pkgRoot, 'node_modules'),
    },
    stdio: 'pipe',
  });
} catch {
  // Expected non-zero exit because synthetic suite includes deliberate failures.
}

const rawJsonPath = path.join(tempDir, 'raw-report.json');
const rawText = fs.readFileSync(rawJsonPath, 'utf8');
const parsedCheck = JSON.parse(rawText);
if (!Array.isArray(parsedCheck.suites) || parsedCheck.suites.length === 0) {
  throw new Error(`Playwright produced empty suites: ${JSON.stringify(parsedCheck.errors ?? [])}`);
}
// Normalize machine-specific paths to portable synthetic paths.
const replacements = [
  [tempDir, '/workspace/synthetic-playwright-suite'],
  [pkgRoot, '/workspace/playwright-flake-analyzer'],
  [process.execPath, 'node'],
];
let portableText = rawText;
for (const [rawPath, syntheticPath] of replacements) {
  const escapedWin = rawPath.replace(/\\/g, '\\\\');
  const posix = rawPath.replace(/\\/g, '/');
  portableText = portableText
    .split(escapedWin)
    .join(syntheticPath)
    .split(posix)
    .join(syntheticPath)
    .split(rawPath)
    .join(syntheticPath);
}

fs.writeFileSync(outputFixturePath, portableText, 'utf8');
fs.unlinkSync(path.join(tempDir, 'node_modules'));
fs.rmSync(tempDir, { recursive: true, force: true });
console.log(`Generated ${outputFixturePath}`);
