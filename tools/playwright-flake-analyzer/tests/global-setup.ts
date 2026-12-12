import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Several tests run the compiled CLI (`dist/cli/bin.js`) as a child process. Rebuilding it
 * here means `npm test` always exercises the current sources, never a stale or missing build.
 */
export default function buildDistBeforeTests(): void {
  const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const tscBin = createRequire(import.meta.url).resolve('typescript/bin/tsc');
  fs.rmSync(path.join(pkgRoot, 'dist'), { recursive: true, force: true });
  execFileSync(process.execPath, [tscBin, '-p', 'tsconfig.build.json'], {
    cwd: pkgRoot,
    stdio: 'inherit',
  });
}
