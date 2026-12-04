#!/usr/bin/env node
import { EXIT_CODES } from './exit-codes.js';
import { runCli } from './program.js';

runCli(process.argv)
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Fatal error: ${msg}\n`);
    process.exitCode = EXIT_CODES.INTERNAL_ERROR;
  });
