#!/usr/bin/env node
import { ignoreBrokenPipe, runCli } from './program.js';

// `pw-flake report.json | head` closes the pipe while output is still being written. That is
// a normal way for a reader to stop, not a crash: keep the computed exit code.
ignoreBrokenPipe(process.stdout);
ignoreBrokenPipe(process.stderr);

const exitCode = await runCli(process.argv);
process.exitCode = exitCode;
