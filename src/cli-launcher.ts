#!/usr/bin/env node
// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `safetycatch` entry point (built to dist/cli.js). Node 22.1+ can keep the compiled
// code of the modules loaded after this point in a cache, so later runs start faster
// (the engine bundle is about 600 KB of JavaScript). The cache is only an
// optimisation: on older Node versions, read-only systems or any error the CLI runs
// without it. NODE_DISABLE_COMPILE_CACHE=1 turns it off.

import module from 'node:module';

try {
  module.enableCompileCache?.();
} catch {
  // Run without the cache.
}
// Not a literal, so the bundler leaves the CLI (and the engine it imports) in their own files.
const main = './cli-main.js';
await import(main);
