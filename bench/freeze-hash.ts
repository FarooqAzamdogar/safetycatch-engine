// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// `node bench/freeze-hash.ts`: SHA-256 of the engine sources (every file under
// src/, path and content, sorted by path, line endings normalised). BENCHMARKS.md
// records this hash for the rule set that was frozen before the test split ran;
// recompute it to check that published results belong to the code you have.

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../src/', import.meta.url));
const files: string[] = [];
const walk = (dir: string): void => {
  for (const name of readdirSync(dir).sort()) {
    const p = `${dir}${name}`;
    if (statSync(p).isDirectory()) walk(`${p}/`);
    else files.push(p);
  }
};
walk(root);
const hash = createHash('sha256');
for (const f of files.sort()) {
  hash.update(`${f.slice(root.length)}\n`);
  hash.update(readFileSync(f, 'utf8').replace(/\r\n/g, '\n'));
  hash.update('\n');
}
console.log(`${hash.digest('hex')}  (${files.length} files under src/)`);
