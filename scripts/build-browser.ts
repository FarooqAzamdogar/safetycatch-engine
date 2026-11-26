// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Single-file browser bundles (run after `tsc -p tsconfig.build.json`):
//   dist/actionguard-engine.browser.js       ES module
//   dist/actionguard-engine.browser.iife.js  classic script, global `ActionGuardEngine` (MV3 content scripts)
// The CLI is not included. Also checks dist/cli.js kept its shebang and marks it executable on POSIX.

import { chmodSync, existsSync, readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build, type BuildOptions } from 'esbuild';

const at = (p: string): string => fileURLToPath(new URL(`../${p}`, import.meta.url));
const pkg = JSON.parse(readFileSync(at('package.json'), 'utf8')) as { version: string };
const banner = `/*! actionguard-engine ${pkg.version} | code: Apache-2.0, rules and data: CC-BY-4.0 | bundles tldts (MIT) with Public Suffix List data (MPL-2.0) */`;

const common: BuildOptions = {
  entryPoints: [at('src/index.ts')],
  bundle: true,
  platform: 'browser',
  target: 'es2022',
  charset: 'utf8',
  legalComments: 'inline',
  banner: { js: banner },
  logLevel: 'warning',
  minify: false,
  sourcemap: false,
};

await build({ ...common, format: 'esm', outfile: at('dist/actionguard-engine.browser.js') });
await build({ ...common, format: 'iife', globalName: 'ActionGuardEngine', outfile: at('dist/actionguard-engine.browser.iife.js') });
// Package entry point ("." export): one ES module file loads about 4x faster in
// Node than the ~45 files tsc emits. Types still come from dist/index.d.ts.
await build({ ...common, platform: 'neutral', mainFields: ['module', 'main'], format: 'esm', outfile: at('dist/actionguard-engine.js') });
// The CLI is bundled too, so `actionguard` starts quickly.
await build({
  ...common,
  entryPoints: [at('src/cli.ts')],
  platform: 'node',
  target: 'node22',
  format: 'esm',
  outfile: at('dist/cli.js'), // esbuild keeps the entry's #! line at the top
});

const cli = at('dist/cli.js');
if (existsSync(cli)) {
  const first = readFileSync(cli, 'utf8').split('\n', 1)[0] ?? '';
  if (!first.startsWith('#!')) throw new Error('dist/cli.js lost its shebang line');
  if (process.platform !== 'win32') chmodSync(cli, 0o755);
}
for (const f of ['dist/index.js', 'dist/index.d.ts', 'dist/actionguard-engine.js', 'dist/cli.js', 'dist/actionguard-engine.browser.js', 'dist/actionguard-engine.browser.iife.js']) {
  const p = at(f);
  if (!existsSync(p)) throw new Error(`missing build output ${f}`);
  console.log(`${f.padEnd(44)} ${(statSync(p).size / 1024).toFixed(1)} KiB`);
}
