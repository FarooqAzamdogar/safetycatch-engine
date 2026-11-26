// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bundles (run after `tsc -p tsconfig.build.json`, which emits the .d.ts files):
//   dist/safetycatch-engine.js               package entry ("." export): one readable ES module
//   dist/safetycatch-engine.browser.js       ES module for browsers, minified
//   dist/safetycatch-engine.browser.iife.js  classic script, global `SafetyCatchEngine` (MV3 content scripts), minified
//   dist/safetycatch-engine.LICENSES.txt     licence texts for the third-party code inside the bundles
//   dist/cli.js                              `safetycatch` launcher: enables Node's compile cache, loads cli-main.js
//   dist/cli-main.js                         the CLI; imports the engine from safetycatch-engine.js (no second copy)
// Then checks that the CLI starts, kept its shebang and is executable on POSIX.

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build, type BuildOptions, type Plugin } from 'esbuild';

const at = (p: string): string => fileURLToPath(new URL(`../${p}`, import.meta.url));
const pkg = JSON.parse(readFileSync(at('package.json'), 'utf8')) as { version: string };
const LICENSES = 'safetycatch-engine.LICENSES.txt';
const banner = `/*! safetycatch-engine ${pkg.version} | code: Apache-2.0, rules and data: CC-BY-4.0 | bundles tldts (MIT) with Public Suffix List data (MPL-2.0); licence texts: ${LICENSES} */`;

const common: BuildOptions = {
  entryPoints: [at('src/index.ts')],
  bundle: true,
  platform: 'browser',
  target: 'es2022',
  charset: 'utf8',
  banner: { js: banner },
  logLevel: 'warning',
  sourcemap: false,
};
// Browser bundles are what phones and extensions download and parse: minified, with any
// licence comments moved out of the code (esbuild writes them next to the bundle).
const minified: BuildOptions = { ...common, minify: true, legalComments: 'external' };

await build({ ...minified, format: 'esm', outfile: at('dist/safetycatch-engine.browser.js') });
await build({ ...minified, format: 'iife', globalName: 'SafetyCatchEngine', outfile: at('dist/safetycatch-engine.browser.iife.js') });
// Package entry point ("." export): one ES module file loads about 4x faster in Node than
// per-file modules. Kept readable (not minified) for stack traces in Node consumers.
await build({ ...common, legalComments: 'inline', minify: false, platform: 'neutral', mainFields: ['module', 'main'], format: 'esm', outfile: at('dist/safetycatch-engine.js') });

// The CLI imports the engine bundle instead of embedding a second copy of it.
const engineExternal: Plugin = {
  name: 'engine-external',
  setup(b) {
    b.onResolve({ filter: /^\.\/index\.ts$/ }, () => ({ path: './safetycatch-engine.js', external: true }));
  },
};
await build({ ...common, banner: {}, entryPoints: [at('src/cli.ts')], platform: 'node', target: 'node22', format: 'esm', plugins: [engineExternal], outfile: at('dist/cli-main.js') });
await build({ ...common, banner: {}, entryPoints: [at('src/cli-launcher.ts')], platform: 'node', target: 'node22', format: 'esm', outfile: at('dist/cli.js') });

// Licence texts for the third-party code in the bundles (tldts, tldts-core, Public Suffix List).
const require = createRequire(import.meta.url);
const licenseOf = (name: string): string => readFileSync(require.resolve(`${name}/package.json`).replace(/package\.json$/, 'LICENSE'), 'utf8').trim();
const tldtsCore = createRequire(require.resolve('tldts/package.json'));
const coreLicense = readFileSync(tldtsCore.resolve('tldts-core/package.json').replace(/package\.json$/, 'LICENSE'), 'utf8').trim();
writeFileSync(
  at(`dist/${LICENSES}`),
  [
    `safetycatch-engine ${pkg.version}`,
    'Copyright 2026 The SafetyCatch Authors',
    'Code: Apache License 2.0 (see LICENSE). Rules and data in src/rules/: CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/).',
    '',
    'The bundles in this folder also contain the following third-party code and data.',
    '',
    '---------------------------------------------------------------- tldts (MIT)',
    licenseOf('tldts'),
    '',
    '---------------------------------------------------------------- tldts-core (MIT)',
    coreLicense,
    '',
    '---------------------------------------------------------------- Public Suffix List data (MPL-2.0)',
    'The Public Suffix List (https://publicsuffix.org/), maintained by the Mozilla Foundation and',
    'contributors, is embedded unmodified in tldts. It is licensed under the Mozilla Public License 2.0:',
    'https://mozilla.org/MPL/2.0/. Its source form is available at https://publicsuffix.org/list/.',
    '',
  ].join('\n'),
);

const cli = at('dist/cli.js');
const first = readFileSync(cli, 'utf8').split('\n', 1)[0] ?? '';
if (!first.startsWith('#!')) throw new Error('dist/cli.js lost its shebang line');
if (process.platform !== 'win32') chmodSync(cli, 0o755);
const version = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8', timeout: 30_000 });
if (version.status !== 0 || !version.stdout.includes(pkg.version)) throw new Error(`dist/cli.js does not start: ${version.stderr || version.stdout}`);

for (const f of ['dist/index.d.ts', 'dist/safetycatch-engine.js', 'dist/safetycatch-engine.browser.js', 'dist/safetycatch-engine.browser.iife.js', `dist/${LICENSES}`, 'dist/cli.js', 'dist/cli-main.js']) {
  const p = at(f);
  if (!existsSync(p)) throw new Error(`missing build output ${f}`);
  console.log(`${f.padEnd(44)} ${(statSync(p).size / 1024).toFixed(1)} KiB`);
}
