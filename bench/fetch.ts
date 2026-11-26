// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// `node bench/fetch.ts [--pin]`: download the public benchmark data listed in
// bench/datasets.json into bench/.data/ (git-ignored). Each file's SHA-256 is
// checked against the manifest; with --pin, missing hashes and sizes are written
// into the manifest instead (use once, when adding a dataset). Files are stored
// gzip + Base64 encoded and decoded only in memory by bench/public.ts, because
// Microsoft Defender quarantines files with realistic attack strings. URLs inside
// the data are never fetched or opened.

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { createGzip } from 'node:zlib';
import { cachePath, DATA_DIR, MANIFEST_FILE, readDecoded, readManifest } from './data.ts';

const { values } = parseArgs({ options: { pin: { type: 'boolean', default: false }, only: { type: 'string' } } });
const manifest = readManifest();
mkdirSync(DATA_DIR, { recursive: true });
let changed = false;
let failed = 0;

for (const ds of manifest.datasets) {
  if (values.only && values.only !== ds.name) continue;
  for (const f of ds.files) {
    if (existsSync(cachePath(f))) {
      try {
        readDecoded(f);
        console.log(`ok       ${f.name} (cached)`);
        continue;
      } catch (e) {
        console.log(`refetch  ${f.name}: ${(e as Error).message}`);
      }
    }
    const t0 = performance.now();
    const res = await fetch(f.url, { headers: { 'user-agent': 'actionguard-engine-benchmark' }, redirect: 'follow' });
    if (!res.ok) {
      console.log(`FAILED   ${f.name}: HTTP ${res.status}`);
      failed++;
      continue;
    }
    // Stream through the hash and gzip, so a large file is never held twice in memory.
    const hasher = createHash('sha256');
    const gzip = createGzip({ level: 9 });
    const packed: Buffer[] = [];
    gzip.on('data', (c: Buffer) => packed.push(c));
    const done = new Promise<void>((resolve, reject) => {
      gzip.on('end', resolve);
      gzip.on('error', reject);
    });
    let size = 0;
    for await (const chunk of res.body ?? []) {
      const b = chunk as Uint8Array;
      hasher.update(b);
      size += b.length;
      if (!gzip.write(b)) await new Promise((r) => gzip.once('drain', r));
    }
    gzip.end();
    await done;
    const hash = hasher.digest('hex');
    if (f.sha256 && f.sha256 !== hash) {
      console.log(`FAILED   ${f.name}: SHA-256 ${hash} differs from the manifest (${f.sha256}); upstream changed, pin a new version deliberately`);
      failed++;
      continue;
    }
    if (!f.sha256) {
      if (!values.pin) {
        console.log(`FAILED   ${f.name}: no pinned SHA-256 in the manifest (run with --pin to record ${hash})`);
        failed++;
        continue;
      }
      f.sha256 = hash;
      f.bytes = size;
      changed = true;
    }
    writeFileSync(cachePath(f), Buffer.concat(packed).toString('base64'));
    console.log(`fetched  ${f.name} ${(size / 1048576).toFixed(2)} MiB in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  }
}
if (changed) {
  writeFileSync(MANIFEST_FILE, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log('pinned new hashes in bench/datasets.json');
}
if (failed > 0) process.exitCode = 1;
