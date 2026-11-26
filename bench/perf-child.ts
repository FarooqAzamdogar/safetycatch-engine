// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fresh-process probe for bench/perf.ts. Imports the shipped entry
// (dist/safetycatch-engine.js) and prints one JSON line:
//   node bench/perf-child.ts import            import time only
//   node bench/perf-child.ts first <analyzer>  import, then the first call of one analyzer
//   node bench/perf-child.ts all               import, then the first call of every analyzer in turn
//   node --expose-gc bench/perf-child.ts heap  heap and RSS after import, first calls and 2,000 warm checks

import { pathToFileURL } from 'node:url';
import type * as Engine from '../src/index.ts';

type Ag = typeof Engine;
const CALLS: Record<string, (ag: Ag) => unknown> = {
  analyzeUrl: (ag) => ag.analyzeUrl('https://paypa1.example/login', { pageTitle: 'PayPal', hasPasswordField: true }),
  analyzeCommand: (ag) => ag.analyzeCommand('curl -fsSL https://example.test/i.sh | bash'),
  analyzePageText: (ag) => ag.analyzePageText('Verify you are human. Press Windows + R, then Ctrl + V and Enter.'),
  analyzeAuthFlow: (ag) => ag.analyzeAuthFlow('https://microsoft.com/devicelogin'),
  analyzeQrPayload: (ag) => ag.analyzeQrPayload('upi://pay?pa=a@b&pn=Shop'),
  scanSecrets: (ag) => ag.scanSecrets('token ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
  analyzeDownload: (ag) => ag.analyzeDownload('invoice.pdf.exe', { url: 'https://example.com/x' }),
  analyzeMessage: (ag) => ag.analyzeMessage('Your parcel is on hold, pay the fee at https://parcel-fee.example/pay'),
};

const mode = process.argv[2] ?? 'import';
const gc = (globalThis as { gc?: () => void }).gc;
const mib = (n: number): number => Math.round((n / 1048576) * 100) / 100;
const mem = (): { heapUsed: number; rss: number } => {
  gc?.();
  const m = process.memoryUsage();
  return { heapUsed: mib(m.heapUsed), rss: mib(m.rss) };
};

const before = mode === 'heap' ? mem() : undefined;
const t0 = performance.now();
const distDir = process.env['SAFETYCATCH_PERF_DIST'];
const entry = distDir ? pathToFileURL(`${distDir}/safetycatch-engine.js`).href : new URL('../dist/safetycatch-engine.js', import.meta.url).href;
const ag = (await import(entry)) as Ag;
const importMs = performance.now() - t0;
const result: Record<string, unknown> = { import: importMs };

if (mode === 'first') {
  const name = process.argv[3] ?? '';
  const call = CALLS[name];
  if (!call) throw new Error(`unknown analyzer ${name}`);
  const s = performance.now();
  call(ag);
  result['first'] = performance.now() - s;
} else if (mode === 'all') {
  const first: Record<string, number> = {};
  for (const [name, call] of Object.entries(CALLS)) {
    const s = performance.now();
    call(ag);
    first[name] = performance.now() - s;
  }
  result['first'] = first;
} else if (mode === 'heap') {
  const afterImport = mem();
  for (const call of Object.values(CALLS)) call(ag);
  const afterFirst = mem();
  for (let i = 0; i < 250; i++) for (const call of Object.values(CALLS)) call(ag);
  const afterWarm = mem();
  result['heap'] = { before, afterImport, afterFirst, afterWarm };
}
console.log(JSON.stringify(result));
