// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `pnpm run bench:perf`: cost of the shipped engine on this machine. Run it on an
// idle machine after `pnpm run build`; it prints Markdown for docs/PERFORMANCE.md.
//   --json <file>   also save the raw numbers
//   --quick         fewer repetitions (for a smoke test, not for publishing)
//
// Measures: import time and first call per analyzer in fresh processes; mean,
// p50, p95 and max per check on typical inputs (the corpus plus the extra golden
// inputs) once warm; the slowest regex-bait inputs; bundle sizes (raw, minified,
// gzip, brotli); heap and RSS.

import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';
import { transform } from 'esbuild';
import type * as Engine from '../src/index.ts';
import type { AnalyzerName, Verdict } from '../src/types.ts';
import { CORPUS } from '../test/corpus.ts';
import { regexBait } from '../test/fixtures/bait.ts';
import { EXTRA_INPUTS } from '../test/golden/extra.ts';

const { values: args } = parseArgs({ options: { json: { type: 'string' }, quick: { type: 'boolean', default: false }, dist: { type: 'string' } } });
const at = (p: string): string => fileURLToPath(new URL(`../${p}`, import.meta.url));
const CHILD = at('bench/perf-child.ts');
const quick = args.quick === true;
// --dist <folder>: measure another build (for example an older release) with the same harness.
const distDir = args.dist ?? at('dist');
const dist = (f: string): string => `${distDir}/${f}`;
process.env['SAFETYCATCH_PERF_DIST'] = distDir;

const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? (s[m] ?? 0) : ((s[m - 1] ?? 0) + (s[m] ?? 0)) / 2;
};
const pct = (sorted: number[], p: number): number => sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))] ?? 0;
const ms = (x: number, digits = 3): string => x.toFixed(digits);
const kib = (n: number): string => (n / 1024).toFixed(1);

function child(argv: string[], node: string[] = []): Record<string, unknown> {
  const r = spawnSync(process.execPath, [...node, CHILD, ...argv], { encoding: 'utf8', timeout: 120_000, env: process.env });
  if (r.status !== 0) throw new Error(`probe failed: ${r.stderr}`);
  return JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}') as Record<string, unknown>;
}

const NAMES: Record<AnalyzerName, string> = {
  url: 'analyzeUrl',
  command: 'analyzeCommand',
  page: 'analyzePageText',
  auth: 'analyzeAuthFlow',
  qr: 'analyzeQrPayload',
  secrets: 'scanSecrets',
  download: 'analyzeDownload',
  message: 'analyzeMessage',
};
const ANALYZERS = Object.keys(NAMES) as AnalyzerName[];
const results: Record<string, unknown> = {};
const out: string[] = [];

// ------------------------------------------------------------------ environment
const cpu = os.cpus()[0]?.model.trim() ?? 'unknown CPU';
results['environment'] = {
  date: new Date().toISOString(),
  cpu,
  logicalCores: os.cpus().length,
  totalMemGiB: Math.round((os.totalmem() / 1073741824) * 10) / 10,
  freeMemGiB: Math.round((os.freemem() / 1073741824) * 10) / 10,
  os: `${os.type()} ${os.release()}`,
  node: process.version,
};
out.push(`Machine: ${cpu}, ${os.cpus().length} logical cores, ${(os.totalmem() / 1073741824).toFixed(1)} GiB RAM (${(os.freemem() / 1073741824).toFixed(1)} GiB free at start), ${os.type()} ${os.release()}, Node ${process.version}. ${new Date().toISOString().slice(0, 10)}.`);

// ------------------------------------------------------------------ cold start
const IMPORT_RUNS = quick ? 3 : 9;
const FIRST_RUNS = quick ? 1 : 5;
const imports: number[] = [];
for (let i = 0; i < IMPORT_RUNS; i++) imports.push(child(['import'])['import'] as number);
const firstIsolated: Record<string, number> = {};
for (const a of ANALYZERS) {
  const xs: number[] = [];
  for (let i = 0; i < FIRST_RUNS; i++) xs.push(child(['first', NAMES[a]])['first'] as number);
  firstIsolated[a] = median(xs);
}
const allRuns: Array<Record<string, number>> = [];
for (let i = 0; i < FIRST_RUNS; i++) allRuns.push(child(['all'])['first'] as Record<string, number>);
const allTotal = median(allRuns.map((r) => Object.values(r).reduce((s, x) => s + x, 0)));
results['coldStart'] = { importMedianMs: median(imports), importMinMs: Math.min(...imports), firstCallIsolatedMs: firstIsolated, allFirstCallsTotalMs: allTotal };
out.push('', '### Cold start (fresh process, `dist/safetycatch-engine.js`)', '');
out.push(`Import: median ${ms(median(imports), 1)} ms, best ${ms(Math.min(...imports), 1)} ms (${IMPORT_RUNS} processes).`);
out.push(`All eight first calls in one process, one after another: median total ${ms(allTotal, 1)} ms (${FIRST_RUNS} processes).`, '');
out.push('| Analyzer | First call alone in a fresh process (median ms) |', '|---|---:|');
for (const a of ANALYZERS) out.push(`| ${NAMES[a]} | ${ms(firstIsolated[a] ?? 0, 1)} |`);

// The CLI as a user runs it: the whole process, from start to exit.
const cliFile = dist('cli.js');
const cliTimes = (env: Record<string, string>): number => {
  const xs: number[] = [];
  for (let i = 0; i < (quick ? 2 : 7); i++) {
    const t = performance.now();
    const r = spawnSync(process.execPath, [cliFile, 'url', 'https://login-check.example/verify'], { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 60_000 });
    if (r.status === null) throw new Error('CLI did not finish');
    xs.push(performance.now() - t);
  }
  return median(xs);
};
const cliNoCache = cliTimes({ NODE_DISABLE_COMPILE_CACHE: '1' });
cliTimes({}); // the first runs fill the compile cache
const cliCached = cliTimes({});
results['cli'] = { wholeProcessNoCacheMs: cliNoCache, wholeProcessCompileCacheMs: cliCached };
out.push('', `CLI, whole process (\`node dist/cli.js url <link>\`, median): ${ms(cliNoCache, 0)} ms without the compile cache, ${ms(cliCached, 0)} ms with it.`);

// ------------------------------------------------------------------ warm checks
const ag = (await import(pathToFileURL(dist('safetycatch-engine.js')).href)) as typeof Engine;
type Ctx = Record<string, unknown> | undefined;
const run = (a: AnalyzerName, input: string, ctx: Ctx): Verdict => {
  switch (a) {
    case 'url':
      return ag.analyzeUrl(input, ctx as never);
    case 'command':
      return ag.analyzeCommand(input);
    case 'page':
      return ag.analyzePageText(input, ctx as never);
    case 'auth':
      return ag.analyzeAuthFlow(input, ctx as never);
    case 'qr':
      return ag.analyzeQrPayload(input);
    case 'secrets':
      return ag.scanSecrets(input);
    case 'download':
      return ag.analyzeDownload(input, (ctx ?? { url: 'https://example.com/download' }) as never);
    case 'message':
      return ag.analyzeMessage(input, ctx as never);
  }
};
const typical = new Map<AnalyzerName, Array<[string, Ctx]>>();
for (const s of CORPUS) typical.set(s.analyzer, [...(typical.get(s.analyzer) ?? []), [s.input, s.ctx]]);
for (const e of EXTRA_INPUTS) {
  const [input, ctx] = typeof e.input === 'string' ? [e.input, undefined] : [e.input.input, e.input.ctx];
  typical.set(e.analyzer, [...(typical.get(e.analyzer) ?? []), [input, ctx]]);
}
const ROUNDS = quick ? 5 : 30;
const warm: Record<string, unknown> = {};
out.push('', `### Per check, warm (typical inputs: corpus plus extra golden inputs, ${ROUNDS} rounds)`, '');
out.push('| Analyzer | Inputs | Mean µs | p50 µs | p95 µs | p99 µs | Max µs |', '|---|---:|---:|---:|---:|---:|---:|');
for (const a of ANALYZERS) {
  const items = typical.get(a) ?? [];
  for (let r = 0; r < 3; r++) for (const [input, ctx] of items) run(a, input, ctx);
  const times: number[] = [];
  for (let r = 0; r < ROUNDS; r++) {
    for (const [input, ctx] of items) {
      const t = performance.now();
      run(a, input, ctx);
      times.push((performance.now() - t) * 1000);
    }
  }
  times.sort((x, y) => x - y);
  const mean = times.reduce((s, x) => s + x, 0) / times.length;
  const row = { inputs: items.length, meanUs: mean, p50Us: pct(times, 50), p95Us: pct(times, 95), p99Us: pct(times, 99), maxUs: times[times.length - 1] ?? 0 };
  warm[a] = row;
  out.push(`| ${NAMES[a]} | ${row.inputs} | ${row.meanUs.toFixed(0)} | ${row.p50Us.toFixed(0)} | ${row.p95Us.toFixed(0)} | ${row.p99Us.toFixed(0)} | ${row.maxUs.toFixed(0)} |`);
}
results['warm'] = warm;

// ------------------------------------------------------------------ regex bait
const bait = regexBait(1);
const baitRows: Array<{ analyzer: AnalyzerName; bait: string; ms: number; chars: number }> = [];
for (const a of ANALYZERS) {
  for (const b of bait) {
    let best = Number.POSITIVE_INFINITY;
    for (let i = 0; i < (quick ? 1 : 2) && best > 0 && (i === 0 || best < 200); i++) {
      const t = performance.now();
      run(a, b.text, a === 'download' ? { url: b.text } : undefined);
      best = Math.min(best, performance.now() - t);
    }
    baitRows.push({ analyzer: a, bait: b.name, ms: best, chars: b.text.length });
  }
}
baitRows.sort((x, y) => y.ms - x.ms);
const worstPer = ANALYZERS.map((a) => baitRows.find((r) => r.analyzer === a)).filter((r) => r !== undefined);
results['bait'] = { worst: baitRows.slice(0, 15), worstPerAnalyzer: worstPer };
out.push('', `### Regex bait (${bait.length} inputs of 3-100 KB, best of ${quick ? 1 : 2} (one run when above 200 ms), warm)`, '');
out.push('| Analyzer | Slowest bait | ms |', '|---|---|---:|');
for (const r of worstPer) out.push(`| ${NAMES[r.analyzer]} | \`${r.bait}\` × ${r.chars} chars | ${ms(r.ms, 1)} |`);
out.push('', `Cases above 5 ms: ${baitRows.filter((r) => r.ms > 5).length} of ${baitRows.length}.`);

// ------------------------------------------------------------------ bundles
const bundles: Record<string, unknown> = {};
out.push('', '### Bundle sizes (KiB)', '');
out.push('| File | Raw | Raw gzip | Minified | Min gzip | Min brotli |', '|---|---:|---:|---:|---:|---:|');
for (const f of ['safetycatch-engine.js', 'safetycatch-engine.browser.js', 'safetycatch-engine.browser.iife.js', 'cli.js']) {
  const raw = readFileSync(dist(f));
  const isMin = !raw.toString('utf8').includes('\n  ');
  const min = isMin ? raw : Buffer.from((await transform(raw.toString('utf8'), { minify: true, legalComments: 'none', target: 'es2022' })).code);
  const gz = (b: Buffer): number => gzipSync(b, { level: 9 }).length;
  const br = (b: Buffer): number => brotliCompressSync(b, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length;
  const row = { raw: raw.length, rawGzip: gz(raw), min: min.length, minGzip: gz(min), minBrotli: br(min), shippedMinified: isMin };
  bundles[f] = row;
  out.push(`| ${f}${isMin ? ' (shipped minified)' : ''} | ${kib(row.raw)} | ${kib(row.rawGzip)} | ${kib(row.min)} | ${kib(row.minGzip)} | ${kib(row.minBrotli)} |`);
}
results['bundles'] = bundles;

// ------------------------------------------------------------------ memory
const heaps: Array<Record<string, { heapUsed: number; rss: number }>> = [];
for (let i = 0; i < (quick ? 1 : 3); i++) heaps.push(child(['heap'], ['--expose-gc'])['heap'] as Record<string, { heapUsed: number; rss: number }>);
const hm = (stage: string, k: 'heapUsed' | 'rss'): number => median(heaps.map((h) => h[stage]?.[k] ?? 0));
results['memory'] = Object.fromEntries(['before', 'afterImport', 'afterFirst', 'afterWarm'].map((s) => [s, { heapUsedMiB: hm(s, 'heapUsed'), rssMiB: hm(s, 'rss') }]));
out.push('', '### Memory (fresh process, after a forced GC, median of 3; MiB)', '');
out.push('| Stage | V8 heap used | RSS |', '|---|---:|---:|');
for (const [stage, label] of [['before', 'Node started, engine not loaded'], ['afterImport', 'engine imported'], ['afterFirst', 'one call of every analyzer'], ['afterWarm', '2,000 more checks']] as const) {
  out.push(`| ${label} | ${hm(stage, 'heapUsed').toFixed(2)} | ${hm(stage, 'rss').toFixed(1)} |`);
}

console.log(out.join('\n'));
if (args.json) writeFileSync(args.json, `${JSON.stringify(results, null, 2)}\n`);
