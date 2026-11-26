// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// `npm run bench`: precision and recall per analyzer on the labelled corpus
// (test/corpus.ts, known gaps included), plus mean analysis time.
// "Flagged" means level medium or above.

import { isAtLeast } from '../src/core/levels.ts';
import { CORPUS } from '../test/corpus.ts';
import { runAnalyzer } from '../test/run.ts';

interface Row {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  ms: number;
  n: number;
}

const rows = new Map<string, Row>();
const total: Row = { tp: 0, fp: 0, tn: 0, fn: 0, ms: 0, n: 0 };
const misses: string[] = [];
const RUNS = 20;

for (const s of CORPUS) {
  const input = s.ctx ? { input: s.input, ctx: s.ctx } : s.input;
  runAnalyzer(s.analyzer, input); // warm-up
  const t0 = performance.now();
  let v = runAnalyzer(s.analyzer, input);
  for (let i = 1; i < RUNS; i++) v = runAnalyzer(s.analyzer, input);
  const ms = (performance.now() - t0) / RUNS;
  const flagged = isAtLeast(v.level, 'medium');
  const r = rows.get(s.analyzer) ?? { tp: 0, fp: 0, tn: 0, fn: 0, ms: 0, n: 0 };
  for (const target of [r, total]) {
    if (s.label === 'attack') flagged ? target.tp++ : target.fn++;
    else flagged ? target.fp++ : target.tn++;
    target.ms += ms;
    target.n++;
  }
  rows.set(s.analyzer, r);
  if ((s.label === 'attack') !== flagged) misses.push(`  ${s.label === 'attack' ? 'missed     ' : 'false alarm'} ${s.analyzer.padEnd(8)} ${s.note} (${v.level})${s.known ? ' [known]' : ''}`);
}

const pct = (x: number): string => (Number.isFinite(x) ? `${(x * 100).toFixed(1)}%` : '  n/a');
const line = (name: string, r: Row): string => {
  const precision = r.tp / (r.tp + r.fp);
  const recall = r.tp / (r.tp + r.fn);
  const f1 = (2 * precision * recall) / (precision + recall);
  return `${name.padEnd(10)} ${String(r.n).padStart(4)} ${String(r.tp).padStart(4)} ${String(r.fp).padStart(4)} ${String(r.tn).padStart(4)} ${String(r.fn).padStart(4)}  ${pct(precision).padStart(7)} ${pct(recall).padStart(7)} ${pct(f1).padStart(7)} ${(r.ms / r.n).toFixed(3).padStart(8)}`;
};

console.log(`actionguard-engine corpus benchmark (${CORPUS.length} samples, flagged = medium or above)\n`);
console.log('analyzer      n   TP   FP   TN   FN  precision  recall      F1  mean ms');
for (const [name, r] of [...rows].sort(([a], [b]) => a.localeCompare(b))) console.log(line(name, r));
console.log(line('ALL', total));
if (misses.length > 0) {
  console.log('\nErrors on the corpus:');
  for (const m of misses) console.log(m);
}
