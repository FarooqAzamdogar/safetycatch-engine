// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `pnpm run bench:public [-- --split dev|test]`: detection on public data
// (bench/datasets.json; fetch it first with `node bench/fetch.ts`).
//
// Protocol (BENCHMARKS.md): rules are tuned on the dev split only; the test split
// is run once per release, after the rules are frozen. "Flagged" = level medium or
// above, the level at which SafetyCatch apps warn. For every dataset: confusion
// counts, precision and recall with Wilson 95% intervals, F1, the detection rate at
// 1% and 0.1% false-positive rate (sweeping the 0-100 score), precision recomputed
// at realistic prevalence, slices, and the cost per check on this machine.
//   --split dev|test   which split (default dev)
//   --json <file>      also write the numbers
//   --misses <n>       (dev only) print the rule ids of up to n misses and false alarms per dataset

import { writeFileSync } from 'node:fs';
import os from 'node:os';
import { parseArgs } from 'node:util';
import { analyzeCommand, analyzeMessage, analyzeUrl, ENGINE_VERSION, isAtLeast } from '../src/index.ts';
import type { Verdict } from '../src/types.ts';
import { readManifest } from './data.ts';
import { loadSamples, type Sample, type Split } from './load.ts';

const { values } = parseArgs({ options: { split: { type: 'string', default: 'dev' }, json: { type: 'string' }, misses: { type: 'string' } } });
const split = values.split as Split;
if (split !== 'dev' && split !== 'test') throw new Error('--split must be dev or test');
const showMisses = split === 'dev' ? Number(values.misses ?? 0) : 0;

interface Scored {
  label: 0 | 1;
  score: number;
  flagged: boolean;
  us: number;
  slice: string | undefined;
  rules: string[];
}

const run = (s: Sample): Verdict => (s.domain === 'url' ? analyzeUrl(s.text) : s.domain === 'message' ? analyzeMessage(s.text, { channel: 'sms' }) : analyzeCommand(s.text));

function score(samples: readonly Sample[]): Scored[] {
  const out: Scored[] = [];
  for (const s of samples) {
    const t = performance.now();
    const v = run(s);
    const us = (performance.now() - t) * 1000;
    out.push({ label: s.label, score: v.score, flagged: isAtLeast(v.level, 'medium'), us, slice: s.slice, rules: v.findings.map((f) => f.ruleId) });
  }
  return out;
}

/** Wilson score interval (95%) for x successes out of n. */
function wilson(x: number, n: number): [number, number] {
  if (n === 0) return [Number.NaN, Number.NaN];
  const z = 1.96;
  const p = x / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

interface Metrics {
  positives: number;
  negatives: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision?: [number, number, number];
  recall?: [number, number, number];
  fpr?: [number, number, number];
  f1?: number;
  /** Detection rate when the score threshold keeps the false-positive rate at or below 1% / 0.1% (null when no threshold does). */
  tprAtFpr1?: { tpr: number; fpr: number; threshold: number } | null;
  tprAtFpr01?: { tpr: number; fpr: number; threshold: number } | null;
  /** Precision of the medium+ operating point if positives made up 5%, 1% or 0.1% of traffic. */
  precisionAtPrevalence?: Record<string, number>;
  costUs: { mean: number; p95: number };
}

function metrics(rows: readonly Scored[]): Metrics {
  const pos = rows.filter((r) => r.label === 1);
  const neg = rows.filter((r) => r.label === 0);
  const tp = pos.filter((r) => r.flagged).length;
  const fp = neg.filter((r) => r.flagged).length;
  const m: Metrics = {
    positives: pos.length,
    negatives: neg.length,
    tp,
    fp,
    tn: neg.length - fp,
    fn: pos.length - tp,
    costUs: (() => {
      const us = rows.map((r) => r.us).sort((a, b) => a - b);
      return { mean: us.reduce((s, x) => s + x, 0) / Math.max(1, us.length), p95: us[Math.floor(0.95 * (us.length - 1))] ?? 0 };
    })(),
  };
  const iv = (x: number, n: number): [number, number, number] => [x / n, ...wilson(x, n)];
  if (pos.length > 0) m.recall = iv(tp, pos.length);
  if (neg.length > 0) m.fpr = iv(fp, neg.length);
  if (pos.length > 0 && tp + fp > 0) m.precision = iv(tp, tp + fp);
  if (m.precision && m.recall) m.f1 = (2 * m.precision[0] * m.recall[0]) / (m.precision[0] + m.recall[0]);
  if (pos.length > 0 && neg.length > 0) {
    const at = (maxFpr: number): { tpr: number; fpr: number; threshold: number } | null => {
      for (let t = 0; t <= 101; t++) {
        const f = neg.filter((r) => r.score >= t).length / neg.length;
        if (f <= maxFpr) return { tpr: pos.filter((r) => r.score >= t).length / pos.length, fpr: f, threshold: t };
      }
      return null;
    };
    m.tprAtFpr1 = at(0.01);
    m.tprAtFpr01 = at(0.001);
    const tpr = tp / pos.length;
    const fpr = fp / neg.length;
    m.precisionAtPrevalence = Object.fromEntries(
      [0.05, 0.01, 0.001].map((pi) => [`${pi * 100}%`, tpr * pi + fpr * (1 - pi) > 0 ? (tpr * pi) / (tpr * pi + fpr * (1 - pi)) : Number.NaN]),
    );
  }
  return m;
}

const pct = (x: number | undefined, d = 1): string => (x === undefined || Number.isNaN(x) ? 'n/a' : `${(x * 100).toFixed(d)}%`);
const ci = (v: [number, number, number] | undefined, d = 1): string => (v ? `${pct(v[0], d)} (${pct(v[1], d)}–${pct(v[2], d)})` : 'n/a');

// ------------------------------------------------------------------ run
const manifest = readManifest();
const t0 = performance.now();
const all = loadSamples();
const loadMs = performance.now() - t0;
const results: Record<string, unknown> = {
  split,
  engine: ENGINE_VERSION,
  date: new Date().toISOString(),
  machine: `${os.cpus()[0]?.model.trim()}, Node ${process.version}`,
};
const out: string[] = [];
out.push(`SafetyCatch engine ${ENGINE_VERSION}, ${split} split, ${new Date().toISOString().slice(0, 10)}. Flagged = level medium or above.`, '');

interface Eval {
  name: string;
  domain: string;
  rows: Scored[];
  samples: Sample[];
}
const evals: Eval[] = [];
const take = (name: string, filter: (s: Sample) => boolean = () => true): Sample[] => (all.get(name) ?? []).filter((s) => s.split === split && filter(s));
const heap0 = process.memoryUsage().heapUsed;
const add = (name: string, domain: string, samples: Sample[]): void => {
  evals.push({ name, domain, rows: score(samples), samples });
};
add('PhiUSIIL (phishing vs legitimate URLs)', 'url', take('phiusiil'));
add('Tranco top 100k home pages (benign)', 'url', take('tranco'));
add('UCI SMS Spam Collection (spam vs ham)', 'message', take('uci-sms'));
add('Mishra & Soni (smishing vs ham)', 'message', take('mishra-soni', (s) => s.slice !== 'spam'));
add('Mishra & Soni (spam only)', 'message', take('mishra-soni', (s) => s.slice === 'spam'));
const benignCommands = [...take('nl2bash'), ...take('tldr')];
add('ClickGrab ClickFix clipboard payloads vs NL2Bash + tldr', 'command', [...take('clickgrab'), ...benignCommands]);
add('Atomic Red Team commands vs NL2Bash + tldr', 'command', [...take('atomic-red-team'), ...benignCommands]);
add('NL2Bash (benign)', 'command', take('nl2bash'));
add('tldr-pages (benign)', 'command', take('tldr'));
const heapMiB = (process.memoryUsage().heapUsed - heap0) / 1048576;

out.push('| Dataset | Positives | Negatives | TP | FP | TN | FN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 | TPR at FPR ≤1% | TPR at FPR ≤0.1% | µs/check mean / p95 |');
out.push('|---|---:|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|');
const summary: Record<string, Metrics & { slices?: Record<string, Metrics> }> = {};
for (const e of evals) {
  const m = metrics(e.rows);
  const sliceNames = [...new Set(e.rows.map((r) => r.slice).filter((s): s is string => s !== undefined))];
  const slices: Record<string, Metrics> = {};
  if (sliceNames.length > 1) for (const s of sliceNames) slices[s] = metrics(e.rows.filter((r) => r.slice === s || r.label === 0));
  summary[e.name] = { ...m, ...(Object.keys(slices).length > 0 ? { slices } : {}) };
  const at = (x: Metrics['tprAtFpr1']): string => (x === undefined ? 'n/a' : x === null ? 'none' : `${pct(x.tpr)} (score ≥ ${x.threshold})`);
  out.push(
    `| ${e.name} | ${m.positives} | ${m.negatives} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${ci(m.precision)} | ${ci(m.recall)} | ${ci(m.fpr, 2)} | ${m.f1 === undefined ? 'n/a' : m.f1.toFixed(3)} | ${at(m.tprAtFpr1)} | ${at(m.tprAtFpr01)} | ${m.costUs.mean.toFixed(0)} / ${m.costUs.p95.toFixed(0)} |`,
  );
}
out.push('', '#### Precision at realistic prevalence (medium+ operating point)', '', '| Dataset | 5% | 1% | 0.1% |', '|---|---:|---:|---:|');
for (const [name, m] of Object.entries(summary)) {
  if (!m.precisionAtPrevalence) continue;
  const p = m.precisionAtPrevalence;
  out.push(`| ${name} | ${pct(p['5%'])} | ${pct(p['1%'])} | ${pct(p['0.1%'])} |`);
}
out.push('', '#### Slices (positives of one slice against all negatives of the dataset)', '', '| Dataset | Slice | Positives | Recall (95% CI) |', '|---|---|---:|---|');
for (const [name, m] of Object.entries(summary)) {
  for (const [s, sm] of Object.entries(m.slices ?? {})) if (sm.positives > 0) out.push(`| ${name} | ${s} | ${sm.positives} | ${ci(sm.recall)} |`);
}
const totalChecks = evals.reduce((s, e) => s + e.rows.length, 0);
out.push('', `${totalChecks} checks; loading and decoding the data took ${(loadMs / 1000).toFixed(1)} s; heap grew ${heapMiB.toFixed(1)} MiB while scoring (includes the loaded data). Machine: ${results['machine'] as string}.`);
out.push(`Datasets: ${manifest.datasets.map((d) => `${d.name} (${d.licence.split(';')[0]})`).join(', ')}.`);

if (showMisses > 0) {
  out.push('', '#### Dev split: most common rule sets on misses and false alarms (rule ids only, no sample text)');
  for (const e of evals) {
    const tally = new Map<string, number>();
    for (const r of e.rows) {
      if ((r.label === 1) === r.flagged) continue;
      const key = `${r.label === 1 ? 'miss' : 'false alarm'}: ${r.rules.length > 0 ? [...new Set(r.rules)].sort().join(' ') : '(no finding)'}`;
      tally.set(key, (tally.get(key) ?? 0) + 1);
    }
    const top = [...tally].sort((a, b) => b[1] - a[1]).slice(0, showMisses);
    if (top.length > 0) out.push(`- ${e.name}:`, ...top.map(([k, n]) => `  - ${n} × ${k}`));
  }
}

results['summary'] = summary;
console.log(out.join('\n'));
if (values.json) writeFileSync(values.json, `${JSON.stringify(results, null, 2)}\n`);
