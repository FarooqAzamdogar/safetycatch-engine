// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Metrics shared by the public benchmarks (bench/public.ts, bench/phreshphish.ts,
// bench/creddata.ts): confusion counts, Wilson intervals, detection rate at a
// fixed false-positive rate, average precision and a seeded bootstrap.

export interface Scored {
  label: 0 | 1;
  score: number;
  flagged: boolean;
  /** Level high or above: what the paste guard and the agent guard stop (0.1.14). */
  high?: boolean;
  us: number;
  slice: string | undefined;
  rules: string[];
  /** Flagged, and `msg.brand-link-mismatch` is the only finding of level medium or above. */
  brandLinkOnly?: boolean;
}

/** Wilson score interval (95%) for x successes out of n. */
export function wilson(x: number, n: number): [number, number] {
  if (n === 0) return [Number.NaN, Number.NaN];
  const z = 1.96;
  const p = x / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

/** A rate with its Wilson 95% interval: [value, low, high]. */
export type Rate = [number, number, number];
export const rate = (x: number, n: number): Rate => [x / n, ...wilson(x, n)];

export interface Metrics {
  positives: number;
  negatives: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision?: Rate;
  recall?: Rate;
  fpr?: Rate;
  f1?: number;
  /** Detection rate when the score threshold keeps the false-positive rate at or below 1% / 0.1% (null when no threshold does). */
  tprAtFpr1?: { tpr: number; fpr: number; threshold: number } | null;
  tprAtFpr01?: { tpr: number; fpr: number; threshold: number } | null;
  /** Precision of the medium+ operating point if positives made up 5%, 1% or 0.1% of traffic. */
  precisionAtPrevalence?: Record<string, number>;
  costUs: { mean: number; p95: number };
}

export function metrics(rows: readonly Scored[]): Metrics {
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
  if (pos.length > 0) m.recall = rate(tp, pos.length);
  if (neg.length > 0) m.fpr = rate(fp, neg.length);
  if (pos.length > 0 && tp + fp > 0) m.precision = rate(tp, tp + fp);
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

/** Counts of samples per integer score 0-100. */
export function histogram(scores: Iterable<number>): Int32Array {
  const h = new Int32Array(101);
  for (const s of scores) h[Math.max(0, Math.min(100, Math.round(s)))] = (h[Math.max(0, Math.min(100, Math.round(s)))] ?? 0) + 1;
  return h;
}

/**
 * Average precision of ranking by the 0-100 score, from score histograms of the
 * positives and negatives. Equal scores are one step (no order inside a tie),
 * as in scikit-learn's `average_precision_score`.
 */
export function averagePrecision(pos: Int32Array, neg: Int32Array): number {
  const total = pos.reduce((s, x) => s + x, 0);
  if (total === 0) return Number.NaN;
  let tp = 0;
  let fp = 0;
  let ap = 0;
  for (let t = 100; t >= 0; t--) {
    const p = pos[t] ?? 0;
    const n = neg[t] ?? 0;
    if (p + n === 0) continue;
    tp += p;
    fp += n;
    ap += (p / total) * (tp / (tp + fp));
  }
  return ap;
}

/** Mean of `values` with a 95% percentile-bootstrap interval (seeded, so runs repeat exactly). */
export function bootstrapMean(values: readonly number[], rounds = 2000, seed = 0x5afe7ca7): Rate {
  const n = values.length;
  const mean = values.reduce((s, x) => s + x, 0) / n;
  if (n < 2) return [mean, Number.NaN, Number.NaN];
  let state = seed >>> 0;
  const next = (): number => {
    // mulberry32
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const means: number[] = [];
  for (let r = 0; r < rounds; r++) {
    let s = 0;
    for (let i = 0; i < n; i++) s += values[Math.floor(next() * n)] as number;
    means.push(s / n);
  }
  means.sort((a, b) => a - b);
  return [mean, means[Math.floor(0.025 * (rounds - 1))] as number, means[Math.ceil(0.975 * (rounds - 1))] as number];
}

export const pct = (x: number | undefined, d = 1): string => (x === undefined || Number.isNaN(x) ? 'n/a' : `${(x * 100).toFixed(d)}%`);
export const ci = (v: Rate | undefined, d = 1): string => (v ? `${pct(v[0], d)} (${pct(v[1], d)}–${pct(v[2], d)})` : 'n/a');
