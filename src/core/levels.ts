// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import type { RiskLevel } from '../types.ts';

/** All risk levels from least to most severe. */
export const RISK_LEVELS: readonly RiskLevel[] = Object.freeze(['safe', 'low', 'medium', 'high', 'critical']);

const RANK: Readonly<Record<RiskLevel, number>> = { safe: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** True when `value` is one of the five risk levels. */
export function isRiskLevel(value: unknown): value is RiskLevel {
  return typeof value === 'string' && Object.hasOwn(RANK, value);
}

/** Numeric rank of a level: safe 0, low 1, medium 2, high 3, critical 4. */
export function levelRank(level: RiskLevel): number {
  return RANK[level] ?? 0;
}

/** Sort comparator: negative when `a` is less severe than `b`. */
export function compareLevels(a: RiskLevel, b: RiskLevel): number {
  return levelRank(a) - levelRank(b);
}

/** The most severe of the given levels (`safe` when called with none). */
export function maxLevel(...levels: RiskLevel[]): RiskLevel {
  let best: RiskLevel = 'safe';
  for (const l of levels) if (levelRank(l) > levelRank(best)) best = l;
  return best;
}

/** True when `level` is at least as severe as `min`. */
export function isAtLeast(level: RiskLevel, min: RiskLevel): boolean {
  return levelRank(level) >= levelRank(min);
}

/**
 * Score thresholds. A verdict's level is the band its score falls in:
 * `safe` 0-9, `low` 10-29, `medium` 30-54, `high` 55-79, `critical` 80-100.
 */
export const LEVEL_THRESHOLDS: Readonly<{ low: number; medium: number; high: number; critical: number }> =
  Object.freeze({ low: 10, medium: 30, high: 55, critical: 80 });

/** Inclusive weight band for each severity. Rule weights must sit inside their severity's band. */
export const WEIGHT_BANDS: Readonly<Record<RiskLevel, readonly [number, number]>> = Object.freeze({
  safe: [0, 9],
  low: [10, 29],
  medium: [30, 54],
  high: [55, 79],
  critical: [80, 100],
});

/** Weight used when a rule does not set one. */
export const DEFAULT_WEIGHTS: Readonly<Record<RiskLevel, number>> = Object.freeze({
  safe: 0,
  low: 15,
  medium: 35,
  high: 60,
  critical: 85,
});

/** Map a 0-100 score to a level using {@link LEVEL_THRESHOLDS}. */
export function levelFromScore(score: number): RiskLevel {
  if (!Number.isFinite(score) || score < LEVEL_THRESHOLDS.low) return 'safe';
  if (score < LEVEL_THRESHOLDS.medium) return 'low';
  if (score < LEVEL_THRESHOLDS.high) return 'medium';
  if (score < LEVEL_THRESHOLDS.critical) return 'high';
  return 'critical';
}

/**
 * Combine independent finding weights (0-100 each) with a "noisy OR":
 * `score = 100 * (1 - Π(1 - w/100))`. One finding keeps its own weight, several
 * weak signals add up with diminishing returns, and the result never exceeds 100.
 */
export function combineWeights(weights: Iterable<number>): number {
  let keep = 1;
  for (const w of weights) {
    const clamped = Math.min(100, Math.max(0, Number.isFinite(w) ? w : 0));
    keep *= 1 - clamped / 100;
  }
  return Math.round((1 - keep) * 100);
}
