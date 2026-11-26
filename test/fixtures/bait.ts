// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Regular-expression backtracking bait: long repetitive inputs that make
// super-linear patterns slow. Used by the robustness test (full size), the
// golden outputs (scaled down) and `pnpm run bench:perf` (full size, timed).

import { RLO, ZWSP } from '../helpers.ts';

/** `[name, repeated unit, repetitions at full size, tail, head]`. */
const SPEC: ReadonlyArray<readonly [string, string, number, string, string?]> = [
  ['a-', 'a-', 40_000, ''],
  ['win + ', 'win + ', 15_000, 'x'],
  ['curl ', 'curl ', 15_000, '| x'],
  ['1 ', '1 ', 40_000, ''],
  ['a.', 'a.', 40_000, ''],
  ['\\\\a', '\\\\a', 20_000, ''],
  ['spaces', ' ', 90_000, 'x'],
  ['newlines', '\n', 90_000, 'x'],
  ['[char]1+', '[char]1+', 10_000, ''],
  ['eyJ', 'eyJ', 30_000, ''],
  ['ghp_', 'ghp_', 20_000, ''],
  ['sk-', 'sk-', 30_000, ''],
  ['@a', '@a', 40_000, ''],
  ['0', '0', 90_000, ''],
  ['A', 'A', 90_000, ''],
  ['= ', '= ', 40_000, ''],
  ['%TEMP%', '%TEMP%', 15_000, ''],
  ['start ', 'start ', 15_000, ''],
  ['password=', 'password=', 10_000, ''],
  ['BEGIN PRIVATE KEY', '-----BEGIN PRIVATE KEY-----', 3000, ''],
  ['bidi + zero-width', `${RLO}${ZWSP}`, 4000, ''],
  ['http://a.b/', 'http://a.b/', 6000, ''],
  ['xn--', 'xn--', 20_000, ''],
  // End-anchored runs (`/x+$/`) that V8 retries from every start position (quadratic before 0.1.2).
  ['host made of dots', '.', 90_000, 'b.com/', 'http://a'],
  ['Bing link with = padding', '=', 50_000, 'x', 'https://www.bing.com/ck/a?u=a1'],
  ['links ending in dots', `http://a.example/${'.'.repeat(2040)}x `, 45, ''],
  ['name with inner spaces', ' ', 3000, 'b.exe', 'a'],
];

/** A named bait input. */
export interface Bait {
  name: string;
  text: string;
}

/** The bait inputs; `scale` shrinks the repetition counts (1 = full size, about 30-100 KB each). */
export function regexBait(scale = 1): Bait[] {
  return SPEC.map(([name, unit, n, tail, head = '']) => ({ name, text: head + unit.repeat(Math.max(1, Math.round(n * scale))) + tail }));
}
