// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { leetVariants } from './confusables.ts';

/**
 * Optimal-string-alignment (restricted Damerau-Levenshtein) distance with an
 * early exit: returns `max + 1` as soon as the distance must exceed `max`.
 */
export function osaDistance(a: string, b: string, max = 2): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  if (a === b) return 0;
  const n = a.length;
  const m = b.length;
  if (n > 128 || m > 128) return max + 1;
  if (bagDistance(a, b) > max) return max + 1;
  // Three reused rows (no allocation per call); the function is synchronous and not re-entrant.
  let prev2 = ROW_A;
  let prev = ROW_B;
  let cur = ROW_C;
  prev2.fill(0, 0, m + 1);
  for (let j = 0; j <= m; j++) prev[j] = j;
  for (let i = 1; i <= n; i++) {
    cur[0] = i;
    let rowMin = i;
    const ai = a.charCodeAt(i - 1);
    for (let j = 1; j <= m; j++) {
      const bj = b.charCodeAt(j - 1);
      const cost = ai === bj ? 0 : 1;
      let v = Math.min((prev[j] as number) + 1, (cur[j - 1] as number) + 1, (prev[j - 1] as number) + cost);
      if (i > 1 && j > 1 && ai === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === bj) v = Math.min(v, (prev2[j - 2] as number) + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    const t = prev2;
    prev2 = prev;
    prev = cur;
    cur = t;
  }
  const d = prev[m] as number;
  return d > max ? max + 1 : d;
}

const ROW_A = new Int32Array(130);
const ROW_B = new Int32Array(130);
const ROW_C = new Int32Array(130);
const BAG = new Int32Array(65536);

/**
 * Lower bound of the edit distance from character counts: an insertion, deletion or
 * substitution changes the counts by at most one in each direction and a transposition
 * not at all, so the distance is at least the larger of the surplus on either side.
 */
function bagDistance(a: string, b: string): number {
  for (let i = 0; i < a.length; i++) {
    const c = a.charCodeAt(i);
    BAG[c] = (BAG[c] as number) + 1;
  }
  for (let i = 0; i < b.length; i++) {
    const c = b.charCodeAt(i);
    BAG[c] = (BAG[c] as number) - 1;
  }
  let surplus = 0;
  let deficit = 0;
  // Positive counts belong to characters of `a` only; they are read and cleared here.
  for (let i = 0; i < a.length; i++) {
    const c = a.charCodeAt(i);
    const v = BAG[c] as number;
    if (v > 0) {
      surplus += v;
      BAG[c] = 0;
    }
  }
  // Every remaining non-zero count is negative and belongs to a character of `b`.
  for (let i = 0; i < b.length; i++) {
    const c = b.charCodeAt(i);
    const v = BAG[c] as number;
    if (v < 0) deficit -= v;
    BAG[c] = 0;
  }
  return Math.max(surplus, deficit);
}

const ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const KEY_POS: ReadonlyMap<string, readonly [number, number]> = (() => {
  const map = new Map<string, readonly [number, number]>();
  ROWS.forEach((row, r) => {
    for (let c = 0; c < row.length; c++) map.set(row[c] as string, [r, c]);
  });
  return map;
})();

/** True when two keys are next to each other on a QWERTY keyboard. */
export function keyboardAdjacent(a: string, b: string): boolean {
  const pa = KEY_POS.get(a);
  const pb = KEY_POS.get(b);
  if (!pa || !pb) return false;
  const [ra, ca] = pa;
  const [rb, cb] = pb;
  if (ra === rb) return Math.abs(ca - cb) === 1;
  if (Math.abs(ra - rb) !== 1) return false;
  // Staggered rows: a key touches the two keys above/below it.
  const upper = ra < rb ? ca : cb;
  const lower = ra < rb ? cb : ca;
  return lower === upper || lower === upper - 1;
}

const HOMOGLYPH_GROUPS: ReadonlyArray<string> = ['o0', 'l1i', 's5', 'e3', 'a4', 'g9q', 'b8', 'z2', 'uv'];

/** True when two ASCII characters are commonly confused when reading. */
function homoglyphPair(a: string, b: string): boolean {
  return HOMOGLYPH_GROUPS.some((g) => g.includes(a) && g.includes(b));
}

/** How a domain label imitates a brand label. */
export type TypoKind =
  | 'lookalike-chars'
  | 'hyphenated'
  | 'omission'
  | 'insertion'
  | 'repetition'
  | 'transposition'
  | 'homoglyph'
  | 'adjacent-key'
  | 'two-edits';

function deleteOneGives(longer: string, shorter: string): number {
  // Returns the index deleted from `longer` to obtain `shorter`, or -1.
  if (longer.length !== shorter.length + 1) return -1;
  let i = 0;
  while (i < shorter.length && longer[i] === shorter[i]) i++;
  return longer.slice(i + 1) === shorter.slice(i) ? i : -1;
}

/**
 * Decide whether `candidate` (a registrable-domain label such as "paypa1")
 * looks like a deliberate imitation of `brand` (such as "paypal").
 * Conservative by design: short brand names only match look-alike characters,
 * and substitutions must be visually similar or neighbouring keys.
 */
export function classifyTyposquat(candidate: string, brand: string, leet?: readonly string[]): TypoKind | undefined {
  if (candidate === brand || brand.length < 4 || candidate.length < 3) return undefined;
  if (candidate.includes('-') && candidate.replace(/-/g, '') === brand) return 'hyphenated';
  // Callers comparing one label against many brands pass `leet` (computed once) to avoid rework.
  if ((leet ?? leetVariants(candidate)).includes(brand)) return 'lookalike-chars';
  if (brand.length < 5) return undefined;

  if (candidate.length === brand.length - 1 && brand.length >= 6 && deleteOneGives(brand, candidate) >= 0) return 'omission';
  if (candidate.length === brand.length + 1) {
    const idx = deleteOneGives(candidate, brand);
    if (idx >= 0) {
      const inserted = candidate[idx];
      const repeated = inserted === candidate[idx - 1] || inserted === candidate[idx + 1];
      if (repeated) return 'repetition';
      if (brand.length >= 6) return 'insertion';
    }
  }
  if (candidate.length === brand.length) {
    const diffs: number[] = [];
    for (let i = 0; i < brand.length && diffs.length <= 2; i++) if (candidate[i] !== brand[i]) diffs.push(i);
    if (diffs.length === 2) {
      const [x, y] = diffs as [number, number];
      if (y === x + 1 && candidate[x] === brand[y] && candidate[y] === brand[x]) return 'transposition';
    } else if (diffs.length === 1) {
      const i = diffs[0] as number;
      const a = candidate[i] as string;
      const b = brand[i] as string;
      if (homoglyphPair(a, b)) return 'homoglyph';
      if (brand.length >= 6 && keyboardAdjacent(a, b)) return 'adjacent-key';
    }
  }
  if (brand.length >= 9 && osaDistance(candidate, brand, 2) <= 2) return 'two-edits';
  return undefined;
}
