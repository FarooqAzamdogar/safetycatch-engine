// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Look-alike character handling for homograph detection.
 *
 * The confusable table is a small hand-picked subset of the characters most
 * used in IDN homograph attacks (Cyrillic, Greek, Armenian and Latin
 * look-alikes of ASCII letters). It is not the full Unicode confusables.txt;
 * see ROADMAP.md for the plan to generate a larger table.
 */

import { charClass } from './text.ts';

const CONFUSABLE_PAIRS: ReadonlyArray<readonly [string, string]> = [
  // Cyrillic lower case
  ['а', 'a'], ['в', 'b'], ['г', 'r'], ['е', 'e'], ['ё', 'e'], ['к', 'k'], ['м', 'm'], ['н', 'h'], ['о', 'o'],
  ['п', 'n'], ['р', 'p'], ['с', 'c'], ['т', 't'], ['у', 'y'], ['х', 'x'], ['ь', 'b'], ['ѕ', 's'], ['і', 'i'],
  ['ї', 'i'], ['ј', 'j'], ['ԁ', 'd'], ['һ', 'h'], ['ӏ', 'l'], ['ԛ', 'q'], ['ԝ', 'w'], ['ү', 'y'], ['ҽ', 'e'],
  ['ԍ', 'g'], ['ɡ', 'g'],
  // Cyrillic upper case (text, not host names, can contain these)
  ['А', 'a'], ['В', 'b'], ['Е', 'e'], ['К', 'k'], ['М', 'm'], ['Н', 'h'], ['О', 'o'], ['Р', 'p'], ['С', 'c'],
  ['Т', 't'], ['Х', 'x'], ['У', 'y'], ['Ѕ', 's'], ['І', 'i'], ['Ј', 'j'], ['Ԛ', 'q'], ['Ԝ', 'w'], ['Һ', 'h'],
  ['Ӏ', 'l'],
  // Greek
  ['α', 'a'], ['ο', 'o'], ['ρ', 'p'], ['ν', 'v'], ['ι', 'i'], ['κ', 'k'], ['τ', 't'], ['υ', 'u'], ['χ', 'x'],
  ['γ', 'y'], ['ε', 'e'], ['η', 'n'], ['ω', 'w'], ['ϲ', 'c'], ['ϳ', 'j'], ['ϐ', 'b'], ['Α', 'a'], ['Β', 'b'],
  ['Ε', 'e'], ['Ζ', 'z'], ['Η', 'h'], ['Ι', 'i'], ['Κ', 'k'], ['Μ', 'm'], ['Ν', 'n'], ['Ο', 'o'], ['Ρ', 'p'],
  ['Τ', 't'], ['Υ', 'y'], ['Χ', 'x'],
  // Armenian
  ['օ', 'o'], ['ս', 'u'], ['ց', 'g'], ['զ', 'q'], ['հ', 'h'], ['ո', 'n'], ['ա', 'w'],
  // Latin look-alikes and small capitals
  ['ı', 'i'], ['ɩ', 'i'], ['ł', 'l'], ['ƚ', 'l'], ['ɫ', 'l'], ['ŀ', 'l'], ['ʟ', 'l'], ['ɑ', 'a'], ['ᴄ', 'c'],
  ['ᴏ', 'o'], ['ᴠ', 'v'], ['ᴡ', 'w'], ['ᴢ', 'z'], ['ɴ', 'n'], ['ʀ', 'r'], ['ꜱ', 's'], ['ʏ', 'y'], ['ȷ', 'j'],
  ['ø', 'o'], ['đ', 'd'], ['ħ', 'h'], ['ŧ', 't'], ['ƀ', 'b'], ['ɨ', 'i'], ['ʉ', 'u'], ['ɵ', 'o'], ['æ', 'ae'],
  ['œ', 'oe'], ['℮', 'e'],
  // Dashes that look like a hyphen
  ['‐', '-'], ['‑', '-'], ['‒', '-'], ['\u2013', '-'], ['\u2014', '-'], ['\u2015', '-'], ['−', '-'],
];

const CONFUSABLE_MAP: ReadonlyMap<string, string> = new Map(CONFUSABLE_PAIRS);

/** Number of entries in the confusable table (for docs and tests). */
export const CONFUSABLE_COUNT: number = CONFUSABLE_MAP.size;

// Combining-mark blocks (explicit ranges: much cheaper to compile than \p{M}).
const MARKS_RE = new RegExp(charClass([[0x300, 0x36f], [0x483, 0x489], [0x1ab0, 0x1aff], [0x1dc0, 0x1dff], [0x20d0, 0x20ff], [0xfe20, 0xfe2f]]), 'g');

/**
 * Map a string to its ASCII "skeleton": decompose accents, drop combining
 * marks, replace known look-alike characters with the ASCII letter they imitate
 * and lower-case. Two strings with the same skeleton look alike.
 */
export function skeleton(text: string): string {
  let decomposed: string;
  try {
    decomposed = text.normalize('NFKD').replace(MARKS_RE, '');
  } catch {
    decomposed = text;
  }
  let out = '';
  for (const ch of decomposed) {
    const mapped = CONFUSABLE_MAP.get(ch);
    out += mapped ?? ch.toLowerCase();
  }
  return out;
}

/** True when the character has a look-alike mapping to ASCII. */
export function isConfusableChar(ch: string): boolean {
  return CONFUSABLE_MAP.has(ch);
}

// Script blocks as code-point ranges. A table lookup replaces 17 `\p{Script=...}`
// regular expressions that were expensive to compile at start-up.
const SCRIPT_RANGES: ReadonlyArray<readonly [string, number, number]> = [
  ['Latin', 0xaa, 0xaa], ['Latin', 0xba, 0xba], ['Latin', 0xc0, 0xd6], ['Latin', 0xd8, 0xf6], ['Latin', 0xf8, 0x2af],
  ['Latin', 0x1d00, 0x1d7f], ['Latin', 0x1e00, 0x1eff], ['Latin', 0x2c60, 0x2c7f], ['Latin', 0xa720, 0xa7ff],
  ['Latin', 0xab30, 0xab6f], ['Latin', 0xff21, 0xff3a], ['Latin', 0xff41, 0xff5a],
  ['Greek', 0x370, 0x3ff], ['Greek', 0x1f00, 0x1fff],
  ['Cyrillic', 0x400, 0x52f], ['Cyrillic', 0x1c80, 0x1c8f], ['Cyrillic', 0x2de0, 0x2dff], ['Cyrillic', 0xa640, 0xa69f],
  ['Armenian', 0x531, 0x58f], ['Hebrew', 0x591, 0x5ff],
  ['Arabic', 0x600, 0x6ff], ['Arabic', 0x750, 0x77f], ['Arabic', 0x8a0, 0x8ff], ['Arabic', 0xfb50, 0xfdff], ['Arabic', 0xfe70, 0xfeff],
  ['Devanagari', 0x900, 0x97f], ['Bengali', 0x980, 0x9ff], ['Tamil', 0xb80, 0xbff], ['Thai', 0xe00, 0xe7f],
  ['Georgian', 0x10a0, 0x10ff], ['Cherokee', 0x13a0, 0x13ff], ['Cherokee', 0xab70, 0xabbf],
  ['Hangul', 0x1100, 0x11ff], ['Hangul', 0x3130, 0x318f], ['Hangul', 0xac00, 0xd7af],
  ['Hiragana', 0x3040, 0x309f], ['Katakana', 0x30a0, 0x30ff], ['Katakana', 0x31f0, 0x31ff], ['Bopomofo', 0x3100, 0x312f],
  ['Han', 0x3400, 0x4dbf], ['Han', 0x4e00, 0x9fff], ['Han', 0xf900, 0xfaff], ['Han', 0x20000, 0x2ffff],
];
let letterRe: RegExp | undefined;

/** Script name of a single character, or `undefined` for digits, punctuation and combining marks. */
export function scriptOf(ch: string): string | undefined {
  const cp = ch.codePointAt(0) ?? 0;
  if (cp < 0x80) return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) ? 'Latin' : undefined;
  for (const [name, lo, hi] of SCRIPT_RANGES) if (cp >= lo && cp <= hi) return name;
  // Rare scripts: fall back to a Unicode letter test, compiled only if ever needed.
  letterRe ??= new RegExp('\\p{L}', 'u');
  return letterRe.test(ch) ? 'Other' : undefined;
}

/** Set of scripts used by the letters of `text`. */
export function scriptsOf(text: string): Set<string> {
  const set = new Set<string>();
  for (const ch of text) {
    const s = scriptOf(ch);
    if (s) set.add(s);
  }
  return set;
}

// Script combinations allowed by the Unicode "Highly Restrictive" profile (UTS #39).
const ALLOWED_MIXES: ReadonlyArray<ReadonlySet<string>> = [
  new Set(['Latin', 'Han', 'Hiragana', 'Katakana']),
  new Set(['Latin', 'Han', 'Bopomofo']),
  new Set(['Latin', 'Han', 'Hangul']),
];

/**
 * True when `text` mixes scripts in a way legitimate names rarely do,
 * for example Latin with Cyrillic ("pаypal" with a Cyrillic "а").
 */
export function isMixedScript(text: string): boolean {
  const scripts = scriptsOf(text);
  if (scripts.size <= 1) return false;
  return !ALLOWED_MIXES.some((allowed) => [...scripts].every((s) => allowed.has(s)));
}

/**
 * True when `text` is written entirely in one non-Latin script and every letter
 * imitates an ASCII letter (for example "аррӏе" in Cyrillic, which reads as "apple").
 */
export function isWholeScriptConfusable(text: string): boolean {
  const scripts = scriptsOf(text);
  if (scripts.size !== 1 || scripts.has('Latin')) return false;
  let letters = 0;
  for (const ch of text) {
    if (!scriptOf(ch)) continue;
    letters++;
    if (!CONFUSABLE_MAP.has(ch)) return false;
  }
  return letters >= 2;
}

const LEET: Readonly<Record<string, string>> = { '0': 'o', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g', '@': 'a', $: 's', '|': 'l' };

/**
 * Variants of an ASCII label with common look-alike swaps undone:
 * digits for letters (0→o, 1→l or i, 3→e...), "rn"→"m", "vv"→"w", "cl"→"d".
 * Used only to compare against brand names.
 */
export function leetVariants(label: string): string[] {
  let base = '';
  for (const ch of label) base += LEET[ch] ?? ch;
  const out = new Set<string>();
  for (const one of ['l', 'i']) {
    const v = base.replace(/1/g, one);
    out.add(v);
    out.add(v.replace(/rn/g, 'm').replace(/vv/g, 'w'));
    out.add(v.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd'));
  }
  return [...out];
}
