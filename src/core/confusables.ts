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

const MARKS_RE = /\p{M}/gu;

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

const SCRIPT_TESTS: ReadonlyArray<readonly [string, RegExp]> = [
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Georgian', /\p{Script=Georgian}/u],
  ['Cherokee', /\p{Script=Cherokee}/u],
  ['Han', /\p{Script=Han}/u],
  ['Hiragana', /\p{Script=Hiragana}/u],
  ['Katakana', /\p{Script=Katakana}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Bopomofo', /\p{Script=Bopomofo}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
  ['Devanagari', /\p{Script=Devanagari}/u],
  ['Bengali', /\p{Script=Bengali}/u],
  ['Tamil', /\p{Script=Tamil}/u],
  ['Thai', /\p{Script=Thai}/u],
];
const LETTER_RE = /\p{L}/u;

/** Script name of a single character, or `undefined` for digits, punctuation and marks. */
export function scriptOf(ch: string): string | undefined {
  const cp = ch.codePointAt(0) ?? 0;
  if (cp < 0x80) return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) ? 'Latin' : undefined;
  if (!LETTER_RE.test(ch)) return undefined;
  for (const [name, re] of SCRIPT_TESTS) if (re.test(ch)) return name;
  return 'Other';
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
