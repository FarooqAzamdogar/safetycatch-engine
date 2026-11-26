// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Text helpers shared by all analyzers. Everything here treats input as hostile:
 * no assumptions about type, length, encoding or well-formed surrogates.
 */

/** Maximum number of UTF-16 code units any analyzer looks at (about 100 KB of ASCII). */
export const MAX_INPUT_CHARS = 100_000;

/** Coerce an unknown value to a string without ever throwing. */
export function toText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  try {
    const s = String(value);
    return typeof s === 'string' ? s : '';
  } catch {
    return '';
  }
}

/** Result of {@link capInput}. */
export interface Capped {
  text: string;
  truncated: boolean;
}

/** Cut `text` to at most `max` UTF-16 units without splitting a surrogate pair. */
export function capInput(value: unknown, max: number = MAX_INPUT_CHARS): Capped {
  const text = toText(value);
  if (text.length <= max) return { text, truncated: false };
  let end = max;
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  return { text: text.slice(0, end), truncated: true };
}

/**
 * Characters that render as nothing (or reorder text) and are used to hide or
 * disguise content: zero-width characters, bidi controls, soft hyphen, word
 * joiner, invisible Hangul fillers, Mongolian vowel separator, BOM and Unicode
 * "tag" characters (used for ASCII smuggling).
 */
const INVISIBLE_RE =
  /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\uffa0]|\udb40[\udc00-\udc7f]/g;
const BIDI_RE = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

/** True when the text contains bidi override/embedding/isolate controls. */
export function hasBidiControls(text: string): boolean {
  return BIDI_RE.test(text);
}

/** Count invisible characters (see {@link stripInvisible}). */
export function countInvisible(text: string): number {
  INVISIBLE_RE.lastIndex = 0;
  let n = 0;
  while (INVISIBLE_RE.exec(text) !== null) n++;
  return n;
}

/** Remove invisible and bidi-control characters. */
export function stripInvisible(text: string): string {
  return text.replace(INVISIBLE_RE, '');
}

const SPACE_LIKE = /[\s\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;

/** Result of {@link normalizeForMatch}. */
export interface Normalized {
  /** Lower-cased, NFKC-folded text with invisible characters removed and whitespace runs collapsed to one space. */
  text: string;
  /** `map[i]` is the index in the original string of normalized code unit `i`. */
  map: number[];
}

/**
 * Normalize text for phrase matching while remembering where each character came
 * from, so matches can be reported as spans in the original text. ASCII takes a
 * fast path; other characters are NFKC-folded one code point at a time.
 */
export function normalizeForMatch(input: string): Normalized {
  const out: string[] = [];
  const map: number[] = [];
  let lastWasSpace = true; // trims leading whitespace
  let i = 0;
  const len = input.length;
  while (i < len) {
    const code = input.charCodeAt(i);
    let cp = code;
    let width = 1;
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = (code - 0xd800) * 0x400 + (next - 0xdc00) + 0x10000;
        width = 2;
      }
    }
    if (cp < 0x80) {
      if (cp === 0x20 || cp === 0x09 || cp === 0x0a || cp === 0x0d || cp === 0x0b || cp === 0x0c) {
        if (!lastWasSpace) {
          out.push(' ');
          map.push(i);
          lastWasSpace = true;
        }
      } else if (cp >= 0x41 && cp <= 0x5a) {
        out.push(String.fromCharCode(cp + 32));
        map.push(i);
        lastWasSpace = false;
      } else if (cp >= 0x20) {
        out.push(input[i] as string);
        map.push(i);
        lastWasSpace = false;
      }
      i += width;
      continue;
    }
    const ch = input.slice(i, i + width);
    INVISIBLE_RE.lastIndex = 0;
    if (INVISIBLE_RE.test(ch)) {
      i += width;
      continue;
    }
    if (SPACE_LIKE.test(ch)) {
      if (!lastWasSpace) {
        out.push(' ');
        map.push(i);
        lastWasSpace = true;
      }
      i += width;
      continue;
    }
    let folded: string;
    try {
      folded = ch.normalize('NFKC').toLowerCase();
    } catch {
      folded = ch;
    }
    // Turkish capital dotted I lower-cases to "i" plus a combining dot; match it as plain "i".
    if (folded.length === 2 && folded.charCodeAt(1) === 0x307) folded = folded[0] as string;
    for (let k = 0; k < folded.length; k++) {
      out.push(folded[k] as string);
      map.push(i);
    }
    lastWasSpace = false;
    i += width;
  }
  if (out.length > 0 && out[out.length - 1] === ' ') {
    out.pop();
    map.pop();
  }
  return { text: out.join(''), map };
}

/** Convert a span in normalized text back to a span in the original text. */
export function mapSpan(norm: Normalized, original: string, start: number, end: number): [number, number] | undefined {
  if (start < 0 || end <= start || end > norm.map.length) return undefined;
  const s = norm.map[start];
  const lastIdx = norm.map[end - 1];
  if (s === undefined || lastIdx === undefined) return undefined;
  const code = original.charCodeAt(lastIdx);
  const w = code >= 0xd800 && code <= 0xdbff ? 2 : 1;
  return [s, Math.min(original.length, lastIdx + w)];
}

/**
 * Make attacker-controlled text safe to show in a warning: invisible and bidi
 * characters become visible `<U+XXXX>` markers, long whitespace runs are
 * summarised, control characters are dropped, and the result is shortened.
 */
export function safeEvidence(value: string, max = 120, trim = true): string {
  let s = value.replace(INVISIBLE_RE, (m) => {
    const cp = m.codePointAt(0) ?? 0;
    return `<U+${cp.toString(16).toUpperCase().padStart(4, '0')}>`;
  });
  s = s.replace(/[ \t\u00a0\u2000-\u200a\u202f\u205f\u3000]{6,}/g, (m) => ` <${m.length} spaces> `);
  s = s.replace(/(?:\r?\n){3,}/g, (m) => ` <${m.split('\n').length - 1} line breaks> `);
  s = s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, '');
  s = s.replace(/\r?\n/g, ' ');
  if (s.length > max) {
    let end = max - 1;
    const code = s.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) end -= 1;
    s = s.slice(0, end) + '…';
  }
  return trim ? s.trim() : s;
}

/**
 * Code-point ranges treated as "word characters": digits, underscore and the
 * letters and combining marks of the scripts our phrase patterns use (Latin,
 * Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari, Bengali, Tamil, Thai,
 * Latin/Greek extended, kana, CJK, Hangul). Explicit ranges compile 20-40 times
 * faster than `\p{L}\p{M}\p{N}` classes, which cost about 7 ms per regex in V8
 * and made the first call of some analyzers take seconds.
 */
export const WORD_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a], [0xaa, 0xaa], [0xb5, 0xb5], [0xba, 0xba], [0xc0, 0xd6],
  [0xd8, 0xf6], [0xf8, 0x2ff], [0x300, 0x36f], [0x370, 0x3ff], [0x400, 0x52f], [0x531, 0x587], [0x591, 0x5f4],
  [0x600, 0x6ff], [0x750, 0x77f], [0x8a0, 0x8ff], [0x900, 0x97f], [0x980, 0x9ff], [0xb80, 0xbff], [0xe00, 0xe7f],
  [0x1e00, 0x1fff], [0x3040, 0x30ff], [0x3400, 0x4dbf], [0x4e00, 0x9fff], [0xac00, 0xd7af],
];

const esc = (cp: number): string => `${'\\'}u${cp.toString(16).padStart(4, '0')}`;

/** Regex character-class source for BMP code-point ranges (escapes built from numbers). */
export function charClass(ranges: ReadonlyArray<readonly [number, number]>, negate = false): string {
  return `[${negate ? '^' : ''}${ranges.map(([a, b]) => (a === b ? esc(a) : `${esc(a)}-${esc(b)}`)).join('')}]`;
}

/** Regex character class (source text) for {@link WORD_RANGES}. */
export const WORD_CLASS: string = charClass(WORD_RANGES);

// "Not preceded by a word character, or not followed by one." This equals `\b`
// wherever one side of the boundary is a word character, which is how every rule
// uses `\b` (at the start or end of a word), and needs half the character classes
// of the general form, so it compiles (and tiers up to native code) faster.
const SCRIPT_BOUNDARY = `(?:(?<!${WORD_CLASS})|(?!${WORD_CLASS}))`;

/**
 * Compile a phrase pattern with a script-aware `\b`. JavaScript's `\b` only
 * knows ASCII letters, which breaks for Cyrillic, Arabic or Devanagari text.
 * Every `\b` in `source` is replaced by a boundary that treats the letters,
 * marks and digits in {@link WORD_RANGES} as word characters. The `u` flag is
 * added only when the source needs it (`\p{...}` or `\u{...}`), because Unicode
 * property classes are slow to compile.
 */
export function rx(source: string, flags = ''): RegExp {
  const replaced = source.replace(/\\b/g, SCRIPT_BOUNDARY);
  const needsUnicode = /\\[pPu]\{/.test(source);
  const f = needsUnicode && !flags.includes('u') ? `${flags}u` : flags;
  return new RegExp(replaced, f);
}

/** First match of `re` in `text` as `{ index, text }`, resetting `lastIndex` for global regexes. */
export function firstMatch(re: RegExp, text: string): { index: number; text: string } | undefined {
  re.lastIndex = 0;
  const m = re.exec(text);
  re.lastIndex = 0;
  if (!m) return undefined;
  return { index: m.index, text: m[0] };
}

/** Return a global copy of a regex (cached per source+flags). */
const globalCache = new Map<string, RegExp>();
export function globalize(re: RegExp): RegExp {
  if (re.flags.includes('g')) return re;
  const key = `${re.source}/${re.flags}`;
  let g = globalCache.get(key);
  if (!g) {
    g = new RegExp(re.source, re.flags + 'g');
    globalCache.set(key, g);
  }
  return g;
}

/** All non-overlapping matches of `re` (at most `limit`). */
export function allMatches(re: RegExp, text: string, limit = 200): RegExpExecArray[] {
  const g = globalize(re);
  g.lastIndex = 0;
  const out: RegExpExecArray[] = [];
  let m: RegExpExecArray | null;
  while ((m = g.exec(text)) !== null && out.length < limit) {
    out.push(m);
    if (m[0].length === 0) g.lastIndex++;
  }
  g.lastIndex = 0;
  return out;
}
