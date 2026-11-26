// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Text helpers shared by all analyzers. Everything here treats input as hostile:
 * no assumptions about type, length, encoding or well-formed surrogates.
 */

/** Maximum number of UTF-16 code units any analyzer looks at (about 100 KB of ASCII). */
export const MAX_INPUT_CHARS = 100_000;

/** Coerce an unknown value to a string without ever throwing. */
function toText(value: unknown): string {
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

/** True for the characters JavaScript's `\s` matches (white space and line terminators). */
export function isJsSpace(code: number): boolean {
  if (code <= 0x20) return code === 0x20 || (code >= 0x09 && code <= 0x0d);
  if (code < 0xa0) return false;
  return (
    code === 0xa0 || code === 0x1680 || (code >= 0x2000 && code <= 0x200a) || code === 0x2028 || code === 0x2029 ||
    code === 0x202f || code === 0x205f || code === 0x3000 || code === 0xfeff
  );
}

/**
 * `s` without its trailing run of characters for which `drop` is true. This is the
 * linear-time form of `s.replace(/[...]+$/, '')`: V8 retries such a pattern from
 * every position of a long run that does not reach the end, which is quadratic
 * (a 90,000-character host name took 13 seconds in 0.1.1).
 */
export function trimEndWhile(s: string, drop: (code: number) => boolean): string {
  let end = s.length;
  while (end > 0 && drop(s.charCodeAt(end - 1))) end--;
  return end === s.length ? s : s.slice(0, end);
}

/** Code points removed by {@link stripInvisible} (the class of `INVISIBLE_RE`), as a numeric test. */
function isInvisibleBmp(code: number): boolean {
  return (
    code === 0xad || code === 0x34f || code === 0x61c || code === 0x115f || code === 0x1160 || code === 0x17b4 ||
    code === 0x17b5 || code === 0x180e || (code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x2064) || (code >= 0x2066 && code <= 0x206f) || code === 0x3164 || code === 0xfeff ||
    code === 0xffa0
  );
}

/** Non-ASCII white space (JavaScript `\s` plus the extra spaces normalisation collapses), BMP only. */
function isWideSpace(code: number): boolean {
  return (
    code === 0xa0 || code === 0x1680 || (code >= 0x2000 && code <= 0x200a) || code === 0x2028 || code === 0x2029 ||
    code === 0x202f || code === 0x205f || code === 0x3000
  );
}

/** Result of {@link normalizeForMatch}. */
export interface Normalized {
  /** Lower-cased, NFKC-folded text with invisible characters removed and whitespace runs collapsed to one space. */
  text: string;
  /** `map[i]` is the index in the original string of normalized code unit `i`. */
  map: ArrayLike<number>;
}

/**
 * Normalize text for phrase matching while remembering where each character came
 * from, so matches can be reported as spans in the original text. ASCII takes a
 * fast path; other characters are NFKC-folded one code point at a time, except
 * that a run of non-ASCII characters which is already in NFKC form and whose
 * lower-case form has the same length is lower-cased in one step (the result is
 * identical; 0.1.2 made this function 10-40 times faster on long text).
 */
export function normalizeForMatch(input: string): Normalized {
  const len = input.length;
  let out = new Uint16Array(len + 16);
  let map = new Int32Array(len + 16);
  let n = 0;
  const grow = (extra: number): void => {
    if (n + extra <= out.length) return;
    const size = Math.max(out.length * 2, n + extra + 16);
    const o = new Uint16Array(size);
    o.set(out.subarray(0, n));
    const m = new Int32Array(size);
    m.set(map.subarray(0, n));
    out = o;
    map = m;
  };
  // Most text is already in NFKC form. Then every character is its own NFKC form, and when
  // lower-casing keeps the length (no dotted capital I) and there is no capital sigma (whose
  // lower case depends on context), the whole-string lower case equals the per-character one.
  let lowerAll: string | undefined;
  try {
    // Pure ASCII text never reaches the non-ASCII path, so it needs neither call.
    if (/[^\x00-\x7f]/.test(input) && !input.includes(String.fromCharCode(0x3a3)) && input.normalize('NFKC') === input) {
      const l = input.toLowerCase();
      if (l.length === len) lowerAll = l;
    }
  } catch {
    lowerAll = undefined;
  }
  let lastWasSpace = true; // trims leading whitespace
  let i = 0;
  while (i < len) {
    const code = input.charCodeAt(i);
    if (code < 0x80) {
      if (n + 2 > out.length) grow(2);
      if (code === 0x20 || (code >= 0x09 && code <= 0x0d)) {
        if (!lastWasSpace) {
          out[n] = 0x20;
          map[n++] = i;
          lastWasSpace = true;
        }
      } else if (code >= 0x20) {
        out[n] = code >= 0x41 && code <= 0x5a ? code + 32 : code;
        map[n++] = i;
        lastWasSpace = false;
      }
      i++;
      continue;
    }
    let width = 1;
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) width = 2;
    }
    if (width === 1 ? isInvisibleBmp(code) : code === 0xdb40 && input.charCodeAt(i + 1) <= 0xdc7f) {
      i += width; // invisible character or Unicode tag character
      continue;
    }
    if (width === 1 && isWideSpace(code)) {
      if (!lastWasSpace) {
        grow(1);
        out[n] = 0x20;
        map[n++] = i;
        lastWasSpace = true;
      }
      i++;
      continue;
    }
    if (lowerAll !== undefined) {
      grow(2);
      out[n] = lowerAll.charCodeAt(i);
      map[n++] = i;
      if (width === 2) {
        out[n] = lowerAll.charCodeAt(i + 1);
        map[n++] = i;
      }
      lastWasSpace = false;
      i += width;
      continue;
    }
    // Run of ordinary non-ASCII characters starting here.
    let j = i + width;
    while (j < len) {
      const c = input.charCodeAt(j);
      if (c < 0x80 || isInvisibleBmp(c) || isWideSpace(c) || c === 0x3a3) break; // 0x3a3: capital sigma (context-dependent lower case)
      if (c >= 0xd800 && c <= 0xdbff && j + 1 < len) {
        const d = input.charCodeAt(j + 1);
        if (d >= 0xdc00 && d <= 0xdfff) {
          if (c === 0xdb40 && d <= 0xdc7f) break;
          j += 2;
          continue;
        }
      }
      j++;
    }
    if (j - i > 1 && code !== 0x3a3) {
      const run = input.slice(i, j);
      let ok = false;
      try {
        ok = run.normalize('NFKC') === run;
      } catch {
        ok = false;
      }
      const lower = ok ? run.toLowerCase() : '';
      if (ok && lower.length === run.length) {
        grow(run.length);
        for (let k = 0; k < run.length; k++) {
          out[n] = lower.charCodeAt(k);
          // Both halves of a surrogate pair map to the pair's first unit, as in the per-character path.
          const c = run.charCodeAt(k);
          map[n++] = c >= 0xdc00 && c <= 0xdfff && k > 0 && run.charCodeAt(k - 1) >= 0xd800 && run.charCodeAt(k - 1) <= 0xdbff ? i + k - 1 : i + k;
        }
        lastWasSpace = false;
        i = j;
        continue;
      }
    }
    const ch = input.slice(i, i + width);
    let folded: string;
    try {
      folded = ch.normalize('NFKC').toLowerCase();
    } catch {
      folded = ch;
    }
    // Turkish capital dotted I lower-cases to "i" plus a combining dot; match it as plain "i".
    if (folded.length === 2 && folded.charCodeAt(1) === 0x307) folded = folded[0] as string;
    grow(folded.length);
    for (let k = 0; k < folded.length; k++) {
      out[n] = folded.charCodeAt(k);
      map[n++] = i;
    }
    lastWasSpace = false;
    i += width;
  }
  if (n > 0 && out[n - 1] === 0x20) n--;
  let text = '';
  for (let k = 0; k < n; k += 8192) text += String.fromCharCode.apply(null, out.subarray(k, Math.min(n, k + 8192)) as unknown as number[]);
  return { text, map: map.subarray(0, n) };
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
const WORD_RANGES: ReadonlyArray<readonly [number, number]> = [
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
