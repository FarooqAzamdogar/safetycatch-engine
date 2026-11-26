// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Literal pre-filters for regular expressions.
 *
 * {@link requiredLiterals} reads a pattern's source and returns strings of
 * which every possible match contains at least one, for example `["verify"]`
 * for `\bverify (?:you are|that you are) human\b`. When none of them occurs in
 * the text, the pattern cannot match and is skipped: an `indexOf` scan costs a
 * small fraction of running (and first compiling) the regular expression.
 *
 * The analysis is conservative. Anything it does not fully understand (a
 * backreference, a large character class, an unknown escape) counts as "any
 * text", and when no useful literal remains the pattern gets no pre-filter and
 * always runs. For case-insensitive patterns only ASCII characters become
 * literals (in lower case) and the text must be lower-cased before checking;
 * `iu` patterns get no pre-filter because Unicode case folding maps some
 * non-ASCII characters onto ASCII letters.
 */

/** Strings one of which every match contains (lower case for `i` patterns). */
export type Literals = readonly string[];

interface Info {
  /** Every string the node can match, when that set is small; otherwise `null`. */
  exact: string[] | null;
  /** Strings one of which every match contains; `null` when unknown. */
  req: string[] | null;
  /**
   * Independent required sets ("clauses"): every match contains a string from each
   * of them. Defaults to `[req]`. A sequence needs all of its parts, so its clauses
   * are the union of its parts' clauses.
   */
  all?: string[][];
}

/** The clauses of a node (see {@link Info.all}). */
function clausesOf(info: Info): string[][] {
  return info.all ?? (nonEmpty(info.req) ? [info.req] : []);
}

const MAX_SET = 16;
const MAX_LIT = 40;
const ANY: Info = { exact: null, req: null };
const EMPTY: Info = { exact: [''], req: null };

class Bail extends Error {}

/** Recursive-descent reader for the regular-expression syntax the rules use. */
class Reader {
  private i = 0;
  private readonly src: string;
  private readonly ci: boolean;
  private readonly unicode: boolean;

  constructor(src: string, flags: string) {
    this.src = src;
    this.ci = flags.includes('i');
    this.unicode = flags.includes('u') || flags.includes('v');
    if (flags.includes('v')) throw new Bail();
  }

  parse(): Info {
    const info = this.alternation();
    if (this.i !== this.src.length) throw new Bail();
    return info;
  }

  private peek(): string | undefined {
    return this.src[this.i];
  }

  private alternation(): Info {
    const branches = [this.sequence()];
    while (this.peek() === '|') {
      this.i++;
      branches.push(this.sequence());
    }
    return branches.length === 1 ? (branches[0] as Info) : alt(branches);
  }

  private sequence(): Info {
    const parts: Info[] = [];
    // Consecutive unquantified atoms that match one fixed string (most of a phrase pattern)
    // are joined here into one literal instead of being combined one character at a time.
    let text = '';
    while (this.i < this.src.length && this.peek() !== '|' && this.peek() !== ')') {
      const atom = this.atom();
      const q = this.quantified(atom);
      if (q === atom && atom.exact?.length === 1) {
        text += atom.exact[0];
        continue;
      }
      if (text) parts.push({ exact: [text], req: [text] });
      text = '';
      parts.push(q);
    }
    if (text) parts.push({ exact: [text], req: [text] });
    return seq(parts);
  }

  /** A literal character as an Info (case-folded for `i` patterns; non-ASCII is "any" there). */
  private char(c: string): Info {
    if (!this.ci) return { exact: [c], req: [c] };
    const code = c.charCodeAt(0);
    if (c.length !== 1 || code >= 0x80) return ANY;
    const lower = c.toLowerCase();
    return { exact: [lower], req: [lower] };
  }

  private atom(): Info {
    const c = this.src[this.i++] as string;
    switch (c) {
      case '^':
      case '$':
        return EMPTY;
      case '.':
        return ANY;
      case '(':
        return this.group();
      case '[':
        return this.charClass();
      case '\\':
        return this.escape(false);
      case '*':
      case '+':
      case '?':
        throw new Bail();
      case '{':
        if (this.unicode || /^\d+(?:,\d*)?\}/.test(this.src.slice(this.i))) throw new Bail();
        return this.char(c);
      default: {
        if (this.unicode) {
          const cp = this.src.codePointAt(this.i - 1) ?? 0;
          if (cp > 0xffff) {
            this.i++;
            return this.char(String.fromCodePoint(cp));
          }
        }
        return this.char(c);
      }
    }
  }

  private group(): Info {
    let kind = 'capture';
    if (this.src.startsWith('?:', this.i)) {
      kind = 'plain';
      this.i += 2;
    } else if (this.src.startsWith('?=', this.i) || this.src.startsWith('?!', this.i)) {
      kind = 'look';
      this.i += 2;
    } else if (this.src.startsWith('?<=', this.i) || this.src.startsWith('?<!', this.i)) {
      kind = 'look';
      this.i += 3;
    } else if (this.src.startsWith('?<', this.i)) {
      const close = this.src.indexOf('>', this.i);
      if (close < 0) throw new Bail();
      this.i = close + 1;
    } else if (this.peek() === '?') {
      throw new Bail(); // modifiers such as (?i:...)
    }
    const inner = this.alternation();
    if (this.src[this.i++] !== ')') throw new Bail();
    return kind === 'look' ? EMPTY : inner;
  }

  private charClass(): Info {
    let negate = false;
    if (this.peek() === '^') {
      negate = true;
      this.i++;
    }
    const chars: string[] = [];
    let unknown = false;
    let first = true;
    while (this.i < this.src.length && (this.peek() !== ']' || (first && !this.unicode && false))) {
      first = false;
      let lo: string | undefined;
      const c = this.src[this.i++] as string;
      if (c === '\\') {
        const e = this.classEscape();
        if (e === undefined) unknown = true;
        else lo = e;
      } else {
        lo = c;
      }
      if (this.peek() === '-' && this.src[this.i + 1] !== ']' && this.i + 1 < this.src.length) {
        this.i++;
        let hi: string | undefined;
        const d = this.src[this.i++] as string;
        if (d === '\\') {
          const e = this.classEscape();
          if (e === undefined) unknown = true;
          else hi = e;
        } else {
          hi = d;
        }
        if (lo === undefined || hi === undefined) {
          unknown = true;
          continue;
        }
        const a = lo.charCodeAt(0);
        const b = hi.charCodeAt(0);
        if (b < a) throw new Bail();
        if (b - a > 8) {
          unknown = true;
          continue;
        }
        for (let k = a; k <= b; k++) chars.push(String.fromCharCode(k));
        continue;
      }
      if (lo !== undefined) chars.push(lo);
    }
    if (this.src[this.i++] !== ']') throw new Bail();
    if (negate || unknown || chars.length === 0) return ANY;
    const set = new Set<string>();
    for (const ch of chars) {
      if (this.ci) {
        if (ch.charCodeAt(0) >= 0x80) return ANY;
        set.add(ch.toLowerCase());
      } else {
        set.add(ch);
      }
    }
    if (set.size > 8) return ANY;
    const list = [...set];
    return { exact: list, req: list };
  }

  /** Escape inside a class: the literal character, or `undefined` for a class escape such as `\d`. */
  private classEscape(): string | undefined {
    const c = this.src[this.i++];
    if (c === undefined) throw new Bail();
    if ('dDsSwWpP'.includes(c)) {
      if ((c === 'p' || c === 'P') && this.peek() === '{') {
        const close = this.src.indexOf('}', this.i);
        if (close < 0) throw new Bail();
        this.i = close + 1;
      }
      return undefined;
    }
    if (c === 'b') return '\b';
    return this.simpleEscape(c);
  }

  private escape(inClass: boolean): Info {
    const c = this.src[this.i++];
    if (c === undefined) throw new Bail();
    if (c === 'b' || c === 'B') return EMPTY;
    if ('dDsSwW'.includes(c)) return ANY;
    if (c === 'p' || c === 'P') {
      if (this.peek() === '{') {
        const close = this.src.indexOf('}', this.i);
        if (close < 0) throw new Bail();
        this.i = close + 1;
      }
      return ANY;
    }
    if (c >= '1' && c <= '9') {
      while (/\d/.test(this.peek() ?? '')) this.i++;
      return { exact: null, req: null };
    }
    if (c === 'k' && this.peek() === '<') {
      const close = this.src.indexOf('>', this.i);
      if (close < 0) throw new Bail();
      this.i = close + 1;
      return { exact: null, req: null };
    }
    void inClass;
    return this.char(this.simpleEscape(c));
  }

  /** `\n`, `\t`, `\xHH`, `\uHHHH`, `\u{...}`, `\cX`, `\0` and identity escapes. */
  private simpleEscape(c: string): string {
    switch (c) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'v':
        return '\v';
      case 'f':
        return '\f';
      case '0':
        if (/\d/.test(this.peek() ?? '')) throw new Bail(); // legacy octal
        return '\0';
      case 'x': {
        const hex = this.src.slice(this.i, this.i + 2);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new Bail();
        this.i += 2;
        return String.fromCharCode(parseInt(hex, 16));
      }
      case 'u': {
        if (this.peek() === '{') {
          const close = this.src.indexOf('}', this.i);
          const hex = this.src.slice(this.i + 1, close);
          if (!this.unicode || close < 0 || !/^[0-9a-fA-F]{1,6}$/.test(hex)) throw new Bail();
          this.i = close + 1;
          return String.fromCodePoint(parseInt(hex, 16));
        }
        const hex = this.src.slice(this.i, this.i + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Bail();
        this.i += 4;
        return String.fromCharCode(parseInt(hex, 16));
      }
      case 'c': {
        const letter = this.src[this.i++] ?? '';
        if (!/^[a-zA-Z]$/.test(letter)) throw new Bail();
        return String.fromCharCode(letter.charCodeAt(0) % 32);
      }
      default:
        if (/[a-zA-Z0-9]/.test(c)) throw new Bail(); // unknown letter escape: be safe
        return c;
    }
  }

  private quantified(atom: Info): Info {
    const c = this.peek();
    let min: number;
    let max: number;
    if (c === '*') {
      min = 0;
      max = Infinity;
      this.i++;
    } else if (c === '+') {
      min = 1;
      max = Infinity;
      this.i++;
    } else if (c === '?') {
      min = 0;
      max = 1;
      this.i++;
    } else if (c === '{') {
      const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(this.src.slice(this.i));
      if (!m) return atom;
      min = Number(m[1]);
      max = m[2] ? (m[3] ? Number(m[3]) : Infinity) : min;
      this.i += m[0].length;
    } else {
      return atom;
    }
    if (this.peek() === '?') this.i++; // lazy
    if ('*+?{'.includes(this.peek() ?? '') && this.peek() !== undefined) {
      if (this.peek() !== '{' || /^\{\d+(?:,\d*)?\}/.test(this.src.slice(this.i))) throw new Bail();
    }
    return repeat(atom, min, max);
  }
}

function nonEmpty(set: string[] | null): set is string[] {
  if (set === null || set.length === 0) return false;
  for (const s of set) if (s.length === 0) return false;
  return true;
}

function minLen(a: readonly string[]): number {
  let m = Number.POSITIVE_INFINITY;
  for (const s of a) if (s.length < m) m = s.length;
  return m;
}

/** Literals of at least this length are selective enough; among those, fewer literals means fewer scans. */
const SELECTIVE = 4;

/**
 * The better of two required sets: a set whose literals are all selective beats one
 * that is not; among selective sets the one with fewer literals wins (each literal
 * costs one scan of the text), then the one with the longer shortest literal.
 */
function better(a: string[] | null, b: string[] | null): string[] | null {
  if (!nonEmpty(a)) return nonEmpty(b) ? b : null;
  if (!nonEmpty(b)) return a;
  const ma = minLen(a);
  const mb = minLen(b);
  const ga = ma >= SELECTIVE;
  const gb = mb >= SELECTIVE;
  if (ga !== gb) return ga ? a : b;
  if (ga && a.length !== b.length) return a.length < b.length ? a : b;
  if (ma !== mb) return ma > mb ? a : b;
  return a.length <= b.length ? a : b;
}

function cross(a: string[], b: string[]): string[] | null {
  if (a.length === 1 && b.length === 1) {
    const s = (a[0] as string) + (b[0] as string);
    return s.length > MAX_LIT ? null : [s];
  }
  if (a.length * b.length > MAX_SET) return null;
  const out = new Set<string>();
  for (const x of a) for (const y of b) out.add(x + y);
  const list = [...out];
  return list.some((s) => s.length > MAX_LIT) ? null : list;
}

/** Required sets, all of which a match satisfies: each set lists strings one of which occurs. */
export type Clauses = readonly Literals[];

/** Most clauses kept per pattern: the first one usually decides, the next ones catch bait. */
const MAX_CLAUSES = 3;
/** Clauses kept per node while analysing: the best few are enough for the final best three. */
const KEEP = 6;

/**
 * A clause is worth a scan when every literal has two or more characters, or is one
 * punctuation character such as "@" or "|"; letters, digits and spaces occur in
 * nearly every text.
 */
function worthwhile(c: readonly string[]): boolean {
  if (c.length === 0) return false;
  for (const s of c) if (s.length < 2 && !/^[!-/:-@[-`{-~]$/.test(s)) return false;
  return true;
}

/** Order: selective clauses first, then fewer literals, then longer shortest literal. */
function compareClauses(a: readonly string[], b: readonly string[]): number {
  const ma = minLen(a);
  const mb = minLen(b);
  const ga = ma >= SELECTIVE ? 0 : 1;
  const gb = mb >= SELECTIVE ? 0 : 1;
  return ga - gb || (ga === 0 ? a.length - b.length : 0) || mb - ma || a.length - b.length;
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (const s of a) if (!b.includes(s)) return false;
  return true;
}

/** Add a worthwhile clause to a node's list, without duplicates, keeping the list short. */
function addClause(list: string[][], c: string[] | null): void {
  if (!nonEmpty(c) || !worthwhile(c)) return;
  for (const x of list) if (sameSet(x, c)) return;
  list.push(c);
  if (list.length > 2 * KEEP) trim(list);
}

function trim(list: string[][]): string[][] {
  list.sort(compareClauses);
  if (list.length > KEEP) list.length = KEEP;
  return list;
}

function seq(parts: Info[]): Info {
  if (parts.length === 0) return EMPTY;
  if (parts.length === 1) return parts[0] as Info;
  let best: string[] | null = null;
  let run: string[] = [''];
  let whole: string[] | null = [''];
  // The current run of single-string parts ("verify " in "verify (?:you|they) ..."): one
  // literal, which is cheaper to check than the cross product of the whole run.
  let lit = '';
  const all: string[][] = [];
  const clause = (c: string[] | null): void => {
    if (!nonEmpty(c)) return;
    addClause(all, c);
    best = better(best, c);
  };
  for (const p of parts) {
    if (p.all) for (const c of p.all) addClause(all, c);
    best = better(best, p.req);
    addClause(all, p.req);
    if (p.exact && p.exact.length === 1) {
      lit += p.exact[0];
    } else {
      if (lit) clause([lit]);
      lit = '';
    }
    if (p.exact) {
      const next = cross(run, p.exact);
      if (next) {
        run = next;
      } else {
        clause(run);
        run = p.exact;
      }
      if (whole) whole = cross(whole, p.exact);
    } else {
      clause(run);
      run = [''];
      whole = null;
    }
  }
  if (lit) clause([lit]);
  clause(run);
  return { exact: whole, req: best, all: trim(all) };
}

function alt(branches: Info[]): Info {
  let exact: string[] | null = [];
  const req = new Set<string>();
  let reqOk = true;
  for (const b of branches) {
    if (exact && b.exact) {
      for (const s of b.exact) if (!exact.includes(s)) exact.push(s);
      if (exact.length > MAX_SET) exact = null;
    } else {
      exact = null;
    }
    const r = better(b.req, b.exact);
    if (!r) reqOk = false;
    else for (const s of r) req.add(s);
  }
  return { exact, req: reqOk && req.size <= MAX_SET ? [...req] : null };
}

function repeat(atom: Info, min: number, max: number): Info {
  if (min === 0) {
    if (max === 1 && atom.exact) return { exact: [...new Set(['', ...atom.exact])], req: null };
    return { exact: max === 0 ? [''] : null, req: null };
  }
  const req = better(atom.req, atom.exact);
  const all: string[][] = [];
  for (const c of clausesOf(atom)) addClause(all, c);
  addClause(all, atom.exact);
  if (min === max && atom.exact) {
    let exact: string[] | null = [''];
    for (let k = 0; k < min && exact; k++) exact = cross(exact, atom.exact);
    addClause(all, exact);
    return { exact, req: better(req, exact), all: trim(all) };
  }
  return { exact: null, req, all: trim(all) };
}

const CACHE = new Map<string, Clauses | null>();

/**
 * Required clauses of a pattern: for each clause, every match contains at least one
 * of its strings. `undefined` when no useful pre-filter exists (then the pattern must
 * always be run). Strings are lower case when `flags` contains `i`. At most three
 * clauses, the most selective first.
 */
export function requiredClauses(source: string, flags: string): Clauses | undefined {
  const key = `${flags}/${source}`;
  const cached = CACHE.get(key);
  if (cached !== undefined) return cached ?? undefined;
  let result: Clauses | null = null;
  if (!(flags.includes('i') && (flags.includes('u') || flags.includes('v')))) {
    try {
      const info = new Reader(source, flags).parse();
      const list: string[][] = [];
      for (const c of clausesOf(info)) addClause(list, c);
      addClause(list, info.exact);
      trim(list);
      if (list.length > 0) result = list.slice(0, MAX_CLAUSES);
    } catch (e) {
      if (!(e instanceof Bail)) throw e;
    }
  }
  CACHE.set(key, result);
  return result ?? undefined;
}

/**
 * The most selective required clause: strings one of which every match of the
 * pattern contains, or `undefined` when no useful pre-filter exists.
 */
export function requiredLiterals(source: string, flags: string): Literals | undefined {
  return requiredClauses(source, flags)?.[0];
}

/** True when `text` satisfies every clause (or there is no pre-filter). */
export function mayMatchAll(clauses: Clauses | undefined, text: TextIndex): boolean {
  if (!clauses) return true;
  for (const c of clauses) if (!mayMatch(c, text)) return false;
  return true;
}

/** True when `text` contains at least one of the literals (or there is no pre-filter). */
export function mayMatch(literals: Literals | undefined, text: string | TextIndex): boolean {
  if (!literals) return true;
  if (typeof text === 'string') {
    for (const lit of literals) if (text.includes(lit)) return true;
    return false;
  }
  for (const lit of literals) if (text.has(lit)) return true;
  return false;
}

/** Texts at least this long get a trigram bitmap before literals are searched, and all clauses. */
export const LONG_TEXT = 2048;

/**
 * A text prepared for many literal checks. Long texts get a 65,536-bit bitmap of
 * hashed character trigrams, built once in one pass: a literal one of whose
 * trigrams is missing cannot occur, so most absent literals are rejected without
 * scanning the text again (on 100 KB inputs each scan costs tens of microseconds).
 * A hash collision only means the text is scanned as before.
 */
export class TextIndex {
  readonly text: string;
  private bits: Uint32Array | undefined;

  constructor(text: string) {
    this.text = text;
  }

  has(lit: string): boolean {
    if (lit.length >= 3 && this.text.length >= LONG_TEXT) {
      const bits = (this.bits ??= trigramBits(this.text));
      for (let i = 0; i + 2 < lit.length; i++) {
        const h = trigram(lit.charCodeAt(i), lit.charCodeAt(i + 1), lit.charCodeAt(i + 2));
        if (((bits[h >>> 5] as number) & (1 << (h & 31))) === 0) return false;
      }
    }
    return this.text.includes(lit);
  }
}

function trigram(a: number, b: number, c: number): number {
  return (Math.imul(a, 0x9e3779b1) ^ Math.imul(b, 0x85ebca6b) ^ Math.imul(c, 0xc2b2ae35)) >>> 16;
}

function trigramBits(text: string): Uint32Array {
  const bits = new Uint32Array(2048);
  let a = text.charCodeAt(0);
  let b = text.charCodeAt(1);
  for (let i = 2; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const h = trigram(a, b, c);
    bits[h >>> 5] = (bits[h >>> 5] as number) | (1 << (h & 31));
    a = b;
    b = c;
  }
  return bits;
}
