// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// normalizeForMatch was rewritten for speed in 0.1.2 (typed arrays, numeric
// character tests, whole-run lower-casing of text that is already in NFKC form).
// The 0.1.1 implementation is kept below as the reference: text and span map
// must be identical on every golden input and on random multilingual strings.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { normalizeForMatch } from '../src/core/text.ts';
import { goldenInputs } from './golden/golden.ts';

const INVISIBLE_RE =
  /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\uffa0]|\udb40[\udc00-\udc7f]/g;

const SPACE_LIKE = /[\s\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;


/** normalizeForMatch as shipped in 0.1.1 (reference). */
function referenceNormalize(input: string): { text: string; map: number[] } {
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


describe('normalizeForMatch equals the 0.1.1 implementation', () => {
  const check = (s: string): void => {
    const got = normalizeForMatch(s);
    const want = referenceNormalize(s);
    assert.equal(got.text, want.text, JSON.stringify(s.slice(0, 60)));
    assert.deepEqual(Array.from(got.map), want.map, JSON.stringify(s.slice(0, 60)));
  };
  test('golden inputs', () => {
    for (const gi of goldenInputs()) check(typeof gi.input === 'string' ? gi.input : gi.input.input);
  });
  test('random multilingual strings', () => {
    // Pieces from many scripts: case pairs, final sigma, compatibility characters, combining
    // marks, composition exclusions, invisible and bidi characters, astral characters, tag
    // characters and lone surrogates. Built from code points so this file has no escapes.
    const cps: number[][] = [
      [0x61], [0x5a], [0x20], [0x09], [0x0a], [0x2e], [0xc9], [0xe9], [0x65, 0x301], [0x130], [0x131], [0x3a3], [0x3c3], [0x3c2],
      [0x3a3, 0x391, 0x3a3], [0x3a9], [0x2126], [0x212a], [0x212b], [0xdf], [0xfb01], [0x2460], [0x216b], [0xff0b], [0xff32], [0xff57],
      [0xa0], [0x2003], [0x3000], [0x200b], [0x200d], [0x202e], [0xad], [0xfeff], [0x44f], [0x42f], [0x451], [0x401], [0x627],
      [0x644, 0x627], [0xfefb], [0x939], [0x958], [0x915, 0x93c], [0x921, 0x93c], [0x995], [0xba4], [0xe44], [0x3131], [0xac00],
      [0x1100, 0x1161], [0x6f22], [0x30ab], [0xff76], [0xff9e], [0xd83d, 0xde00], [0xd801, 0xdc00], [0xdb40, 0xdc41], [0xd800],
      [0xdc00], [0x1c4], [0x1c5], [0x24b6], [0x338f], [0x344], [0x390], [0x1e9e], [0x2160], [0x1f88], [0x587],
    ];
    const pieces = cps.map((p) => String.fromCharCode(...p));
    let seed = 0x1234567;
    const rand = (n: number): number => {
      seed = (seed * 1103515245 + 12345) >>> 0;
      return seed % n;
    };
    for (let k = 0; k < 4000; k++) {
      let s = '';
      const len = rand(24);
      for (let i = 0; i < len; i++) s += pieces[rand(pieces.length)];
      check(s);
    }
  });
  test('long texts', () => {
    const hindi = String.fromCharCode(0x938, 0x924, 0x94d, 0x92f, 0x93e, 0x92a, 0x93f, 0x924, 0x20, 0x915, 0x930, 0x947, 0x902, 0x964, 0x20);
    check(hindi.repeat(500));
    check(`Verify You Are Human. ${String.fromCharCode(0x3a3, 0x391, 0x3a3)} `.repeat(300));
  });
});
