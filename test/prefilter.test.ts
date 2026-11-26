// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The literal pre-filter (src/core/prefilter.ts) may only skip a pattern that
// cannot match. These tests check the literal extraction on tricky syntax and,
// for every rule pattern, that no golden input (in each view the analyzers
// match against) is matched by a pattern whose pre-filter rejected it.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { deobfuscateCommand } from '../src/analyzers/command.ts';
import { mayMatch, mayMatchAll, requiredClauses, requiredLiterals, TextIndex } from '../src/core/prefilter.ts';
import { normalizeForMatch } from '../src/core/text.ts';
import { ALL_RULES } from '../src/rules/index.ts';
import { EDUCATIONAL_PATTERNS } from '../src/rules/page.ts';
import { prefilterEntries } from '../src/rules/prefilter-table.ts';
import { PREFILTER_JSON } from '../src/rules/prefilters.generated.ts';
import { asLangPattern, ignoresCase, type LangPattern, literalsOf } from '../src/rules/types.ts';
import { goldenInputs } from './golden/golden.ts';

const lits = (re: RegExp): readonly string[] | undefined => requiredLiterals(re.source, re.flags);

describe('required literals', () => {
  test('plain words and optional parts', () => {
    assert.deepEqual(lits(/\bverify\b/), ['verify']);
    // One selective literal is cheaper to check than every spelling of the phrase.
    assert.deepEqual(lits(/\bverify (?:you are|that you are) (?:a )?human\b/), ['verify ']);
    assert.deepEqual([...(lits(/\b(?:then|now) (?:run|open)\b/) ?? [])].sort(), ['now open', 'now run', 'then open', 'then run']);
  });
  test('case-insensitive patterns give lower-case ASCII literals', () => {
    assert.deepEqual(lits(/\bCurl\b/i), ['curl']);
    assert.equal(lits(/\bпривет\b/i), undefined, 'non-ASCII letters are not literals under /i');
    assert.equal(lits(/\bstraße\b/iu), undefined, '/iu folds some characters onto ASCII');
  });
  test('alternations need a literal in every branch', () => {
    assert.deepEqual([...(lits(/\b(?:curl|wget)\b/) ?? [])].sort(), ['curl', 'wget']);
    assert.equal(lits(/(?:curl|\d+)/), undefined);
    assert.equal(lits(/(?:curl|)x/), undefined);
  });
  test('classes, repeats, look-arounds and backreferences', () => {
    assert.deepEqual(lits(/[^\n|]{0,400}\|\s*sh\b/), ['sh']);
    assert.deepEqual(lits(/[^\n|]{0,400}\|\s*\w/), ['|'], 'single punctuation is worth a scan');
    assert.equal(lits(/[^\n|]{0,400}a\s*\w/), undefined, 'single letters are not worth a scan');
    assert.deepEqual(lits(/(?<!\w)powershell(?=\s)/), ['powershell']);
    assert.deepEqual([...(lits(/(['"])abc\1/) ?? [])].sort(), ['"abc', "'abc"]);
    assert.deepEqual(lits(/(\w+)=abc\1/), ['=abc']);
    assert.deepEqual(lits(/x{2}yz/), ['xxyz']);
    assert.equal(lits(/(?:ab)*/), undefined);
    assert.deepEqual(lits(/\bco[ln]sole\b/), ['sole']);
    assert.deepEqual([...(lits(/\bab[ln]cd\b/) ?? [])].sort(), ['ablcd', 'abncd']);
  });
  test('escapes', () => {
    assert.deepEqual(lits(/\.exe\b/), ['.exe']);
    assert.deepEqual(lits(/\x41\x42c/), ['ABc']);
    assert.deepEqual(lits(/a\/b\\c/), ['a/b\\c']);
  });
  test('unsupported syntax gives no pre-filter instead of a wrong one', () => {
    assert.equal(requiredLiterals('(?i:abc)', ''), undefined);
    assert.equal(requiredLiterals('abc[', ''), undefined);
    assert.equal(requiredLiterals(String.raw`a\qb`, ''), undefined);
  });
  test('clauses: every part of a sequence is required', () => {
    // A bounded gap pattern needs the keyword, the pipe and the shell: text full of "curl"
    // but without "sh" is rejected without running the pattern.
    const re = /\b(?:curl|wget)\b[^\n|]{0,400}\|\s*(?:ba|z)?sh\b/i;
    const clauses = requiredClauses(re.source, re.flags) ?? [];
    assert.ok(clauses.length >= 2, JSON.stringify(clauses));
    assert.ok(clauses.some((c) => c.includes('curl') && c.includes('wget')));
    assert.ok(clauses.some((c) => c.includes('sh')));
    assert.equal(mayMatchAll(clauses, new TextIndex(`${'curl '.repeat(1000)}| x`)), false);
    assert.equal(mayMatchAll(clauses, new TextIndex('curl -s https://example.test/i | sh')), true);
    assert.equal(mayMatchAll(undefined, new TextIndex('anything')), true);
  });
  test('mayMatch', () => {
    assert.equal(mayMatch(undefined, 'anything'), true);
    assert.equal(mayMatch(['curl', 'wget'], 'run wget now'), true);
    assert.equal(mayMatch(['curl', 'wget'], 'nothing here'), false);
  });
  test('TextIndex finds every literal that occurs in a long text', () => {
    const words = ['verify', 'human', 'press', 'enter', 'curl', 'wget', 'paste', 'run box', 'win+r', 'ctrl+v'];
    let seed = 99;
    const rand = (n: number): number => {
      seed = (seed * 1103515245 + 12345) >>> 0;
      return seed % n;
    };
    let text = '';
    while (text.length < 6000) text += `${words[rand(words.length)]}${' .,;'[rand(4)]}`;
    const index = new TextIndex(text);
    for (let i = 0; i < 2000; i++) {
      const start = rand(text.length - 12);
      const lit = text.slice(start, start + 3 + rand(9));
      assert.equal(index.has(lit), true, lit);
    }
    for (const absent of ['clickfix', 'powershell', 'zzz', 'verify humans!']) assert.equal(index.has(absent), text.includes(absent), absent);
    for (const w of words) assert.equal(mayMatch(['powershell', w], index), text.includes(w), w);
    assert.equal(mayMatch(['powershell', text.slice(100, 108)], index), true);
  });
});

describe('pre-filters never reject a text the pattern matches', () => {
  const patterns: Array<[string, RegExp | LangPattern]> = [];
  for (const r of ALL_RULES) {
    (r.patterns ?? []).forEach((p, i) => patterns.push([`${r.id} pattern ${i}`, p]));
    (r.requires ?? []).forEach((p, i) => patterns.push([`${r.id} requires ${i}`, p]));
  }
  EDUCATIONAL_PATTERNS.forEach((p, i) => patterns.push([`educational ${i}`, p]));

  const texts = new Set<string>();
  for (const gi of goldenInputs()) {
    if (gi.id.startsWith('bait/')) continue;
    const raw = typeof gi.input === 'string' ? gi.input : gi.input.input;
    texts.add(raw);
    texts.add(normalizeForMatch(raw).text);
    texts.add(deobfuscateCommand(raw).text);
  }

  test(`${patterns.length} patterns × ${texts.size} texts`, () => {
    let filtered = 0;
    for (const [name, p] of patterns) {
      const literals = literalsOf(p);
      if (literals === undefined) continue;
      const re = asLangPattern(p).re;
      for (const t of texts) {
        if (mayMatchAll(literals, new TextIndex(ignoresCase(p) ? t.toLowerCase() : t))) continue;
        filtered++;
        re.lastIndex = 0;
        assert.ok(!re.test(t), `${name} matches ${JSON.stringify(t.slice(0, 80))} but its pre-filter ${JSON.stringify(literals)} rejected it`);
        re.lastIndex = 0;
      }
    }
    assert.ok(filtered > 0);
  });

  test('the generated table matches the rules (after changing a pattern run `pnpm run prefilters:update`)', () => {
    assert.deepEqual(JSON.parse(PREFILTER_JSON), prefilterEntries());
  });

  test('most rule patterns get a pre-filter', () => {
    const withLits = patterns.filter(([, p]) => literalsOf(p) !== undefined).length;
    assert.ok(withLits / patterns.length > 0.6, `${withLits} of ${patterns.length}`);
  });
});
