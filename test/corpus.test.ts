// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Labelled attack corpus and false-positive corpus (see corpus.ts).

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isAtLeast } from '../src/core/levels.ts';
import { CORPUS } from './corpus.ts';
import { runAnalyzer } from './run.ts';

describe('attack corpus is flagged (medium or above)', () => {
  for (const s of CORPUS.filter((x) => x.label === 'attack' && !x.known)) {
    test(`${s.analyzer}: ${s.note}`, () => {
      const v = runAnalyzer(s.analyzer, s.ctx ? { input: s.input, ctx: s.ctx } : s.input);
      assert.ok(isAtLeast(v.level, 'medium'), `${s.note}: got ${v.level} (${v.findings.map((f) => f.ruleId).join(', ')})`);
    });
  }
});

describe('false-positive corpus stays quiet (safe or low)', () => {
  for (const s of CORPUS.filter((x) => x.label === 'benign' && !x.known)) {
    test(`${s.analyzer}: ${s.note}`, () => {
      const v = runAnalyzer(s.analyzer, s.ctx ? { input: s.input, ctx: s.ctx } : s.input);
      assert.ok(!isAtLeast(v.level, 'medium'), `${s.note}: got ${v.level} (${v.findings.map((f) => f.ruleId).join(', ')})`);
    });
  }
});

describe('known gaps are still documented', () => {
  test('known misses and false alarms are listed in the corpus', () => {
    assert.ok(CORPUS.some((s) => s.known === 'miss'));
    assert.ok(CORPUS.some((s) => s.known === 'false-alarm'));
  });
});
