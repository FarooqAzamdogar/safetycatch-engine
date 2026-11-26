// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Labelled attack corpus and false-positive corpus (see corpus.ts).

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isAtLeast } from '../src/core/levels.ts';
import type { Verdict } from '../src/types.ts';
import { CORPUS } from './corpus.ts';
import { runAnalyzer } from './run.ts';

/** Finding params are clean values; only template fragments (keys ending in "Text") keep spacing and punctuation. */
function assertCleanParams(v: Verdict): void {
  for (const f of v.findings) {
    for (const [k, value] of Object.entries(f.params ?? {})) {
      if (k.endsWith('Text')) continue;
      assert.equal(value, value.trim(), `${f.ruleId}.${k} = ${JSON.stringify(value)}`);
      assert.equal((value.match(/\(/g) ?? []).length, (value.match(/\)/g) ?? []).length, `${f.ruleId}.${k} = ${JSON.stringify(value)}`);
    }
  }
}

describe('attack corpus is flagged (medium or above)', () => {
  for (const s of CORPUS.filter((x) => x.label === 'attack' && !x.known)) {
    test(`${s.analyzer}: ${s.note}`, () => {
      const v = runAnalyzer(s.analyzer, s.ctx ? { input: s.input, ctx: s.ctx } : s.input);
      assert.ok(isAtLeast(v.level, 'medium'), `${s.note}: got ${v.level} (${v.findings.map((f) => f.ruleId).join(', ')})`);
      assertCleanParams(v);
    });
  }
});

describe('false-positive corpus stays quiet (safe or low)', () => {
  for (const s of CORPUS.filter((x) => x.label === 'benign' && !x.known)) {
    test(`${s.analyzer}: ${s.note}`, () => {
      const v = runAnalyzer(s.analyzer, s.ctx ? { input: s.input, ctx: s.ctx } : s.input);
      assert.ok(!isAtLeast(v.level, 'medium'), `${s.note}: got ${v.level} (${v.findings.map((f) => f.ruleId).join(', ')})`);
      assertCleanParams(v);
    });
  }
});

describe('known gaps are still documented', () => {
  test('known misses and false alarms are listed in the corpus', () => {
    assert.ok(CORPUS.some((s) => s.known === 'miss'));
    assert.ok(CORPUS.some((s) => s.known === 'false-alarm'));
  });
});
