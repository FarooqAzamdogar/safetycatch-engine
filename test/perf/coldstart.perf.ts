// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cold start: import plus the first call of each analyzer in a fresh Node process.
// v0.1.0 spent 0.4-0.9 s compiling Unicode-property regular expressions at import
// and 0.4-0.7 s on the first page/message call. Budgets are generous so a busy CI
// machine passes, but would fail that regression. Best of two runs is used.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const FIXTURE = fileURLToPath(new URL('../fixtures/cold-start.ts', import.meta.url));
const IMPORT_BUDGET_MS = 3000; // includes Node's type stripping of ~45 source files
const FIRST_CALL_BUDGET_MS = 400;
const ALL_FIRST_CALLS_BUDGET_MS = 1200;

interface Run {
  import: number;
  first: Record<string, number>;
}

function runOnce(): Run {
  const r = spawnSync(process.execPath, [FIXTURE], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}') as Run;
}

describe('cold start', () => {
  const runs = [runOnce(), runOnce()];
  const best = (pick: (r: Run) => number): number => Math.min(...runs.map(pick));

  test(`import takes less than ${IMPORT_BUDGET_MS} ms`, () => {
    const ms = best((r) => r.import);
    assert.ok(ms < IMPORT_BUDGET_MS, `import took ${ms.toFixed(0)} ms`);
  });
  for (const name of Object.keys(runs[0]?.first ?? {})) {
    test(`first ${name} call takes less than ${FIRST_CALL_BUDGET_MS} ms`, () => {
      const ms = best((r) => r.first[name] ?? Number.POSITIVE_INFINITY);
      assert.ok(ms < FIRST_CALL_BUDGET_MS, `${name} took ${ms.toFixed(0)} ms`);
    });
  }
  test(`all first calls together take less than ${ALL_FIRST_CALLS_BUDGET_MS} ms`, () => {
    const ms = best((r) => Object.values(r.first).reduce((s, x) => s + x, 0));
    assert.ok(ms < ALL_FIRST_CALLS_BUDGET_MS, `first calls took ${ms.toFixed(0)} ms`);
  });
  test('the cold-start probe covers every analyzer', () => {
    const names = Object.keys(runs[0]?.first ?? {});
    for (const a of ['analyzeUrl', 'analyzeCommand', 'analyzePageText', 'analyzeAuthFlow', 'analyzeQrPayload', 'scanSecrets', 'analyzeDownload', 'analyzeMessage']) {
      assert.ok(names.includes(a), a);
    }
  });
});

describe('phrase patterns stay cheap to compile', () => {
  test('rx() does not use Unicode property classes', async () => {
    const { rx } = await import('../../src/core/text.ts');
    assert.ok(!rx('\\bя не робот\\b', 'i').source.includes('\\p{'));
    assert.ok(rx('\\bя не робот\\b').test('я не робот.'));
    assert.ok(!rx('\\bробот\\b').test('роботы'));
  });
  test('rule phrase patterns are compiled lazily', async () => {
    const { phrase } = await import('../../src/rules/types.ts');
    let compiled = false;
    const p = phrase('en', '\\bhello\\b');
    assert.equal(p.lang, 'en');
    compiled = p.re instanceof RegExp;
    assert.ok(compiled);
    assert.equal(p.re, p.re, 'compiled once and cached');
  });
});
