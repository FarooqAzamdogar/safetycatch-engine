// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Hostile input: wrong types, garbage, huge inputs and regex-backtracking bait.
// Analyzers must never throw and must stay fast.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as ag from '../src/index.ts';
import type { Verdict } from '../src/types.ts';
import { ch, RLO, ZWSP } from './helpers.ts';

type Fn = (input: never) => Verdict;
const ANALYZERS: Record<string, Fn> = {
  analyzeUrl: (s) => ag.analyzeUrl(s),
  analyzeCommand: (s) => ag.analyzeCommand(s),
  analyzePageText: (s) => ag.analyzePageText(s),
  analyzeAuthFlow: (s) => ag.analyzeAuthFlow(s),
  analyzeQrPayload: (s) => ag.analyzeQrPayload(s),
  scanSecrets: (s) => ag.scanSecrets(s),
  analyzeDownload: (s) => ag.analyzeDownload(s, { url: s as unknown as string }),
  analyzeMessage: (s) => ag.analyzeMessage(s),
};

const GARBAGE: unknown[] = [
  undefined,
  null,
  42,
  {},
  [],
  Symbol('x'),
  () => 1,
  { toString: () => { throw new Error('nope'); } },
  '',
  '\u0000\u0001\u0002',
  ch(0xd800) + 'lone surrogate' + ch(0xdfff),
  ch(0x1f600).repeat(100),
  `${RLO}${ZWSP}`.repeat(50),
  '%%%%%%%%',
  'http://',
  'https://[::1',
  'xn--',
  'xn--a.xn--b.xn--c',
  '::::',
  'a'.repeat(5000),
];

function isVerdict(v: Verdict): void {
  assert.ok(['safe', 'low', 'medium', 'high', 'critical'].includes(v.level));
  assert.ok(v.score >= 0 && v.score <= 100);
  assert.ok(Array.isArray(v.findings) && Array.isArray(v.advice));
}

describe('garbage input never throws', () => {
  for (const [name, fn] of Object.entries(ANALYZERS)) {
    test(name, () => {
      for (const g of GARBAGE) isVerdict(fn(g as never));
    });
  }
  test('wrong context types are tolerated', () => {
    isVerdict(ag.analyzeUrl('https://example.com', 5 as never));
    isVerdict(ag.analyzeUrl('https://example.com', { pageTitle: 7, pageText: {}, hasPasswordField: 'yes' } as never));
    isVerdict(ag.analyzeDownload('a.exe', null as never));
    isVerdict(ag.analyzeMessage('hi', { sender: 5, channel: 'pigeon' } as never));
    isVerdict(ag.analyzeAuthFlow('https://microsoft.com/devicelogin', { referrer: 99 } as never));
    isVerdict(ag.localize(ag.analyzeUrl('https://example.com'), 12 as never));
  });
});

describe('large input is truncated, not slow', () => {
  for (const [name, fn] of Object.entries(ANALYZERS)) {
    test(`${name} with 1 MB input`, () => {
      const big = `start ${'word '.repeat(220_000)}`;
      const t0 = performance.now();
      const v = fn(big as never);
      const ms = performance.now() - t0;
      isVerdict(v);
      if (name !== 'analyzeDownload') assert.equal(v.truncated, true);
      assert.ok(ms < 1500, `${name} took ${ms.toFixed(0)} ms`);
    });
  }
});

describe('regex backtracking bait stays fast', () => {
  const BAIT = [
    'a-'.repeat(40_000),
    `${'win + '.repeat(15_000)}x`,
    `${'curl '.repeat(15_000)}| x`,
    `${'1 '.repeat(40_000)}`,
    `${'a.'.repeat(40_000)}`,
    `${'\\\\a'.repeat(20_000)}`,
    `${' '.repeat(90_000)}x`,
    `${'\n'.repeat(90_000)}x`,
    `${'[char]1+'.repeat(10_000)}`,
    `${'eyJ'.repeat(30_000)}`,
    `${'ghp_'.repeat(20_000)}`,
    `${'sk-'.repeat(30_000)}`,
    `${'@a'.repeat(40_000)}`,
    `${'0'.repeat(90_000)}`,
    `${'A'.repeat(90_000)}`,
    `${'= '.repeat(40_000)}`,
    `${'%TEMP%'.repeat(15_000)}`,
    `${'start '.repeat(15_000)}`,
    `${'password='.repeat(10_000)}`,
    `${'-----BEGIN PRIVATE KEY-----'.repeat(3000)}`,
  ];
  for (const [name, fn] of Object.entries(ANALYZERS)) {
    test(name, () => {
      for (const bait of BAIT) {
        const t0 = performance.now();
        isVerdict(fn(bait as never));
        const ms = performance.now() - t0;
        assert.ok(ms < 2000, `${name} took ${ms.toFixed(0)} ms on bait ${JSON.stringify(bait.slice(0, 12))}`);
      }
    });
  }
});

describe('fuzz: random printable and unicode strings', () => {
  // Deterministic PRNG so failures can be reproduced.
  let seed = 0x5eed1234;
  const rand = (): number => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const alphabet = ['a', 'Z', '0', ' ', '.', '/', ':', '@', '%', '\\', '|', '-', '+', '"', "'", '\n', 'é', 'я', 'ا', 'ह', ch(0x200b), ch(0x202e), ch(0x1f600), 'http://', 'xn--', 'powershell', 'win+r', '://', '=', '?', '#', '&'];
  const randomText = (): string => {
    const n = Math.floor(rand() * 200);
    let s = '';
    for (let i = 0; i < n; i++) s += alphabet[Math.floor(rand() * alphabet.length)];
    return s;
  };
  for (const [name, fn] of Object.entries(ANALYZERS)) {
    test(name, () => {
      for (let i = 0; i < 150; i++) isVerdict(fn(randomText() as never));
    });
  }
});

describe('determinism', () => {
  test('same input gives the same verdict', () => {
    const a = JSON.stringify(ag.analyzeMessage('Your parcel is on hold: https://parcel-fee.example/pay'));
    const b = JSON.stringify(ag.analyzeMessage('Your parcel is on hold: https://parcel-fee.example/pay'));
    assert.equal(a, b);
  });
});
