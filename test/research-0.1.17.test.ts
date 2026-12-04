// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.17: link-free account scares, brand typos joined to an action word, and
// "wrong number" openers that start investment scams.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage, analyzeUrl } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);
const INVEST = ' My uncle teaches crypto trading, I made 30% last week on his platform. Start small with $100.';

describe('0.1.17 account scare that sends you to a link', () => {
  test('high with urgency, even when the link was removed or looks harmless', () => {
    const v = analyzeMessage('Your Amazon account has been locked. Recover your account immediately, click the link below:', { channel: 'sms' });
    assert.ok(ids(v).includes('msg.combo.threat-cta'));
    assert.equal(v.level, 'high');
  });
  test('never lowers a stronger account warning it takes in', () => {
    const before = analyzeMessage('Your account will be blocked today. Please update your KYC.', { channel: 'sms' });
    const after = analyzeMessage('Your account will be blocked today. Please update your KYC here:', { channel: 'sms' });
    assert.ok(after.score >= before.score, `${after.score} < ${before.score}`);
  });
  test('a bank telling you to use its app or a branch is not this', () => {
    const v = analyzeMessage('Your card was blocked after three wrong PINs. To unblock it, open the app or visit a branch.', { channel: 'sms' });
    assert.ok(!ids(v).includes('msg.combo.threat-cta'));
  });
});

describe('0.1.17 brand typo joined to an action word', () => {
  for (const u of ['https://amazn-verify.example/', 'https://secure.micorsoft-login.example/a', 'https://coinbse-wallet-recovery.example/']) {
    test(`flags ${u}`, () => {
      const v = analyzeUrl(u);
      assert.ok(ids(v).includes('url.lookalike-domain'), ids(v).join(','));
      assert.equal(v.level, 'high');
    });
  }
  for (const u of ['https://my-house-login.example/', 'https://glass-shop-account.example/', 'https://amazing-login.example/']) {
    test(`leaves ${u} alone`, () => assert.ok(!ids(analyzeUrl(u)).includes('url.lookalike-domain')));
  }
});

describe('0.1.17 wrong-number openers feed the investment-scam combination', () => {
  test('"is this Anna?" plus investment talk and a small start', () => {
    assert.ok(ids(analyzeMessage(`Hi, is this Anna?${INVEST}`, { channel: 'sms' })).includes('msg.combo.long-con'));
  });
  test('"are we still on for dinner tonight?" plus the same', () => {
    assert.ok(ids(analyzeMessage(`Are we still on for dinner tonight?${INVEST}`, { channel: 'sms' })).includes('msg.combo.long-con'));
  });
  test('"is this ok?" is not a name', () => {
    assert.ok(!ids(analyzeMessage(`Is this ok?${INVEST}`, { channel: 'sms' })).includes('msg.combo.long-con'));
  });
  test('on its own the opener shows nothing', () => {
    assert.equal(analyzeMessage('Hi, is this Anna?', { channel: 'sms' }).level, 'safe');
  });
});
