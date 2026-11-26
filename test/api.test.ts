// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The public API is a contract with the extension, PWA, clipboard guard and agent CLI.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import * as ag from '../src/index.ts';
import type { Finding, RiskLevel, SecretsVerdict, UrlContext, Verdict } from '../src/index.ts';

describe('public API', () => {
  test('exports the agreed functions', () => {
    for (const name of ['analyzeUrl', 'analyzeCommand', 'analyzePageText', 'analyzeAuthFlow', 'analyzeQrPayload', 'scanSecrets', 'analyzeDownload', 'analyzeMessage', 'localize']) {
      assert.equal(typeof (ag as Record<string, unknown>)[name], 'function', name);
    }
    assert.equal(typeof ag.ENGINE_VERSION, 'string');
  });
  test('exports documented helpers', () => {
    for (const name of ['registrableDomain', 'decodePowerShellEncoded', 'maxLevel', 'levelFromScore', 'combineWeights', 'listRules', 'punycodeDecode', 'toUnicodeHost', 'skeleton', 'isMixedScript', 'extractUrls', 'levelLabel', 'translate', 'resolveLocale']) {
      assert.equal(typeof (ag as Record<string, unknown>)[name], 'function', name);
    }
    assert.deepEqual([...ag.RISK_LEVELS], ['safe', 'low', 'medium', 'high', 'critical']);
    assert.equal(ag.MAX_INPUT_CHARS, 100_000);
  });
  test('ENGINE_VERSION matches package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    assert.equal(ag.ENGINE_VERSION, pkg.version);
  });
  test('verdict shape', () => {
    const v: Verdict = ag.analyzeUrl('https://paypa1.com/');
    assert.equal(v.analyzer, 'url');
    const f: Finding | undefined = v.findings[0];
    assert.ok(f && typeof f.ruleId === 'string' && typeof f.title === 'string' && typeof f.detail === 'string');
    assert.equal(f.messageKey, f.ruleId);
    const level: RiskLevel = v.level;
    assert.ok(ag.isRiskLevel(level));
    const s: SecretsVerdict = ag.scanSecrets('x');
    assert.equal(typeof s.redacted, 'string');
    const ctx: UrlContext = { pageTitle: undefined, hasPasswordField: false };
    assert.ok(ag.analyzeUrl('https://example.com', ctx));
  });
  test('analyzer names are as documented', () => {
    assert.equal(ag.analyzeCommand('ls').analyzer, 'command');
    assert.equal(ag.analyzePageText('x').analyzer, 'page');
    assert.equal(ag.analyzeAuthFlow('x').analyzer, 'auth');
    assert.equal(ag.analyzeQrPayload('x').analyzer, 'qr');
    assert.equal(ag.scanSecrets('x').analyzer, 'secrets');
    assert.equal(ag.analyzeDownload('x', { url: 'https://example.com' }).analyzer, 'download');
    assert.equal(ag.analyzeMessage('x').analyzer, 'message');
  });
  test('advice is short, non-empty and at most four lines', () => {
    for (const v of [ag.analyzeUrl('https://paypa1.com/'), ag.analyzeCommand('ls'), ag.analyzeMessage('hello')]) {
      assert.ok(v.advice.length >= 1 && v.advice.length <= 4);
    }
  });
  test('findings are sorted from most to least severe', () => {
    const v = ag.analyzeUrl('http://paypal.com.secure-account-update-center.xyz:8080/login');
    for (let i = 1; i < v.findings.length; i++) {
      assert.ok(ag.levelRank(v.findings[i - 1]!.severity) >= ag.levelRank(v.findings[i]!.severity));
    }
  });
  test('listRules exposes rule metadata', () => {
    const rules = ag.listRules();
    assert.ok(rules.length > 200);
    const r = rules.find((x) => x.id === 'page.human-check');
    assert.ok(r && r.languages.includes('ru') && r.needsNativeReview);
  });
  test('no finding text has unfilled placeholders', () => {
    const verdicts = [
      ag.analyzeUrl('https://paypal-login.pages.dev/'),
      ag.analyzeQrPayload('upi://pay?pa=a@b&pn=Shop&am=5'),
      ag.analyzeDownload('invoice.pdf.exe', { url: 'https://example.com' }),
      ag.analyzeAuthFlow('https://microsoft.com/devicelogin', { referrer: 'https://x.example/' }),
    ];
    for (const v of verdicts) for (const f of v.findings) assert.ok(!/\{[a-z]+\}/i.test(f.title + f.detail), `${f.ruleId}: ${f.title} ${f.detail}`);
  });
});
