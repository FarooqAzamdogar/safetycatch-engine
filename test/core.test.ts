// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isMixedScript, isWholeScriptConfusable, leetVariants, skeleton } from '../src/core/confusables.ts';
import { classifyTyposquat, keyboardAdjacent, osaDistance } from '../src/core/distance.ts';
import { hostInfo, hostMatches, registrableDomain } from '../src/core/domain.ts';
import { base64ToBytes, decodePowerShellEncoded, utf8ToString } from '../src/core/encoding.ts';
import { combineWeights, levelFromScore, maxLevel } from '../src/core/levels.ts';
import { punycodeDecode, toUnicodeHost } from '../src/core/punycode.ts';
import { capInput, normalizeForMatch, rx, safeEvidence, stripInvisible } from '../src/core/text.ts';
import { errorVerdict, guarded, VerdictBuilder } from '../src/core/verdict.ts';
import { ibanValid, luhnValid, verhoeffValid } from '../src/analyzers/secrets.ts';
import { crc16Ccitt, parseEmv } from '../src/analyzers/qr.ts';
import { COMMAND_RULES } from '../src/rules/command.ts';
import type { Verdict } from '../src/types.ts';
import { b64, ch, PIX_QR, psEncode, RLO, withVerhoeff, ZWSP } from './helpers.ts';

describe('scoring', () => {
  test('noisy-OR combination', () => {
    assert.equal(combineWeights([]), 0);
    assert.equal(combineWeights([60]), 60);
    assert.equal(combineWeights([50, 50]), 75);
    assert.equal(combineWeights([100, 10]), 100);
    assert.equal(combineWeights([-5, Number.NaN]), 0);
  });
  test('thresholds', () => {
    assert.equal(levelFromScore(0), 'safe');
    assert.equal(levelFromScore(9), 'safe');
    assert.equal(levelFromScore(10), 'low');
    assert.equal(levelFromScore(30), 'medium');
    assert.equal(levelFromScore(55), 'high');
    assert.equal(levelFromScore(80), 'critical');
    assert.equal(levelFromScore(Number.NaN), 'safe');
  });
  test('maxLevel', () => {
    assert.equal(maxLevel(), 'safe');
    assert.equal(maxLevel('low', 'critical', 'medium'), 'critical');
  });
  test('level is never below the most severe finding', () => {
    const b = new VerdictBuilder('url');
    b.add('url.idn.homograph-brand', { params: { brand: 'X', unicode: 'x' } });
    assert.equal(b.build().level, 'critical');
  });
  test('combo absorbs its components', () => {
    const b = new VerdictBuilder('command');
    b.add('cmd.ps.iex');
    b.add('cmd.ps.web-request');
    b.applyCombos(COMMAND_RULES);
    const v = b.build();
    assert.ok(v.findings.some((f) => f.ruleId === 'cmd.combo.download-execute'));
    assert.equal(v.score, 65);
  });
  test('errors give an incomplete, non-safe verdict', () => {
    const v = guarded<Verdict>('url', () => {
      throw new Error('boom');
    });
    assert.equal(v.level, 'low');
    assert.equal(v.meta?.['incomplete'], true);
    assert.equal(v.findings[0]?.ruleId, 'engine.error');
    assert.equal(errorVerdict('qr').analyzer, 'qr');
  });
});

describe('text helpers', () => {
  test('capInput truncates without splitting surrogates', () => {
    const s = 'a'.repeat(9) + ch(0x1f600);
    const c = capInput(s, 10);
    assert.equal(c.truncated, true);
    assert.equal(c.text, 'a'.repeat(9));
    assert.equal(capInput(null).text, '');
    assert.equal(capInput({ toString: () => { throw new Error('x'); } }).text, '');
  });
  test('normalizeForMatch folds case, width and spaces and keeps a map', () => {
    const n = normalizeForMatch(`  Ｗin${ZWSP} ＋ R  `);
    assert.equal(n.text, 'win + r');
    assert.equal(n.map.length, n.text.length);
  });
  test('rx gives Unicode word boundaries', () => {
    assert.ok(rx('\\bя не робот\\b').test('я не робот.'));
    assert.ok(!rx('\\bробот\\b').test('роботы'));
  });
  test('safeEvidence makes hidden characters visible', () => {
    assert.equal(safeEvidence(`a${RLO}b`), 'a<U+202E>b');
    assert.ok(safeEvidence(`x${' '.repeat(40)}y`).includes('<40 spaces>'));
    assert.ok(safeEvidence('z'.repeat(500)).length <= 120);
  });
  test('stripInvisible', () => {
    assert.equal(stripInvisible(`a${ZWSP}b${RLO}c`), 'abc');
  });
});

describe('encoding', () => {
  test('base64 round trip and invalid input', () => {
    assert.equal(utf8ToString(base64ToBytes(b64('héllo wörld'))!), 'héllo wörld');
    assert.equal(base64ToBytes('!!!!'), undefined);
    assert.equal(base64ToBytes('A'), undefined);
  });
  test('PowerShell encoded commands decode as UTF-16LE', () => {
    assert.equal(decodePowerShellEncoded(psEncode('Get-Date')), 'Get-Date');
    assert.equal(decodePowerShellEncoded('ABCDEFGHIJKLMNOPQRSTUVWX'), undefined);
  });
});

describe('punycode', () => {
  test('decodes RFC 3492 samples', () => {
    assert.equal(punycodeDecode('mnchen-3ya'), 'münchen');
    assert.equal(punycodeDecode('pple-43d'), `${ch(0x430)}pple`);
    assert.equal(punycodeDecode('!!!'), undefined);
  });
  test('toUnicodeHost flags invalid labels', () => {
    assert.deepEqual(toUnicodeHost('xn--mnchen-3ya.de'), { unicode: 'münchen.de', hadPunycode: true, invalid: false });
    assert.equal(toUnicodeHost('xn--a$b.com').invalid, true);
  });
});

describe('confusables and distance', () => {
  test('skeleton maps look-alikes', () => {
    assert.equal(skeleton(`p${ch(0x430)}yp${ch(0x430)}l`), 'paypal');
    assert.equal(skeleton('Café'), 'cafe');
  });
  test('mixed scripts', () => {
    assert.ok(isMixedScript(`p${ch(0x430)}ypal`));
    assert.ok(!isMixedScript('paypal'));
    assert.ok(!isMixedScript('東京tokyo'));
    assert.ok(isWholeScriptConfusable(`${ch(0x441)}${ch(0x43e)}${ch(0x441)}${ch(0x43e)}`));
  });
  test('leet variants', () => {
    assert.ok(leetVariants('paypa1').includes('paypal'));
    assert.ok(leetVariants('rnicrosoft').includes('microsoft'));
  });
  test('osa distance', () => {
    assert.equal(osaDistance('paypal', 'paypal'), 0);
    assert.equal(osaDistance('paypal', 'pyapal'), 1);
    assert.equal(osaDistance('abc', 'xyzabc', 2), 3);
  });
  test('optimised OSA distance equals a plain reference implementation (0.1.2)', () => {
    const reference = (a: string, b: string): number => {
      const d = Array.from({ length: a.length + 1 }, (_, i) => Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
      for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
          const row = d[i] as number[];
          const up = d[i - 1] as number[];
          row[j] = Math.min((up[j] as number) + 1, (row[j - 1] as number) + 1, (up[j - 1] as number) + (a[i - 1] === b[j - 1] ? 0 : 1));
          if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j] as number, ((d[i - 2] as number[])[j - 2] as number) + 1);
        }
      }
      return (d[a.length] as number[])[b.length] as number;
    };
    let seed = 7;
    const rand = (n: number): number => {
      seed = (seed * 1103515245 + 12345) >>> 0;
      return seed % n;
    };
    const word = (): string => Array.from({ length: 3 + rand(9) }, () => 'abcdeilmnopsy01'[rand(15)]).join('');
    for (let k = 0; k < 3000; k++) {
      const a = word();
      const b = k % 3 === 0 ? a.slice(0, rand(a.length)) + 'xy'.slice(0, rand(3)) + a.slice(rand(a.length)) : word();
      const ref = reference(a, b);
      assert.equal(osaDistance(a, b, 2), ref > 2 ? 3 : ref, `${a} / ${b}`);
    }
  });
  test('keyboard adjacency', () => {
    assert.ok(keyboardAdjacent('q', 'w'));
    assert.ok(keyboardAdjacent('a', 'q'));
    assert.ok(!keyboardAdjacent('b', 'f'));
  });
  test('typosquat classification is conservative', () => {
    assert.equal(classifyTyposquat('paypa1', 'paypal'), 'lookalike-chars');
    assert.equal(classifyTyposquat('pay-pal', 'paypal'), 'hyphenated');
    assert.equal(classifyTyposquat('paypall', 'paypal'), 'repetition');
    assert.equal(classifyTyposquat('pyapal', 'paypal'), 'transposition');
    assert.equal(classifyTyposquat('finance', 'binance'), undefined);
    assert.equal(classifyTyposquat('apply', 'apple'), undefined);
    assert.equal(classifyTyposquat('ups', 'ups'), undefined);
  });
});

describe('domains', () => {
  test('registrable domain via the Public Suffix List', () => {
    assert.equal(registrableDomain('https://a.b.example.co.uk/x'), 'example.co.uk');
    assert.equal(registrableDomain('login.example.com'), 'example.com');
    assert.equal(registrableDomain('http://203.0.113.1/'), null);
    assert.equal(registrableDomain(''), null);
  });
  test('private suffixes identify platform tenants', () => {
    const info = hostInfo('someone.github.io');
    assert.equal(info.domain, 'github.io');
    assert.equal(info.tenantDomain, 'someone.github.io');
  });
  test('hostMatches respects label boundaries', () => {
    assert.ok(hostMatches('a.example.com', 'example.com'));
    assert.ok(!hostMatches('badexample.com', 'example.com'));
  });
});

describe('validators', () => {
  test('Luhn, IBAN, Verhoeff', () => {
    assert.ok(luhnValid('4111111111111111'));
    assert.ok(!luhnValid('4111111111111112'));
    assert.ok(ibanValid('GB82 WEST 1234 5698 7654 32'));
    assert.ok(!ibanValid('GB82 WEST 1234 5698 7654 33'));
    assert.ok(verhoeffValid(withVerhoeff('23412341234')));
  });
  test('EMV parsing and CRC', () => {
    assert.equal(crc16Ccitt('123456789'), '29B1');
    assert.equal(parseEmv(PIX_QR())?.crcValid, true);
    assert.equal(parseEmv(PIX_QR(true))?.crcValid, false);
    assert.equal(parseEmv('0002'), undefined);
  });
});
