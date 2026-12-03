// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import * as ag from '../src/index.ts';
import { CATALOG_EN } from '../src/i18n/index.ts';
import { ar } from '../src/i18n/locales/ar.ts';
import { es } from '../src/i18n/locales/es.ts';
import { fr } from '../src/i18n/locales/fr.ts';
import { hi } from '../src/i18n/locales/hi.ts';
import { id } from '../src/i18n/locales/id.ts';
import { pt } from '../src/i18n/locales/pt.ts';
import { ur } from '../src/i18n/locales/ur.ts';
import { MESSAGE_RULES } from '../src/rules/message.ts';
import { arm } from './helpers.ts';

const LOCALES = { es, fr, pt, ar, hi, ur, id };
const placeholders = (s: string): string[] => [...s.matchAll(/\{([a-zA-Z][a-zA-Z0-9_]*)\}/g)].map((m) => m[1] ?? '').sort();

describe('message catalogs', () => {
  for (const [loc, catalog] of Object.entries(LOCALES)) {
    test(`${loc}: every key exists in English`, () => {
      for (const key of Object.keys(catalog)) assert.ok(key in CATALOG_EN, `${loc} has unknown key ${key}`);
    });
    test(`${loc}: placeholders are a subset of the English ones`, () => {
      for (const [key, value] of Object.entries(catalog)) {
        const en = new Set(placeholders(CATALOG_EN[key] ?? ''));
        for (const p of placeholders(value)) assert.ok(en.has(p), `${loc} ${key} uses {${p}}`);
      }
    });
    test(`${loc}: all advice and level labels are translated`, () => {
      for (const key of Object.keys(CATALOG_EN).filter((k) => k.startsWith('advice.') || k.startsWith('level.'))) {
        assert.ok(key in catalog, `${loc} is missing ${key}`);
      }
    });
    test(`${loc}: every message warning a person can see is translated`, () => {
      for (const rule of MESSAGE_RULES.filter((r) => !r.silent)) {
        for (const part of ['title', 'detail']) {
          const key = `${rule.id}.${part}`;
          if (key in CATALOG_EN) assert.ok(key in catalog, `${loc} is missing ${key}`);
        }
      }
    });
    test(`${loc}: file is flagged as machine translation`, () => {
      const src = readFileSync(new URL(`../src/i18n/locales/${loc}.ts`, import.meta.url), 'utf8');
      assert.match(src, /MACHINE TRANSLATION, NEEDS NATIVE REVIEW/);
    });
  }
});

describe('localize', () => {
  const v = ag.analyzeCommand(arm('msh¦ta https://example.test/x # I am not a robot'));
  test('translates titles and advice, keeps rule ids', () => {
    const es = ag.localize(v, 'es-MX');
    assert.equal(es.meta?.['locale'], 'es');
    assert.equal(es.findings[0]?.ruleId, v.findings[0]?.ruleId);
    assert.equal(es.findings.find((f) => f.ruleId === 'cmd.combo.lure')?.title, 'Ataque tipo ClickFix: comando disfrazado');
    assert.equal(es.advice[0], 'No pegues ni ejecutes este comando.');
  });
  test('falls back to English for missing strings and counts them', () => {
    const fr = ag.localize(v, 'fr');
    const mshta = fr.findings.find((f) => f.ruleId === 'cmd.lolbin.mshta');
    assert.equal(mshta?.title, v.findings.find((f) => f.ruleId === 'cmd.lolbin.mshta')?.title);
    assert.ok(Number(fr.meta?.['untranslated']) > 0);
  });
  test('unknown locales resolve to English', () => {
    assert.equal(ag.resolveLocale('xx-YY'), 'en');
    assert.equal(ag.resolveLocale('pt_BR'), 'pt');
    assert.deepEqual(ag.localize(v, 'en').findings, v.findings);
  });
  test('right-to-left locales isolate interpolated values', () => {
    const u = ag.analyzeUrl('https://login-portal.example/', { pageTitle: 'PayPal: Log in', hasPasswordField: true });
    const arV = ag.localize(u, 'ar');
    const f = arV.findings.find((x) => x.ruleId === 'url.brand-impersonation');
    assert.ok(f?.detail.includes(`${String.fromCharCode(0x2068)}login-portal.example${String.fromCharCode(0x2069)}`));
  });
  test('does not mutate the input verdict', () => {
    const before = JSON.stringify(v);
    ag.localize(v, 'hi');
    assert.equal(JSON.stringify(v), before);
  });
  test('level labels and translate()', () => {
    assert.equal(ag.levelLabel('high', 'es'), 'Riesgo alto');
    assert.equal(ag.levelLabel('high', 'zz'), 'High risk');
    assert.equal(ag.translate('advice.url.dont-open', 'id'), 'Jangan buka tautan ini.');
    assert.equal(ag.translate('no.such.key', 'es'), undefined);
    assert.deepEqual([...ag.SUPPORTED_LOCALES].sort(), ['ar', 'en', 'es', 'fr', 'hi', 'id', 'pt', 'ur']);
  });
});
