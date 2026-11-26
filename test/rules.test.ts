// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { WEIGHT_BANDS } from '../src/core/levels.ts';
import { BRANDS, UNVERIFIED_BRAND_DOMAINS } from '../src/rules/brands.ts';
import { ALL_RULES, getRule, RULE_PREFIX } from '../src/rules/index.ts';
import { asLangPattern, ruleKind } from '../src/rules/types.ts';
import { ids } from './helpers.ts';
import { type CaseInput, RULE_CASES } from './rule-cases.ts';
import { runAnalyzer } from './run.ts';

const label = (c: CaseInput): string => {
  const s = typeof c === 'string' ? c : `${c.input} ${JSON.stringify(c.ctx ?? {})}`;
  return JSON.stringify(s.length > 70 ? `${s.slice(0, 67)}...` : s);
};

describe('rule registry', () => {
  test('rule ids are unique', () => {
    const seen = new Set<string>();
    for (const r of ALL_RULES) {
      assert.ok(!seen.has(r.id), `duplicate rule id ${r.id}`);
      seen.add(r.id);
    }
  });

  test('rule ids use the analyzer prefix', () => {
    for (const r of ALL_RULES) {
      if (r.id.startsWith('engine.')) continue;
      assert.ok(r.id.startsWith(RULE_PREFIX[r.analyzer]), `${r.id} should start with ${RULE_PREFIX[r.analyzer]}`);
    }
  });

  test('weights sit inside their severity band', () => {
    for (const r of ALL_RULES) {
      if (r.weight === undefined) continue;
      const [lo, hi] = WEIGHT_BANDS[r.severity];
      assert.ok(r.weight >= lo && r.weight <= hi, `${r.id}: weight ${r.weight} outside ${r.severity} band ${lo}-${hi}`);
    }
  });

  test('every rule has an English title and detail', () => {
    for (const r of ALL_RULES) {
      assert.ok(r.title.trim().length > 3, `${r.id} title`);
      assert.ok(r.detail.trim().length > 10, `${r.id} detail`);
      assert.ok(!/\s{2,}/.test(r.title), `${r.id} title has double spaces`);
    }
  });

  test('combo rules only reference known tags or rule ids', () => {
    const tags = new Set(ALL_RULES.flatMap((r) => [...(r.tags ?? [])]));
    for (const r of ALL_RULES) {
      for (const group of r.when ?? []) {
        for (const t of group) assert.ok(tags.has(t) || getRule(t) !== undefined, `${r.id} references unknown tag ${t}`);
      }
    }
  });

  test('non-English phrase patterns are flagged for native review', () => {
    for (const r of ALL_RULES) {
      for (const p of (r.patterns ?? []).map(asLangPattern)) {
        if (p.lang !== 'en' && p.lang !== '*') assert.equal(p.needsNativeReview, true, `${r.id} ${p.lang}`);
      }
    }
  });

  test('patterns avoid nested unbounded quantifiers (ReDoS lint)', () => {
    // Flags an innermost group that contains + or * and is itself repeated with + * or {n,}.
    const nested = /\((?:[^()\\]|\\.)*?[^\\][+*](?:[^()\\]|\\.)*?\)(?:[+*]|\{\d+,\})/;
    for (const r of ALL_RULES) {
      for (const p of [...(r.patterns ?? []).map((x) => asLangPattern(x).re), ...(r.requires ?? [])]) {
        assert.ok(!nested.test(p.source), `${r.id}: possible nested quantifier in /${p.source.slice(0, 80)}/`);
      }
    }
  });

  test('every rule has positive and negative cases', () => {
    for (const r of ALL_RULES) {
      if (r.id === 'engine.error') continue;
      const c = RULE_CASES[r.id];
      assert.ok(c, `missing RULE_CASES entry for ${r.id}`);
      assert.ok(c.pos.length > 0 && c.neg.length > 0, `${r.id} needs at least one positive and one negative case`);
    }
    for (const id of Object.keys(RULE_CASES)) assert.ok(getRule(id), `RULE_CASES has unknown rule ${id}`);
  });

  test('unverified brand domains are never treated as official', () => {
    const official = new Set(BRANDS.flatMap((b) => [...b.domains]));
    for (const [brand, domains] of Object.entries(UNVERIFIED_BRAND_DOMAINS)) {
      for (const d of domains) assert.ok(!official.has(d), `${brand}: ${d} is listed as unverified but used as official`);
    }
  });

  test('rule kinds are consistent', () => {
    for (const r of ALL_RULES) {
      const kind = ruleKind(r);
      if (kind === 'combo') assert.ok(!r.patterns, `${r.id} mixes when and patterns`);
    }
  });
});

describe('rule cases', () => {
  for (const [id, c] of Object.entries(RULE_CASES)) {
    const rule = getRule(id);
    if (!rule) continue;
    const silentPattern = rule.silent === true && (rule.patterns?.length ?? 0) > 0;
    const fires = (input: CaseInput): boolean => {
      if (silentPattern) {
        const text = typeof input === 'string' ? input : input.input;
        return (rule.patterns ?? []).some((p) => asLangPattern(p).re.test(text));
      }
      const v = runAnalyzer(rule.analyzer, input);
      if (c.observe) return c.observe(v);
      return ids(v).includes(id);
    };
    for (const p of c.pos) test(`${id} fires on ${label(p)}`, () => assert.ok(fires(p), `expected ${id}`));
    for (const n of c.neg) test(`${id} stays quiet on ${label(n)}`, () => assert.ok(!fires(n), `did not expect ${id}`));
  }
});
