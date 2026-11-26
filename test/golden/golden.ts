// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Golden outputs: every analyzer runs over every input below (the labelled
// corpus, every rule case, the extra realistic inputs, scaled-down regex bait
// and deterministic fuzz strings), and the verdict's level, score and sorted
// rule ids are compared with test/golden/verdicts.json. Any difference fails
// test/golden.test.ts; deliberate changes are recorded with
// `pnpm run golden:update` and reviewed in the diff.
//
// The stored file holds only input ids (a hash of the input), never the input
// text, so it never contains attack strings (CONVENTIONS.md section 6).

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { getRule } from '../../src/rules/index.ts';
import type { AnalyzerName, RiskLevel } from '../../src/types.ts';
import { CORPUS } from '../corpus.ts';
import { regexBait } from '../fixtures/bait.ts';
import { ch } from '../helpers.ts';
import { RULE_CASES } from '../rule-cases.ts';
import { type CaseInput, runAnalyzer } from '../run.ts';
import { EXTRA_INPUTS } from './extra.ts';

export const GOLDEN_FILE = fileURLToPath(new URL('./verdicts.json', import.meta.url));

export const ANALYZERS: readonly AnalyzerName[] = ['url', 'command', 'page', 'auth', 'qr', 'secrets', 'download', 'message'];

export interface GoldenInput {
  /** `<source>/<analyzer>/<hash of input and context>`: stable when inputs are reordered. */
  id: string;
  /** Human-readable origin for failure messages (never the input text itself). */
  label: string;
  /** The analyzer the input was written for; only that analyzer receives `ctx`. */
  analyzer: AnalyzerName;
  input: CaseInput;
}

export interface GoldenRecord {
  id: string;
  analyzer: AnalyzerName;
  level: RiskLevel;
  score: number;
  ruleIds: string[];
}

/** cyrb53: a fast 53-bit string hash (public domain), as 14 hex digits. */
function hash53(s: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761);
    h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0');
}

const textOf = (c: CaseInput): string => (typeof c === 'string' ? c : c.input);
const ctxOf = (c: CaseInput): Record<string, unknown> | undefined => (typeof c === 'string' ? undefined : c.ctx);

/** Deterministic fuzz strings (same generator family as the robustness test). */
function fuzzInputs(count: number): string[] {
  let seed = 0x60_1d_e4;
  const rand = (): number => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const alphabet = ['a', 'Z', '0', ' ', '.', '/', ':', '@', '%', '\\', '|', '-', '+', '"', "'", '\n', 'é', 'я', 'ا', 'ह', ch(0x200b), ch(0x202e), ch(0x1f600), 'http://', 'xn--', 'win+r', '://', '=', '?', '#', '&', 'ctrl+v', 'paypal', 'login', '.com', 'verify', 'otp', '$', 'base64'];
  const out: string[] = [];
  for (let k = 0; k < count; k++) {
    const n = Math.floor(rand() * 160);
    let s = '';
    for (let i = 0; i < n; i++) s += alphabet[Math.floor(rand() * alphabet.length)];
    out.push(s);
  }
  return out;
}

/** Every golden input, de-duplicated by id. */
export function goldenInputs(): GoldenInput[] {
  const list: GoldenInput[] = [];
  const seen = new Set<string>();
  const push = (source: string, label: string, analyzer: AnalyzerName, input: CaseInput): void => {
    const id = `${source}/${analyzer}/${hash53(`${textOf(input)}\u0001${JSON.stringify(ctxOf(input) ?? null)}`)}`;
    if (seen.has(id)) return;
    seen.add(id);
    list.push({ id, label, analyzer, input });
  };
  for (const s of CORPUS) push('corpus', `corpus ${s.label}: ${s.note}`, s.analyzer, s.ctx ? { input: s.input, ctx: s.ctx } : s.input);
  for (const [ruleId, c] of Object.entries(RULE_CASES)) {
    const analyzer = getRule(ruleId)?.analyzer ?? 'command';
    c.pos.forEach((input, i) => push('rule', `rule case ${ruleId} pos #${i}`, analyzer, input));
    c.neg.forEach((input, i) => push('rule', `rule case ${ruleId} neg #${i}`, analyzer, input));
  }
  for (const e of EXTRA_INPUTS) push('extra', `extra ${e.analyzer}: ${e.label}`, e.analyzer, e.input);
  regexBait(0.05).forEach((bait) => push('bait', `regex bait ${JSON.stringify(bait.name)} (5% size)`, 'command', bait.text));
  fuzzInputs(120).forEach((s, i) => push('fuzz', `fuzz #${i}`, 'message', s));
  return list;
}

/** Run every analyzer on every input. */
export function computeRecords(inputs: readonly GoldenInput[]): GoldenRecord[] {
  const out: GoldenRecord[] = [];
  for (const gi of inputs) {
    for (const analyzer of ANALYZERS) {
      const input: CaseInput = analyzer === gi.analyzer ? gi.input : textOf(gi.input);
      const v = runAnalyzer(analyzer, input);
      out.push({ id: gi.id, analyzer, level: v.level, score: v.score, ruleIds: v.findings.map((f) => f.ruleId).sort() });
    }
  }
  return out;
}

const key = (r: Pick<GoldenRecord, 'id' | 'analyzer'>): string => `${r.id} ${r.analyzer}`;

const FORMAT =
  'inputs maps each input id to its non-trivial verdicts, one string per analyzer: "<analyzer> <level> <score> <sorted rule ids>". ' +
  'An analyzer that is not listed returned level safe, score 0 and no findings.';

const isTrivial = (r: GoldenRecord): boolean => r.level === 'safe' && r.score === 0 && r.ruleIds.length === 0;
const encode = (r: GoldenRecord): string => [r.analyzer, r.level, String(r.score), ...r.ruleIds].join(' ');

/** Serialise records: one line per input id (sorted), trivial verdicts omitted, so diffs stay small and readable. */
export function serialize(records: readonly GoldenRecord[], engine: string): string {
  const byId = new Map<string, string[]>();
  for (const r of records) {
    const list = byId.get(r.id) ?? [];
    if (!isTrivial(r)) list.push(encode(r));
    byId.set(r.id, list);
  }
  const ids = [...byId.keys()].sort();
  const lines = ids.map((id) => `${JSON.stringify(id)}:${JSON.stringify((byId.get(id) ?? []).sort())}`);
  return `{"engine":${JSON.stringify(engine)},"format":${JSON.stringify(FORMAT)},"inputs":{\n${lines.join(',\n')}\n}}\n`;
}

/** Stored records keyed by "<id> <analyzer>", trivial verdicts expanded back. */
export function readGolden(): Map<string, GoldenRecord> {
  const parsed = JSON.parse(readFileSync(GOLDEN_FILE, 'utf8')) as { inputs: Record<string, string[]> };
  const out = new Map<string, GoldenRecord>();
  for (const [id, list] of Object.entries(parsed.inputs)) {
    for (const analyzer of ANALYZERS) out.set(key({ id, analyzer }), { id, analyzer, level: 'safe', score: 0, ruleIds: [] });
    for (const line of list) {
      const [analyzer, level, score, ...ruleIds] = line.split(' ');
      const r: GoldenRecord = { id, analyzer: analyzer as AnalyzerName, level: level as RiskLevel, score: Number(score), ruleIds };
      out.set(key(r), r);
    }
  }
  return out;
}

export function writeGolden(records: readonly GoldenRecord[], engine: string): void {
  writeFileSync(GOLDEN_FILE, serialize(records, engine));
}

/** Differences between stored and current records, described for a failure message. */
export function diffRecords(stored: ReadonlyMap<string, GoldenRecord>, current: readonly GoldenRecord[], labels: ReadonlyMap<string, string>): string[] {
  const out: string[] = [];
  const fmt = (r: GoldenRecord): string => `${r.level} ${r.score} [${r.ruleIds.join(', ')}]`;
  const currentKeys = new Set<string>();
  for (const r of current) {
    const k = key(r);
    currentKeys.add(k);
    const s = stored.get(k);
    const where = `${r.analyzer} on ${labels.get(r.id) ?? r.id} (${r.id})`;
    if (!s) out.push(`new input, not in golden file: ${where}`);
    else if (fmt(s) !== fmt(r)) out.push(`${where}\n    golden:  ${fmt(s)}\n    now:     ${fmt(r)}`);
  }
  for (const k of stored.keys()) if (!currentKeys.has(k)) out.push(`input removed: ${k}`);
  return out;
}
