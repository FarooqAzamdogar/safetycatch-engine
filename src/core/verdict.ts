// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { ADVICE_EN, DEFAULT_ADVICE } from '../i18n/advice.ts';
import { getRule } from '../rules/index.ts';
import { tableClauses } from '../rules/prefilter-table.ts';
import { asLangPattern, ignoresCase, type LangPattern, literalsOf, type RuleDef } from '../rules/types.ts';
import { type Clauses, LONG_TEXT, mayMatchAll, TextIndex } from './prefilter.ts';
import type { AnalyzerName, Finding, RiskLevel, Verdict } from '../types.ts';
import { combineWeights, DEFAULT_WEIGHTS, levelFromScore, levelRank, maxLevel } from './levels.ts';
import { firstMatch, globalize, mapSpan, type Normalized, safeEvidence } from './text.ts';

/** Maximum findings returned in one verdict (most severe first). */
const MAX_FINDINGS = 50;
/** Maximum advice lines in one verdict. */
const MAX_ADVICE = 4;

/** Replace `{name}` placeholders. Unknown placeholders become an empty string. */
function interpolate(template: string, params: Readonly<Record<string, string>> | undefined): string {
  return template.replace(/\{([a-zA-Z][a-zA-Z0-9_]*)\}/g, (_m, name: string) => params?.[name] ?? '');
}

/** Score weight of a finding, derived from its rule and severity (so merged findings keep their weight). */
function weightOf(finding: Pick<Finding, 'ruleId' | 'severity'>): number {
  const rule = getRule(finding.ruleId);
  if (rule && rule.severity === finding.severity) return rule.weight ?? DEFAULT_WEIGHTS[rule.severity];
  return DEFAULT_WEIGHTS[finding.severity] ?? 0;
}

interface Item {
  finding: Finding;
  weight: number;
  tags: readonly string[];
  absorbed: boolean;
  order: number;
}

/** Options for {@link VerdictBuilder.add}. */
export interface AddOptions {
  evidence?: string | undefined;
  span?: [number, number] | undefined;
  params?: Record<string, string> | undefined;
  /** Override the rule's severity (the weight then defaults to that severity's default). */
  severity?: RiskLevel | undefined;
  extraTags?: readonly string[] | undefined;
}

/**
 * Collects findings for one analysis and turns them into a {@link Verdict}:
 * deduplication, combo rules, scoring, level, advice and sorting.
 */
export class VerdictBuilder {
  readonly analyzer: AnalyzerName;
  readonly meta: Record<string, unknown> = {};
  truncated = false;
  private readonly items: Item[] = [];
  private readonly signalTags = new Set<string>();
  private readonly firedIds = new Set<string>();
  private incomplete = false;
  private levelCap: RiskLevel | undefined;
  private order = 0;

  constructor(analyzer: AnalyzerName) {
    this.analyzer = analyzer;
  }

  /** Add a finding for a registered rule. Returns the finding (or `undefined` for silent signal rules). */
  add(ruleId: string, opts: AddOptions = {}): Finding | undefined {
    const rule = getRule(ruleId);
    if (!rule) throw new Error(`unknown rule ${ruleId}`);
    const tags = [...(rule.tags ?? []), ...(opts.extraTags ?? [])];
    if (rule.silent) {
      this.firedIds.add(ruleId);
      for (const t of tags) this.signalTags.add(t);
      return undefined;
    }
    const severity = opts.severity ?? rule.severity;
    const weight = severity === rule.severity ? (rule.weight ?? DEFAULT_WEIGHTS[severity]) : DEFAULT_WEIGHTS[severity];
    const params = opts.params ? sanitizeParams(opts.params) : undefined;
    const finding: Finding = {
      ruleId,
      severity,
      title: interpolate(rule.title, params),
      detail: interpolate(rule.detail, params),
      messageKey: ruleId,
    };
    if (opts.evidence !== undefined && opts.evidence.length > 0) finding.evidence = safeEvidence(opts.evidence);
    if (opts.span) finding.span = opts.span;
    if (params && Object.keys(params).length > 0) finding.params = params;
    return this.push(finding, weight, tags);
  }

  /** Add a finding produced by another analyzer (keeps its rule id, severity and wording). */
  addFinding(finding: Finding, extraTags: readonly string[] = []): Finding | undefined {
    const rule = getRule(finding.ruleId);
    const tags = [...(rule?.tags ?? []), ...extraTags];
    const copy: Finding = { ...finding };
    if (finding.params) copy.params = { ...finding.params };
    if (finding.span) copy.span = [finding.span[0], finding.span[1]];
    return this.push(copy, weightOf(finding), tags);
  }

  /**
   * Merge another verdict's findings. Spans are dropped because they refer to
   * the other input. Use `minSeverity` to keep only meaningful findings.
   */
  merge(
    sub: Verdict,
    opts: { minSeverity?: RiskLevel; extraTags?: readonly string[]; exclude?: (f: Finding) => boolean; evidencePrefix?: string } = {},
  ): number {
    let n = 0;
    for (const f of sub.findings) {
      if (f.ruleId === 'engine.error') continue;
      if (opts.minSeverity && levelRank(f.severity) < levelRank(opts.minSeverity)) continue;
      if (opts.exclude?.(f)) continue;
      const copy: Finding = { ...f };
      delete copy.span;
      if (opts.evidencePrefix) copy.evidence = safeEvidence(`${opts.evidencePrefix}${f.evidence ?? ''}`);
      if (this.addFinding(copy, opts.extraTags)) n++;
    }
    if (sub.meta?.['incomplete'] === true) this.markIncomplete();
    return n;
  }

  private push(finding: Finding, weight: number, tags: readonly string[]): Finding | undefined {
    const dup = this.items.find((it) => it.finding.ruleId === finding.ruleId && it.finding.evidence === finding.evidence);
    if (dup) {
      if (levelRank(finding.severity) > levelRank(dup.finding.severity)) {
        dup.finding = finding;
        dup.weight = weight;
      }
      return dup.finding;
    }
    this.firedIds.add(finding.ruleId);
    this.items.push({ finding, weight, tags, absorbed: false, order: this.order++ });
    return finding;
  }

  /** True when a rule already fired (including silent rules). */
  has(ruleId: string): boolean {
    return this.firedIds.has(ruleId);
  }

  /** True when any finding or signal carries the tag. */
  hasTag(tag: string): boolean {
    return this.signalTags.has(tag) || this.items.some((it) => it.tags.includes(tag));
  }

  /** Set a tag without a visible finding. */
  setTag(tag: string): void {
    this.signalTags.add(tag);
  }

  /** Remove a tag that was set by a silent signal rule. */
  clearTag(tag: string): void {
    this.signalTags.delete(tag);
  }

  /** Remove findings (used when a context such as an official installer explains them). */
  remove(predicate: (finding: Finding, tags: readonly string[]) => boolean): number {
    let removed = 0;
    for (let i = this.items.length - 1; i >= 0; i--) {
      const it = this.items[i] as Item;
      if (predicate(it.finding, it.tags)) {
        this.items.splice(i, 1);
        removed++;
      }
    }
    return removed;
  }

  /** Current findings (unsorted). */
  get findings(): readonly Finding[] {
    return this.items.map((it) => it.finding);
  }

  /** Record that the analysis could not finish. The verdict will never be `safe`. */
  markIncomplete(): void {
    this.incomplete = true;
  }

  /** Cap the final level (used for strong mitigating context). Findings of higher severity are downgraded. */
  capLevel(level: RiskLevel): void {
    this.levelCap = level;
  }

  /**
   * Match the analyzer's pattern rules against text.
   * When `norm` is given, `text` is the normalised text and spans are mapped back to `original`.
   */
  matchPatterns(
    rules: readonly RuleDef[],
    text: string,
    opts: { norm?: Normalized; original?: string; spans?: boolean; evidencePrefix?: string; skip?: (rule: RuleDef) => boolean } = {},
  ): void {
    // Literal pre-filter: most patterns cannot match because a word they need is absent.
    let exact: TextIndex | undefined;
    let lowered: TextIndex | undefined;
    const long = text.length >= LONG_TEXT;
    const possible = (c: Prefiltered): boolean => {
      const lits = long ? literalsOf(c.p) : c.lits;
      return lits === undefined || mayMatchAll(lits, c.ci ? (lowered ??= new TextIndex(text.toLowerCase())) : (exact ??= new TextIndex(text)));
    };
    for (const { rule, patterns, requires } of prefiltered(rules)) {
      if (patterns.length === 0 || this.firedIds.has(rule.id)) continue;
      if (opts.skip?.(rule)) continue;
      if (requires && !requires.every((c) => possible(c) && firstMatch(c.p as RegExp, text) !== undefined)) continue;
      for (const c of patterns) {
        if (!possible(c)) continue;
        const lp = asLangPattern(c.p);
        const hit = this.findMatch(lp.re, text, rule.notAfter);
        if (!hit) continue;
        let span: [number, number] | undefined;
        if (opts.spans !== false) {
          if (opts.norm && opts.original !== undefined) span = mapSpan(opts.norm, opts.original, hit.index, hit.index + hit.text.length);
          else span = [hit.index, hit.index + hit.text.length];
        }
        const evidence = (opts.evidencePrefix ?? '') + hit.text;
        const extra = lp.lang !== '*' && lp.lang !== 'en' ? { lang: lp.lang } : undefined;
        this.add(rule.id, { evidence, span, params: extra });
        break;
      }
    }
  }

  private findMatch(re: RegExp, text: string, notAfter: RegExp | undefined): { index: number; text: string } | undefined {
    if (!notAfter) return firstMatch(re, text);
    const g = globalize(re); // cached: rebuilding regexes on every call was a major slowdown
    g.lastIndex = 0;
    let m: RegExpExecArray | null;
    let guard = 0;
    let found: { index: number; text: string } | undefined;
    while ((m = g.exec(text)) !== null && guard++ < 50) {
      const before = text.slice(Math.max(0, m.index - 40), m.index);
      if (!notAfter.test(before)) {
        found = { index: m.index, text: m[0] };
        break;
      }
      if (m[0].length === 0) g.lastIndex++;
    }
    g.lastIndex = 0;
    return found;
  }

  /** Evaluate combo rules (highest weight first). See RuleDef.when. */
  applyCombos(rules: readonly RuleDef[]): void {
    const combos = rules.filter((r) => r.when && r.when.length > 0).sort((a, b) => (b.weight ?? 0) - (a.weight ?? 0));
    for (const combo of combos) {
      if (this.firedIds.has(combo.id)) continue;
      const contributing = new Set<Item>();
      let ok = true;
      for (const group of combo.when ?? []) {
        const matched = this.items.filter((it) => !it.tags.includes('combo') && (group.includes(it.finding.ruleId) || it.tags.some((t) => group.includes(t))));
        const signal = group.some((t) => this.signalTags.has(t));
        if (matched.length === 0 && !signal) {
          ok = false;
          break;
        }
        for (const it of matched) contributing.add(it);
      }
      if (!ok) continue;
      if (contributing.size > 0 && [...contributing].every((it) => it.absorbed)) continue;
      const finding = this.add(combo.id);
      if (!finding) continue;
      for (const it of contributing) it.absorbed = true;
    }
  }

  /** Produce the final verdict. */
  build(): Verdict {
    if (this.incomplete && !this.firedIds.has('engine.error')) this.add('engine.error');
    const bestPerRule = new Map<string, number>();
    let floor: RiskLevel = 'safe';
    for (const it of this.items) {
      floor = maxLevel(floor, it.finding.severity);
      if (it.absorbed) continue;
      bestPerRule.set(it.finding.ruleId, Math.max(bestPerRule.get(it.finding.ruleId) ?? 0, it.weight));
    }
    let score = combineWeights(bestPerRule.values());
    let level = maxLevel(levelFromScore(score), floor);
    if (this.levelCap && levelRank(level) > levelRank(this.levelCap)) {
      level = this.levelCap;
      score = Math.min(score, 54);
      for (const it of this.items) if (levelRank(it.finding.severity) > levelRank(this.levelCap)) it.finding.severity = this.levelCap;
    }
    if (this.incomplete && level === 'safe') level = 'low';

    const sorted = [...this.items].sort(
      (a, b) => levelRank(b.finding.severity) - levelRank(a.finding.severity) || b.weight - a.weight || a.order - b.order,
    );
    const findings = sorted.slice(0, MAX_FINDINGS).map((it) => it.finding);

    const adviceKeys: string[] = [];
    for (const it of sorted) {
      for (const key of getRule(it.finding.ruleId)?.advice ?? []) if (!adviceKeys.includes(key)) adviceKeys.push(key);
    }
    for (const key of DEFAULT_ADVICE[this.analyzer]?.[level] ?? []) if (!adviceKeys.includes(key)) adviceKeys.push(key);
    if (level !== 'safe') {
      const i = adviceKeys.indexOf('advice.safe');
      if (i >= 0) adviceKeys.splice(i, 1);
    }
    const advice = adviceKeys
      .slice(0, MAX_ADVICE)
      .map((k) => ADVICE_EN[k])
      .filter((s): s is string => typeof s === 'string');

    const verdict: Verdict = { analyzer: this.analyzer, level, score, findings, advice };
    if (this.truncated) verdict.truncated = true;
    const meta = { ...this.meta };
    if (this.incomplete) meta['incomplete'] = true;
    if (Object.keys(meta).length > 0) verdict.meta = meta;
    return verdict;
  }
}

/** A pattern with its literal pre-filter (see `core/prefilter.ts`). */
interface Prefiltered {
  p: RegExp | LangPattern;
  /** Best clause from the generated table (used for short texts). */
  lits: Clauses | undefined;
  /** Case-insensitive: the literals are checked against lower-cased text. */
  ci: boolean;
}

interface PrefilteredRule {
  rule: RuleDef;
  patterns: Prefiltered[];
  requires: Prefiltered[] | undefined;
}

// One table per rule list, built on first use; the patterns themselves still compile lazily.
const PREFILTERED = new WeakMap<readonly RuleDef[], PrefilteredRule[]>();

function prefiltered(rules: readonly RuleDef[]): PrefilteredRule[] {
  let table = PREFILTERED.get(rules);
  if (!table) {
    table = rules.map((rule) => {
      const patterns = rule.patterns ?? [];
      const entry = (p: RegExp | LangPattern, i: number): Prefiltered => ({ p, lits: tableClauses(rule.id, i, p), ci: ignoresCase(p) });
      return { rule, patterns: patterns.map(entry), requires: rule.requires?.map((re, i) => entry(re, patterns.length + i)) };
    });
    PREFILTERED.set(rules, table);
  }
  return table;
}

function sanitizeParams(params: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(params)) {
    if (typeof v !== 'string') continue;
    // Params are clean values (trimmed). Only template fragments, whose names end in
    // "Text" (amountText = ' (amount 20 INR)'), keep their spacing and punctuation.
    out[k] = safeEvidence(v, 160, !k.endsWith('Text'));
  }
  return out;
}

/** Verdict returned when an analyzer throws: never `safe`, flagged incomplete. */
export function errorVerdict(analyzer: AnalyzerName): Verdict {
  const b = new VerdictBuilder(analyzer);
  b.markIncomplete();
  return b.build();
}

/** Run an analyzer body; on any exception return {@link errorVerdict} instead of throwing. */
export function guarded<T extends Verdict>(analyzer: AnalyzerName, body: () => T, onError?: (v: Verdict) => T): T {
  try {
    return body();
  } catch {
    const v = errorVerdict(analyzer);
    return onError ? onError(v) : (v as T);
  }
}
