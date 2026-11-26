// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
// Rule format for SafetyCatch detection content. See docs/RULES.md.

import { type Clauses, requiredClauses } from '../core/prefilter.ts';
import { rx } from '../core/text.ts';
import type { AnalyzerName, RiskLevel } from '../types.ts';

/** A phrase pattern in a specific language. */
export interface LangPattern {
  readonly re: RegExp;
  /** BCP-47 language of the phrase (`en`, `es`, ... or `*` for language-neutral key names). */
  readonly lang: string;
  /** True until a native speaker has reviewed the phrase. All non-English patterns start as true. */
  readonly needsNativeReview?: boolean;
  /** Pattern source and flags before compilation (set by {@link phrase}), used for the literal pre-filter. */
  readonly source?: string;
  readonly flags?: string;
}

/**
 * One detection rule. Rules are data: an analyzer either matches `patterns`
 * against its input ("pattern rules"), evaluates `when` over the tags of other
 * findings ("combo rules"), or emits the rule from code by id ("check rules",
 * used for structural checks such as parsing a URL or a QR payload).
 */
export interface RuleDef {
  /** Stable id `<prefix>.<name>`; prefix matches the analyzer (`cmd`, `page`, `url`, `auth`, `qr`, `secret`, `download`, `msg`). Also the message key. */
  readonly id: string;
  readonly analyzer: AnalyzerName;
  /** Severity of this finding on its own. */
  readonly severity: RiskLevel;
  /** Contribution to the 0-100 score. Must lie in the severity's band (see `WEIGHT_BANDS`). Defaults to the band default. */
  readonly weight?: number;
  /** Plain-language headline. May contain `{param}` placeholders. */
  readonly title: string;
  /** What we saw and why it matters (one or two sentences, about a 12-year-old's reading level). */
  readonly detail: string;
  /** Tags used by combo rules and by analyzers (for example `download`, `execute`, `lure`). */
  readonly tags?: readonly string[];
  /** Pattern rules: the rule fires when any pattern matches. */
  readonly patterns?: readonly (RegExp | LangPattern)[];
  /** Pattern rules: every one of these must also match somewhere in the input (context gate). */
  readonly requires?: readonly RegExp[];
  /** Pattern rules: ignore a match when this matches the 40 characters before it (negation such as "do not share"). */
  readonly notAfter?: RegExp;
  /**
   * Combo rules: fires when, for every group, at least one existing finding has
   * one of the group's tags or rule ids. Findings that satisfy a combo are
   * "absorbed": they stay visible but their weight is replaced by the combo's.
   */
  readonly when?: readonly (readonly string[])[];
  /** Signal rules set tags for combos but never appear as findings. */
  readonly silent?: boolean;
  /** Advice keys (see `src/i18n/advice.ts`) shown when this rule fires. */
  readonly advice?: readonly string[];
  /** Public sources describing the technique. */
  readonly refs?: readonly string[];
}

/** Rule kind derived from its fields. */
export type RuleKind = 'pattern' | 'combo' | 'check';

/** Kind of a rule: `pattern` if it has patterns, `combo` if it has `when`, otherwise `check`. */
export function ruleKind(rule: RuleDef): RuleKind {
  if (rule.when && rule.when.length > 0) return 'combo';
  if (rule.patterns && rule.patterns.length > 0) return 'pattern';
  return 'check';
}

/** Normalise a pattern entry to a {@link LangPattern}. */
export function asLangPattern(p: RegExp | LangPattern): LangPattern {
  return p instanceof RegExp ? { re: p, lang: '*' } : p;
}

/**
 * A phrase pattern compiled on first use (and then cached), so importing the
 * engine does not pay for regular expressions an app may never run. `\b` in
 * `source` becomes a script-aware word boundary (see `rx`). Non-English
 * patterns are flagged for native review automatically.
 */
export function phrase(lang: string, source: string, flags = ''): LangPattern {
  let compiled: RegExp | undefined;
  return {
    lang,
    needsNativeReview: lang !== 'en' && lang !== '*',
    source,
    flags,
    get re(): RegExp {
      compiled ??= rx(source, flags);
      return compiled;
    },
  };
}

const LITERALS = new WeakMap<object, Clauses | null>();

/**
 * Required literal clauses of the pattern (see `core/prefilter.ts`): every match
 * contains a string from each clause. `undefined` when the pattern has no useful
 * pre-filter. Analysed on first use and cached; rule patterns normally come
 * precomputed from `prefilters.generated.ts` instead (see `prefilter-table.ts`).
 */
export function literalsOf(p: RegExp | LangPattern): Clauses | undefined {
  let lits = LITERALS.get(p);
  if (lits === undefined) {
    const { source, flags } = patternSource(p);
    lits = requiredClauses(source, flags) ?? null;
    LITERALS.set(p, lits);
  }
  return lits ?? undefined;
}

/**
 * Source and flags a pattern runs with. Phrase patterns report theirs without being
 * compiled (`\b` in a phrase is a zero-width boundary either way).
 */
export function patternSource(p: RegExp | LangPattern): { source: string; flags: string } {
  if (p instanceof RegExp) return { source: p.source, flags: p.flags };
  if (p.source !== undefined) return { source: p.source, flags: rxFlags(p.source, p.flags ?? '') };
  return { source: p.re.source, flags: p.re.flags };
}

/** Flags `rx` compiles a phrase with (it adds `u` for `\p{...}` and `\u{...}`). */
function rxFlags(source: string, flags: string): string {
  return /\\[pPu]\{/.test(source) && !flags.includes('u') ? `${flags}u` : flags;
}

/** True for a case-insensitive pattern (its literals are lower case and must be checked against lower-cased text). */
export function ignoresCase(p: RegExp | LangPattern): boolean {
  if (p instanceof RegExp) return p.flags.includes('i');
  return (p.flags ?? (p.source === undefined ? p.re.flags : '')).includes('i');
}
