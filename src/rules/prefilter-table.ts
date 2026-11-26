// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Literal pre-filters of the rule patterns, precomputed into prefilters.generated.ts
// so the first call of an analyzer does not analyse hundreds of pattern sources.

import { type Clauses, requiredClauses } from '../core/prefilter.ts';
import { ALL_RULES } from './index.ts';
import { EDUCATIONAL_PATTERNS } from './page.ts';
import { PREFILTER_JSON } from './prefilters.generated.ts';
import { type LangPattern, literalsOf, patternSource } from './types.ts';

/** `[source length, best clause or null]` for one pattern. */
type Entry = [number, string[] | null];
type Table = Record<string, Entry[]>;

/** Table key of the page analyzer's "article about ClickFix" patterns. */
export const EDUCATIONAL_KEY = '#educational';

/** Compute the table: per rule id, the entries of its patterns, then of its `requires` regexes. */
export function prefilterEntries(): Table {
  const table: Table = {};
  const entry = (p: RegExp | LangPattern): Entry => {
    const { source, flags } = patternSource(p);
    // Only the best clause: it decides almost every short text. The other clauses matter for
    // long (often hostile) texts and are analysed at run time the first time one arrives.
    const best = requiredClauses(source, flags)?.[0];
    return [source.length, best ? [...best] : null];
  };
  for (const r of ALL_RULES) {
    const list = [...(r.patterns ?? []), ...(r.requires ?? [])];
    if (list.length > 0) table[r.id] = list.map(entry);
  }
  table[EDUCATIONAL_KEY] = EDUCATIONAL_PATTERNS.map(entry);
  return table;
}

let parsed: Table | undefined;

/**
 * Pre-filter clauses of pattern `index` of a table key (a rule's patterns come first,
 * then its `requires` regexes). For a short text: the best clause from the generated
 * table, when its entry still fits the pattern (same source length). For a long text, or
 * a missing entry: all clauses, analysed now and cached. A stale table also fails
 * test/prefilter.test.ts.
 */
export function tableClauses(key: string, index: number, p: RegExp | LangPattern, longText = false): Clauses | undefined {
  if (!longText) {
    parsed ??= JSON.parse(PREFILTER_JSON) as Table;
    const e = parsed[key]?.[index];
    if (e && e[0] === patternSource(p).source.length) return e[1] ? [e[1]] : undefined;
  }
  return literalsOf(p);
}
