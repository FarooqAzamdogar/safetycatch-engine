// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { DEFAULT_WEIGHTS } from '../core/levels.ts';
import type { AnalyzerName, RiskLevel } from '../types.ts';
import { ALL_RULES } from './index.ts';
import { asLangPattern, ruleKind, type RuleKind } from './types.ts';

/** Public, read-only description of a rule (for settings screens, docs and allowlists). */
export interface RuleInfo {
  id: string;
  analyzer: AnalyzerName | 'engine';
  kind: RuleKind;
  severity: RiskLevel;
  weight: number;
  title: string;
  detail: string;
  tags: string[];
  /** Languages covered by the rule's patterns (`*` = language-neutral). */
  languages: string[];
  /** True when at least one pattern still needs review by a native speaker. */
  needsNativeReview: boolean;
  refs: string[];
}

/** List every built-in rule (silent signal rules included). */
export function listRules(): RuleInfo[] {
  return ALL_RULES.map((r) => {
    const patterns = (r.patterns ?? []).map(asLangPattern);
    return {
      id: r.id,
      analyzer: r.id.startsWith('engine.') ? 'engine' : r.analyzer,
      kind: ruleKind(r),
      severity: r.severity,
      weight: r.weight ?? DEFAULT_WEIGHTS[r.severity],
      title: r.title,
      detail: r.detail,
      tags: [...(r.tags ?? [])],
      languages: [...new Set(patterns.map((p) => p.lang))],
      needsNativeReview: patterns.some((p) => p.needsNativeReview === true),
      refs: [...(r.refs ?? [])],
    };
  });
}
