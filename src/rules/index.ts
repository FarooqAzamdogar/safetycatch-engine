// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: CC-BY-4.0

import type { AnalyzerName } from '../types.ts';
import { AUTH_RULES } from './auth.ts';
import { COMMAND_RULES } from './command.ts';
import { DOWNLOAD_RULES } from './download.ts';
import { MESSAGE_RULES } from './message.ts';
import { PAGE_RULES } from './page.ts';
import { QR_RULES } from './qr.ts';
import { SECRET_RULES } from './secrets.ts';
import type { RuleDef } from './types.ts';
import { URL_RULES } from './url.ts';

/** Rules that are not tied to one analyzer. */
export const ENGINE_RULES: readonly RuleDef[] = [
  {
    id: 'engine.error',
    analyzer: 'url',
    severity: 'low',
    weight: 15,
    title: 'Could not finish checking',
    detail: 'Something went wrong while checking this, so the result is incomplete. Treat it with care.',
    tags: ['incomplete'],
    advice: ['advice.incomplete'],
  },
];

/** Every built-in rule. */
export const ALL_RULES: readonly RuleDef[] = [
  ...COMMAND_RULES,
  ...PAGE_RULES,
  ...URL_RULES,
  ...AUTH_RULES,
  ...QR_RULES,
  ...SECRET_RULES,
  ...DOWNLOAD_RULES,
  ...MESSAGE_RULES,
  ...ENGINE_RULES,
];

const BY_ID: ReadonlyMap<string, RuleDef> = new Map(ALL_RULES.map((r) => [r.id, r]));

/** Look up a rule by id. */
export function getRule(id: string): RuleDef | undefined {
  return BY_ID.get(id);
}

/** Rule-id prefix used by each analyzer. */
export const RULE_PREFIX: Readonly<Record<AnalyzerName, string>> = {
  command: 'cmd.',
  page: 'page.',
  url: 'url.',
  auth: 'auth.',
  qr: 'qr.',
  secrets: 'secret.',
  download: 'download.',
  message: 'msg.',
};

const BY_ANALYZER = new Map<AnalyzerName, RuleDef[]>();
for (const r of ALL_RULES) {
  if (r.id.startsWith('engine.')) continue;
  const list = BY_ANALYZER.get(r.analyzer) ?? [];
  list.push(r);
  BY_ANALYZER.set(r.analyzer, list);
}

/** All rules owned by one analyzer. */
export function rulesFor(analyzer: AnalyzerName): readonly RuleDef[] {
  return BY_ANALYZER.get(analyzer) ?? [];
}
