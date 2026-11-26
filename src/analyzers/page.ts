// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { platformOf } from '../core/brand-match.ts';
import { levelRank } from '../core/levels.ts';
import { capInput, firstMatch, normalizeForMatch } from '../core/text.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { COMMAND_LINE_HINT, EDUCATIONAL_PATTERNS, PAGE_RULES } from '../rules/page.ts';
import type { PageContext, RiskLevel, Verdict } from '../types.ts';
import { analyzeCommandInternal } from './command.ts';

const INSTRUCTION_TAGS = ['run-dialog', 'win-x', 'terminal', 'file-explorer', 'download-run', 'bypass-warning'];
const MAX_COMMAND_LINES = 40;

/**
 * Analyse the visible text of a page for "paste and run" instructions
 * (ClickFix, FileFix, fake CAPTCHA and fake error pages) in several languages.
 * Commands shown on the page are checked with {@link analyzeCommand}.
 */
export function analyzePageText(text: string, ctx?: PageContext): Verdict {
  return guarded('page', () => analyzePageInternal(text, ctx ?? {}));
}

function analyzePageInternal(input: unknown, ctx: PageContext): Verdict {
  const b = new VerdictBuilder('page');
  const { text: raw, truncated } = capInput(input);
  b.truncated = truncated;
  if (raw.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }
  const norm = normalizeForMatch(raw);
  b.matchPatterns(PAGE_RULES, norm.text, { norm, original: raw });

  // Commands written on the page itself.
  const lines = raw
    .split(/\r?\n/)
    .filter((l) => l.length > 0 && l.length <= 4000 && COMMAND_LINE_HINT.test(l))
    .slice(0, MAX_COMMAND_LINES);
  if (lines.length > 0) {
    const cmd = analyzeCommandInternal(lines.join('\n'), 0);
    if (levelRank(cmd.level) >= levelRank('medium')) {
      const top = cmd.findings[0];
      const severity: RiskLevel = cmd.level === 'critical' ? 'critical' : cmd.level === 'high' ? 'high' : 'medium';
      b.add('page.embedded-command', { severity, params: { command: top?.title ?? 'risky command' }, evidence: top?.evidence });
      b.meta['embeddedCommand'] = { level: cmd.level, score: cmd.score, ruleIds: cmd.findings.map((f) => f.ruleId).slice(0, 10) };
    }
  }

  // Instructions on a page anyone can publish (AI chat shares, site builders).
  if (typeof ctx.url === 'string' && ctx.url.length > 0) {
    const parsed = parseUrlLoose(ctx.url);
    if (parsed) {
      const platform = platformOf(parsed.url.hostname, parsed.url.pathname);
      if (platform) {
        b.meta['platform'] = platform.name;
        if (INSTRUCTION_TAGS.some((t) => b.hasTag(t))) b.add('page.ugc-host', { params: { platform: platform.name } });
      }
    }
  }

  // Articles that describe ClickFix are capped at medium.
  let educational = 0;
  for (const re of EDUCATIONAL_PATTERNS) if (firstMatch(re, norm.text)) educational++;
  if (educational >= 2) {
    b.add('page.educational');
    b.capLevel('medium');
  }

  b.applyCombos(PAGE_RULES);
  return b.build();
}
