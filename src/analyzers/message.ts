// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { brandsClaimedInText, isKnownBrandHost, isOfficialFor } from '../core/brand-match.ts';
import { isMixedScript, scriptsOf } from '../core/confusables.ts';
import { hostInfo } from '../core/domain.ts';
import { capInput, normalizeForMatch, safeEvidence } from '../core/text.ts';
import { extractUrls } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { FREE_EMAIL_DOMAINS } from '../rules/platforms.ts';
import { MESSAGE_RULES } from '../rules/message.ts';
import type { MessageContext, Verdict } from '../types.ts';
import { analyzeUrlInternal } from './url.ts';

const MAX_LINKS = 5;
/** Invisible characters hidden inside words (zero-width joiner is excluded because emoji use it). */
const HIDDEN_IN_WORD_RE = /[\p{L}\p{N}][\u00ad\u200b\u200c\u2060\ufeff\u180e]+[\p{L}\p{N}]/gu;
const WORD_RE = /[\p{L}\p{M}]{3,40}/gu;
const LOOKALIKE_SCRIPTS = new Set(['Cyrillic', 'Greek', 'Armenian', 'Cherokee']);

/**
 * Check an SMS, WhatsApp, Telegram, email or social message for scam patterns
 * (parcel and toll fees, account scares, one-time-code requests, gift cards,
 * "Hi Mum" new-number scams, job and investment scams) and check every link
 * in it with {@link analyzeUrl}.
 */
export function analyzeMessage(text: string, ctx?: MessageContext): Verdict {
  return guarded('message', () => analyzeMessageInternal(text, ctx ?? {}, 0));
}

/** @internal */
export function analyzeMessageInternal(input: unknown, ctx: MessageContext, depth: number): Verdict {
  const b = new VerdictBuilder('message');
  const { text: raw, truncated } = capInput(input);
  b.truncated = truncated;
  if (ctx.channel) b.meta['channel'] = ctx.channel;
  if (raw.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }

  HIDDEN_IN_WORD_RE.lastIndex = 0;
  const hidden = raw.match(HIDDEN_IN_WORD_RE);
  if (hidden && hidden.length > 0) b.add('msg.hidden-chars', { params: { count: String(hidden.length) }, evidence: hidden[0] });

  const norm = normalizeForMatch(raw);
  b.matchPatterns(MESSAGE_RULES, norm.text, { norm, original: raw });

  let checkedWords = 0;
  WORD_RE.lastIndex = 0;
  for (const m of raw.matchAll(WORD_RE)) {
    if (checkedWords++ > 2000) break;
    const w = m[0];
    if (/^[\p{Script=Latin}\p{M}]+$/u.test(w)) continue;
    if (!isMixedScript(w)) continue;
    const scripts = scriptsOf(w);
    if (scripts.has('Latin') && [...scripts].some((s) => LOOKALIKE_SCRIPTS.has(s))) {
      b.add('msg.mixed-script', { params: { word: w }, span: [m.index ?? 0, (m.index ?? 0) + w.length] });
      break;
    }
  }

  // Links: every one is checked; an unknown destination enables the "story + link" combos.
  const links = extractUrls(raw, 10);
  if (links.length > 0) {
    b.add('msg.link');
    b.meta['links'] = links.map((l) => safeEvidence(l.url, 300));
  }
  if (depth < 2) {
    for (const link of links.slice(0, MAX_LINKS)) {
      let official = false;
      try {
        official = isKnownBrandHost(hostInfo(new URL(link.url).hostname));
      } catch {
        official = false;
      }
      if (!official) b.add('msg.link-unofficial');
      const v = analyzeUrlInternal(link.url, {}, depth + 1);
      b.merge(v, { minSeverity: 'low', exclude: (f) => f.ruleId === 'url.insecure-http' });
    }
  }

  // Sender address that does not match the brand the message claims to be from.
  const sender = typeof ctx.sender === 'string' ? ctx.sender.trim() : '';
  const at = sender.lastIndexOf('@');
  if (at > 0) {
    const senderHost = sender
      .slice(at + 1)
      .replace(/[>\s].*$/s, '')
      .toLowerCase();
    const info = hostInfo(senderHost);
    const claimed = brandsClaimedInText(raw);
    if (claimed.length > 0 && info.domain) {
      b.meta['claimedBrands'] = claimed.map((c) => c.name);
      if (!claimed.some((c) => isOfficialFor(c, info))) {
        const brand = claimed[0]?.name ?? '';
        if (FREE_EMAIL_DOMAINS.includes(info.domain) || FREE_EMAIL_DOMAINS.includes(senderHost)) {
          b.add('msg.sender-freemail', { params: { brand, domain: info.domain }, evidence: sender });
        } else {
          b.add('msg.sender-mismatch', { params: { brand, domain: info.domain }, evidence: sender });
        }
      }
    }
  }

  b.applyCombos(MESSAGE_RULES);
  return b.build();
}
