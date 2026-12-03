// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { brandsClaimedInText, isKnownBrandHost, isOfficialFor } from '../core/brand-match.ts';
import { isMixedScript, scriptsOf } from '../core/confusables.ts';
import { hostInfo, hostMatches } from '../core/domain.ts';
import { capInput, charClass, normalizeForMatch, safeEvidence, WORD_CLASS } from '../core/text.ts';
import { extractUrls } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { UNVERIFIED_BRAND_DOMAINS } from '../rules/brands.ts';
import { FREE_EMAIL_DOMAINS, SHORTENERS } from '../rules/platforms.ts';
import { MESSAGE_RULES } from '../rules/message.ts';
import type { MessageContext, Verdict } from '../types.ts';
import { analyzeAuthInternal } from './auth.ts';
import { analyzeQrInternal } from './qr.ts';
import { analyzeUrlInternal } from './url.ts';

const MAX_LINKS = 5;
/** Invisible characters hidden inside words (zero-width joiner is excluded because emoji use it). */
const HIDDEN_IN_WORD_RE = new RegExp(`${WORD_CLASS}${charClass([[0xad, 0xad], [0x180e, 0x180e], [0x200b, 0x200c], [0x2060, 0x2060], [0xfeff, 0xfeff]])}{1,40}${WORD_CLASS}`, 'g');
const WORD_RE = new RegExp(`${WORD_CLASS}{3,40}`, 'g');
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
    if (/^[A-Za-z0-9_]+$/.test(w)) continue;
    const scripts = scriptsOf(w);
    if (scripts.size < 2 || !isMixedScript(w)) continue;
    if (scripts.has('Latin') && [...scripts].some((s) => LOOKALIKE_SCRIPTS.has(s))) {
      b.add('msg.mixed-script', { params: { word: w }, span: [m.index ?? 0, (m.index ?? 0) + w.length] });
      break;
    }
  }

  // Links: every one is checked with the URL and sign-in analyzers; app links
  // (tg://login, sgnl://linkdevice, upi://...) are classified like QR payloads.
  // An unknown destination enables the "story + link" combos.
  const found = extractUrls(raw, 10, { appLinks: true });
  const links = found.filter((l) => l.kind !== 'app');
  const appLinks = found.filter((l) => l.kind === 'app');
  if (links.length > 0) {
    b.add('msg.link');
    b.meta['links'] = links.map((l) => safeEvidence(l.url, 300));
  }
  if (appLinks.length > 0) {
    b.add('msg.link');
    b.meta['appLinks'] = appLinks.map((l) => safeEvidence(l.url, 300));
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
      // A sign-in link that arrives in a message was sent by someone: device-code and consent links are judged accordingly.
      b.merge(analyzeAuthInternal(link.url, { via: 'message' }), { minSeverity: 'low' });
    }
    for (const link of appLinks.slice(0, MAX_LINKS)) {
      b.add('msg.link-unofficial');
      b.merge(analyzeQrInternal(link.url), { minSeverity: 'low' });
    }
  }

  // The message speaks as a known company but its link goes somewhere else. Not judged: a link to any
  // known company's own site, a shortener (the destination is unknown), and domains a brand may use
  // but that could not be confirmed (UNVERIFIED_BRAND_DOMAINS).
  if (depth < 2 && links.length > 0) {
    const speakers = brandsClaimedInText(raw, true);
    if (speakers.length > 0) {
      for (const link of links.slice(0, MAX_LINKS)) {
        let info: ReturnType<typeof hostInfo>;
        try {
          info = hostInfo(new URL(link.url).hostname);
        } catch {
          continue;
        }
        const site = info.domain ?? info.host;
        if (!site || isKnownBrandHost(info) || SHORTENERS.some((s) => hostMatches(info.host, s))) continue;
        if (speakers.some((b) => (UNVERIFIED_BRAND_DOMAINS[b.id] ?? []).some((d) => hostMatches(info.host, d)))) continue;
        b.add('msg.brand-link-mismatch', { params: { brand: speakers[0]?.name ?? '', domain: site }, evidence: link.url });
        break;
      }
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
        const official = claimed[0]?.domains[0] ?? '';
        if (FREE_EMAIL_DOMAINS.includes(info.domain) || FREE_EMAIL_DOMAINS.includes(senderHost)) {
          b.add('msg.sender-freemail', { params: { brand, domain: info.domain, official }, evidence: sender });
        } else {
          b.add('msg.sender-mismatch', { params: { brand, domain: info.domain, official }, evidence: sender });
        }
      }
    }
  }

  b.applyCombos(MESSAGE_RULES);
  return b.build();
}
