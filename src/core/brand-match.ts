// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { ACTION_WORDS, BRANDS, type Brand } from '../rules/brands.ts';
import { PLATFORMS, type Platform } from '../rules/platforms.ts';
import { hostMatches, type HostInfo } from './domain.ts';
import { TextIndex } from './prefilter.ts';

/** Country-code TLDs that are also popular vanity or typo endings (".co" for ".com", ".cm"); never treated as a brand's regional site. */
const NOT_REGIONAL_CCTLDS: ReadonlySet<string> = new Set([
  'cm', 'co', 'om', 'ne', 'cc', 'ws', 'tk', 'ml', 'ga', 'cf', 'gq', 'nu', 'to', 'ly', 'me', 'io', 'ai', 'tv', 'gg', 'sh', 'la', 'st', 'su', 'pw', 'cx', 'vu', 'fm', 'am', 'ms', 'is', 'so', 'tw',
]);

function lastLabel(host: string): string {
  return host.slice(host.lastIndexOf('.') + 1);
}

/** True when a public suffix is a country-code domain (2-letter last label). */
function isCountryCodeSuffix(suffix: string | null): boolean {
  if (!suffix) return false;
  const tld = lastLabel(suffix);
  return /^[a-z]{2}$/.test(tld);
}

/** True for a domain under one of the brand's own TLDs ("cloud.microsoft"): its first label is not a brand name. */
const onBrandTld = (brand: Brand, domain: string): boolean => brand.brandTlds?.includes(lastLabel(domain)) ?? false;
/** Content-delivery names ("oaistatic", "fbcdn"): nobody is lured by a misspelling of them, and "<x>static" is a common pattern. */
const INFRA_LABEL_RE = /(?:static|cdn|img|usercontent)$/;

/** The label of each official domain ("paypal" for paypal.com), used for look-alike checks. */
function brandLabels(brand: Brand): string[] {
  const labels = new Set<string>();
  for (const d of brand.domains) {
    const label = d.split('.')[0] ?? '';
    if (label.length >= 4 && !onBrandTld(brand, d) && !INFRA_LABEL_RE.test(label)) labels.add(label);
  }
  for (const k of brand.keywords) if (k.length >= 5) labels.add(k);
  return [...labels];
}

const LABELS: ReadonlyMap<string, readonly string[]> = new Map(BRANDS.map((b) => [b.id, brandLabels(b)]));

/** Look-alike comparison labels for a brand. */
export function labelsOf(brand: Brand): readonly string[] {
  return LABELS.get(brand.id) ?? [];
}

/** First label of each official domain ("paypal" for paypal.com), for the regional ccTLD check. */
const DOMAIN_LABELS: ReadonlyMap<string, ReadonlySet<string>> = new Map(BRANDS.map((b) => [b.id, new Set(b.domains.filter((d) => !onBrandTld(b, d)).map((d) => d.split('.')[0] ?? ''))]));
const BY_ID: ReadonlyMap<string, Brand> = new Map(BRANDS.map((b) => [b.id, b]));

function officialUncached(brand: Brand, info: HostInfo, tld: string): boolean {
  if (info.domain && brand.domains.includes(info.domain)) return true;
  if (brand.brandTlds?.includes(tld)) return true;
  if (brand.officialTenants?.some((t) => hostMatches(info.host, t))) return true;
  return (
    brand.ccTldVariants === true &&
    info.domainLabel !== null &&
    info.domainLabel !== '' &&
    isCountryCodeSuffix(info.publicSuffix) &&
    !NOT_REGIONAL_CCTLDS.has(lastLabel(info.publicSuffix ?? '')) &&
    (DOMAIN_LABELS.get(brand.id)?.has(info.domainLabel) ?? false)
  );
}

// The brands that own a host, computed once per HostInfo: one URL check asks this
// question a few hundred times (every brand, in several passes).
const OFFICIAL = new WeakMap<HostInfo, ReadonlySet<string>>();

function officialIds(info: HostInfo): ReadonlySet<string> {
  let ids = OFFICIAL.get(info);
  if (!ids) {
    const set = new Set<string>();
    if (!info.isIp) {
      const tld = lastLabel(info.host);
      for (const b of BRANDS) if (officialUncached(b, info, tld)) set.add(b.id);
    }
    ids = set;
    OFFICIAL.set(info, ids);
  }
  return ids;
}

/** True when the host belongs to the brand (official domain, brand TLD, official tenant or regional ccTLD site). */
export function isOfficialFor(brand: Brand, info: HostInfo): boolean {
  if (info.isIp) return false;
  if (BY_ID.get(brand.id) !== brand) return officialUncached(brand, info, lastLabel(info.host));
  return officialIds(info).has(brand.id);
}

/** First brand that officially owns this host, if any. */
export function officialBrandOf(info: HostInfo): Brand | undefined {
  const ids = officialIds(info);
  return ids.size === 0 ? undefined : BRANDS.find((b) => ids.has(b.id));
}

/** Split a host label into word tokens ("secure-paypal2login" → ["secure", "paypal", "login"]). */
export function tokenize(label: string): string[] {
  return label.split(/[^a-z]+/).filter((t) => t.length > 0);
}

/** Action words present in a list of tokens or inside a label. */
export function actionWordIn(label: string): string | undefined {
  const tokens = tokenize(label);
  for (const w of ACTION_WORDS) {
    if (w.includes('-')) {
      if (label.includes(w)) return w;
    } else if (tokens.includes(w)) return w;
  }
  // Glued words such as "paypallogin" or "verifyapple".
  for (const w of ['login', 'signin', 'verify', 'secure', 'account', 'update', 'wallet', 'support', 'billing', 'recovery', 'unlock']) {
    if (label.includes(w)) return w;
  }
  return undefined;
}

const isLetter = (ch: string | undefined): boolean => ch !== undefined && ch >= 'a' && ch <= 'z';

/**
 * A distinctive brand keyword inside a host label ("paypal-secure", "mypaypal",
 * "securepaypallogin"). A keyword inside a listed ordinary word ("revolution",
 * "teleamazonas") or, for `boundaryKeywords`, not at a word start ("hicloud") is
 * not a mention. Keywords glued inside longer made-up words are kept: on the
 * PhreshPhish train split those were phishing in all but one case.
 */
export function keywordInLabel(brand: Brand, label: string): string | undefined {
  for (const k of brand.keywords) {
    for (let idx = label.indexOf(k); idx >= 0; idx = label.indexOf(k, idx + 1)) {
      if (brand.boundaryKeywords?.includes(k) && isLetter(label[idx - 1])) continue;
      if (brand.notWithin?.some((w) => {
        const at = label.indexOf(w, Math.max(0, idx - w.length));
        return at >= 0 && at <= idx && at + w.length >= idx + k.length;
      })) continue;
      return k;
    }
  }
  return undefined;
}

/** Result of {@link brandInLabel}. */
export interface LabelBrandHit {
  brand: Brand;
  /** How it matched: a distinctive keyword, an exact token, or a weak product word. */
  via: 'keyword' | 'token' | 'weak';
  term: string;
}

/** Find a brand name inside one host label (already lower-case ASCII). */
export function brandInLabel(label: string): LabelBrandHit | undefined {
  const tokens = tokenize(label);
  const index = new TextIndex(label);
  for (const brand of BRANDS) {
    if (brand.notTyposquats?.includes(label)) continue;
    if (!brand.keywords.some((k) => index.has(k))) continue;
    const k = keywordInLabel(brand, label);
    if (k) return { brand, via: brand.genericKeywords?.includes(k) ? 'weak' : 'keyword', term: k };
  }
  for (const brand of BRANDS) {
    for (const t of brand.tokens ?? []) if (tokens.includes(t)) return { brand, via: 'token', term: t };
    for (const w of brand.weakKeywords ?? []) if (tokens.includes(w) || (w.length >= 6 && index.has(w))) return { brand, via: 'weak', term: w };
  }
  return undefined;
}

/** Platform (user-content host) a URL is on, if any. */
export function platformOf(host: string, path: string): Platform | undefined {
  const h = host.toLowerCase();
  // Candidates are the platforms listing the host itself or one of its parent domains
  // (exactly the hosts `hostMatches` accepts); table order decides between them. Only
  // the last few labels can match a listed host, so long hosts cost no more than short ones.
  let candidates: number[] | undefined;
  let end = h.length;
  for (let k = 0; k < PLATFORM_MAX_LABELS; k++) {
    const dot = h.lastIndexOf('.', end - 1);
    const list = PLATFORM_INDEX.get(dot < 0 ? h : h.slice(dot + 1));
    if (list) candidates = candidates ? [...candidates, ...list] : [...list];
    if (dot <= 0) break;
    end = dot;
  }
  if (!candidates) return undefined;
  candidates.sort((a, b) => a - b);
  const p = path.toLowerCase();
  for (const i of candidates) {
    const platform = PLATFORMS[i] as Platform;
    if (platform.exceptHosts?.includes(h)) continue;
    if (platform.paths && !platform.paths.some((pre) => p.startsWith(pre))) continue;
    return platform;
  }
  return undefined;
}

/** Host suffix → indexes into PLATFORMS of the platforms that list it. */
const PLATFORM_INDEX: ReadonlyMap<string, readonly number[]> = (() => {
  const map = new Map<string, number[]>();
  PLATFORMS.forEach((platform, i) => {
    for (const s of platform.hosts) map.set(s, [...(map.get(s) ?? []), i]);
  });
  return map;
})();
const PLATFORM_MAX_LABELS = Math.max(...PLATFORMS.flatMap((p) => p.hosts.map((s) => s.split('.').length)));

const TERM_CACHE = new Map<string, RegExp>();
function termRegex(brand: Brand, includeTokens: boolean): RegExp {
  const key = `${brand.id}:${includeTokens}`;
  let re = TERM_CACHE.get(key);
  if (!re) {
    const terms = [brand.name.toLowerCase(), ...brand.keywords, ...(includeTokens ? (brand.tokens ?? []) : [])]
      .flatMap((t) => [t, t.replace(/\s+/g, '')])
      .filter((t, i, all) => t.length >= 2 && all.indexOf(t) === i)
      .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\ /g, ' ?'));
    if (brand.id === 'microsoft') terms.push('outlook', 'office ?365', 'microsoft ?365');
    re = new RegExp(`(?:^|[^a-z0-9])(?:${terms.join('|')})(?![a-z0-9])`, 'i');
    TERM_CACHE.set(key, re);
  }
  return re;
}

/** Brands named in a short text such as a page title (distinctive names always; generic words only next to sign-in words). */
export function brandsInTitle(title: string): Brand[] {
  const t = title.toLowerCase();
  const loginContext = /\b(?:sign[ -]?in|log[ -]?in|login|logon|account|verify|verification|password|online banking|wallet|secure)\b/.test(t);
  return BRANDS.filter((b) => termRegex(b, false).test(t) || (loginContext && termRegex(b, true).test(t)));
}

/** The names a brand claim must contain (every alternative of the claim pattern includes one). */
function claimTerms(b: Brand): string[] {
  const terms = [b.name.toLowerCase(), ...b.keywords, ...(b.tokens ?? []).filter((x) => x.length >= 3)];
  if (b.id === 'microsoft') terms.push('outlook', 'office 365', 'microsoft 365');
  return terms;
}

// Pre-filter for the claim patterns: ASCII terms checked with `includes` on the
// lower-cased text (null when a term is not ASCII and could match other case forms).
const CLAIM_TERMS: ReadonlyMap<string, readonly string[] | null> = new Map(
  BRANDS.map((b) => {
    const terms = claimTerms(b);
    return [b.id, terms.every((x) => /^[\x20-\x7e]+$/.test(x) && x === x.toLowerCase()) ? terms : null];
  }),
);

const CLAIM_CACHE = new Map<string, RegExp>();
/**
 * The claim pattern of a brand. `strict` asks more of a name at the very start of the text: it must be
 * followed by a separator the way a sender label is ("DHL: ...", "[PayPal] ...", "HSBC Alert - ..."),
 * so that "Grab your gift" or "Apple pie recipe" is not read as a company speaking.
 */
function claimRegex(b: Brand, strict = false): RegExp {
  const key = strict ? `${b.id}:strict` : b.id;
  let re = CLAIM_CACHE.get(key);
  if (!re) {
    const terms = claimTerms(b).map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const alt = terms.join('|');
    const lead = strict ? `^[^a-z0-9]{0,3}(?:${alt})(?: [a-z]{2,12}){0,2} ?[:\\]|>\\u2013-]` : `^[^a-z0-9]{0,3}(?:${alt})\\b`;
    re = new RegExp(
      `${lead}|\\byour (?:${alt}) (?:account|order|package|parcel|card|subscription|id|payment|wallet|membership|delivery|shipment|mailbox|password)\\b|\\b(?:${alt}) (?:team|support|security|customer (?:service|care)|account services?|billing|notification|alert|verification)\\b|\\bdear (?:${alt}) (?:customer|user|member|client)\\b|\\b(?:sign|log) ?in to (?:your )?(?:${alt})\\b`,
      'i',
    );
    CLAIM_CACHE.set(key, re);
  }
  return re;
}

/**
 * Brands a text presents itself as: "PayPal: your account...", "your Amazon order",
 * "Microsoft security team", "sign in to your Netflix account". A bare mention is not enough.
 * With `strict`, a name that only opens the text must look like a sender label (see {@link claimRegex}).
 */
export function brandsClaimedInText(text: string, strict = false): Brand[] {
  const t = text.toLowerCase().slice(0, 5000);
  return BRANDS.filter((b) => {
    const terms = CLAIM_TERMS.get(b.id);
    if (terms && !terms.some((x) => t.includes(x))) return false;
    return claimRegex(b, strict).test(t);
  });
}

/** True when the host is an official domain of any known brand. */
export function isKnownBrandHost(info: HostInfo): boolean {
  return officialBrandOf(info) !== undefined;
}
