// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { ACTION_WORDS, BRANDS, type Brand } from '../rules/brands.ts';
import { PLATFORMS, type Platform } from '../rules/platforms.ts';
import { hostMatches, type HostInfo } from './domain.ts';

/** Country-code TLDs that are also popular vanity or typo endings (".co" for ".com", ".cm"); never treated as a brand's regional site. */
const NOT_REGIONAL_CCTLDS: ReadonlySet<string> = new Set([
  'cm', 'co', 'om', 'ne', 'cc', 'ws', 'tk', 'ml', 'ga', 'cf', 'gq', 'nu', 'to', 'ly', 'me', 'io', 'ai', 'tv', 'gg', 'sh', 'la', 'st', 'su', 'pw', 'cx', 'vu', 'fm', 'am', 'ms', 'is', 'so', 'tw',
]);

function lastLabel(host: string): string {
  return host.slice(host.lastIndexOf('.') + 1);
}

/** True when a public suffix is a country-code domain (2-letter last label). */
export function isCountryCodeSuffix(suffix: string | null): boolean {
  if (!suffix) return false;
  const tld = lastLabel(suffix);
  return /^[a-z]{2}$/.test(tld);
}

/** The label of each official domain ("paypal" for paypal.com), used for look-alike checks. */
function brandLabels(brand: Brand): string[] {
  const labels = new Set<string>();
  for (const d of brand.domains) {
    const label = d.split('.')[0] ?? '';
    if (label.length >= 4) labels.add(label);
  }
  for (const k of brand.keywords) if (k.length >= 5) labels.add(k);
  return [...labels];
}

const LABELS: ReadonlyMap<string, readonly string[]> = new Map(BRANDS.map((b) => [b.id, brandLabels(b)]));

/** Look-alike comparison labels for a brand. */
export function labelsOf(brand: Brand): readonly string[] {
  return LABELS.get(brand.id) ?? [];
}

/** True when the host belongs to the brand (official domain, brand TLD, official tenant or regional ccTLD site). */
export function isOfficialFor(brand: Brand, info: HostInfo): boolean {
  if (info.isIp) return false;
  if (info.domain && brand.domains.includes(info.domain)) return true;
  const tld = lastLabel(info.host);
  if (brand.brandTlds?.includes(tld)) return true;
  if (brand.officialTenants?.some((t) => hostMatches(info.host, t))) return true;
  if (
    brand.ccTldVariants &&
    info.domainLabel &&
    isCountryCodeSuffix(info.publicSuffix) &&
    !NOT_REGIONAL_CCTLDS.has(lastLabel(info.publicSuffix ?? '')) &&
    brand.domains.some((d) => d.split('.')[0] === info.domainLabel)
  ) {
    return true;
  }
  return false;
}

/** First brand that officially owns this host, if any. */
export function officialBrandOf(info: HostInfo): Brand | undefined {
  return BRANDS.find((b) => isOfficialFor(b, info));
}

/** Brand by id. */
export function brandById(id: string): Brand | undefined {
  return BRANDS.find((b) => b.id === id);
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
  for (const brand of BRANDS) {
    if (brand.notTyposquats?.includes(label)) continue;
    for (const k of brand.keywords) if (label.includes(k)) return { brand, via: 'keyword', term: k };
  }
  for (const brand of BRANDS) {
    for (const t of brand.tokens ?? []) if (tokens.includes(t)) return { brand, via: 'token', term: t };
    for (const w of brand.weakKeywords ?? []) if (tokens.includes(w) || (w.length >= 6 && label.includes(w))) return { brand, via: 'weak', term: w };
  }
  return undefined;
}

/** Platform (user-content host) a URL is on, if any. */
export function platformOf(host: string, path: string): Platform | undefined {
  const h = host.toLowerCase();
  const p = path.toLowerCase();
  for (const platform of PLATFORMS) {
    if (!platform.hosts.some((s) => hostMatches(h, s))) continue;
    if (platform.exceptHosts?.includes(h)) continue;
    if (platform.paths && !platform.paths.some((pre) => p.startsWith(pre))) continue;
    return platform;
  }
  return undefined;
}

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

const CLAIM_CACHE = new Map<string, RegExp>();
function claimRegex(b: Brand): RegExp {
  let re = CLAIM_CACHE.get(b.id);
  if (!re) {
    const terms = [b.name.toLowerCase(), ...b.keywords, ...(b.tokens ?? []).filter((x) => x.length >= 3)].map((x) =>
      x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
    );
    if (b.id === 'microsoft') terms.push('outlook', 'office 365', 'microsoft 365');
    const alt = terms.join('|');
    re = new RegExp(
      `^[^a-z0-9]{0,3}(?:${alt})\\b|\\byour (?:${alt}) (?:account|order|package|parcel|card|subscription|id|payment|wallet|membership|delivery|shipment|mailbox|password)\\b|\\b(?:${alt}) (?:team|support|security|customer (?:service|care)|account services?|billing|notification|alert|verification)\\b|\\bdear (?:${alt}) (?:customer|user|member|client)\\b|\\b(?:sign|log) ?in to (?:your )?(?:${alt})\\b`,
      'i',
    );
    CLAIM_CACHE.set(b.id, re);
  }
  return re;
}

/**
 * Brands a text presents itself as: "PayPal: your account...", "your Amazon order",
 * "Microsoft security team", "sign in to your Netflix account". A bare mention is not enough.
 */
export function brandsClaimedInText(text: string): Brand[] {
  const t = text.toLowerCase().slice(0, 5000);
  return BRANDS.filter((b) => claimRegex(b).test(t));
}

/** True when the host is an official domain of any known brand. */
export function isKnownBrandHost(info: HostInfo): boolean {
  return officialBrandOf(info) !== undefined;
}
