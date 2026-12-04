// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import {
  actionWordIn,
  brandInLabel,
  brandsInTitle,
  isOfficialFor,
  keywordInLabel,
  labelsOf,
  officialBrandOf,
  platformOf,
  tokenize,
} from '../core/brand-match.ts';
import { isMixedScript, isWholeScriptConfusable, leetVariants, scriptsOf, skeleton } from '../core/confusables.ts';
import { classifyTyposquat } from '../core/distance.ts';
import { hostInfo, type HostInfo, hostMatches } from '../core/domain.ts';
import { base64ToBytes, utf8ToString } from '../core/encoding.ts';
import { punycodeDecode } from '../core/punycode.ts';
import { levelRank } from '../core/levels.ts';
import { capInput, countInvisible, safeEvidence } from '../core/text.ts';
import { TextIndex } from '../core/prefilter.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { IDP_PATH_SIGNATURES } from '../rules/auth.ts';
import { BRANDS, type Brand } from '../rules/brands.ts';
import { FILE_EXTENSION_TLDS, REDIRECTORS, RISKY_TLDS, SHORTENERS } from '../rules/platforms.ts';
import type { UrlContext, Verdict } from '../types.ts';

const MAX_DEPTH = 2;
const SCRIPT_SCHEMES = new Set(['javascript', 'vbscript', 'livescript']);
const APP_HANDLER_SCHEMES = new Set([
  'search-ms', 'search', 'ms-search', 'ms-msdt', 'ms-appinstaller', 'ms-officecmd', 'ms-word', 'ms-excel', 'ms-powerpoint',
  'ms-access', 'ms-visio', 'ms-project', 'ms-publisher', 'ms-spd', 'ms-infopath', 'smb', 'itms-services', 'jar', 'mk',
  'its', 'ms-its', 'hcp', 'ms-cxh', 'ms-cxh-full', 'ldap', 'ms-settings-cloudstorage', 'microsoft-edge',
]);
const WEB_SCHEMES = new Set(['http', 'https', 'ftp', 'ws', 'wss']);
const EXECUTABLE_EXT_RE = /\.(exe|msi|msix|appx|scr|bat|cmd|pif|ps1|vbs|vbe|jse|wsf|hta|lnk|cpl|jar|apk|xapk|dmg|pkg|iso|img|vhdx?|reg|appinstaller|application|mobileconfig)$/i;
const CREDENTIAL_PATH_RE = /\b(?:log-?in|sign-?in|logon|verify|verification|account|secure|update|wallet|password|auth|session|recover|unlock|billing|payment)\b/i;
const EMAIL_RE = /[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,6}\.[a-z]{2,24}/i;
const HOST_CREDENTIAL_WORDS = ['login', 'signin', 'logon', 'verify', 'verification', 'secure', 'account', 'update', 'wallet', 'auth', 'recovery', 'unlock', 'webscr', 'banking'];
const MAX_REDIRECT_PARAMS = 20;
/** Web archives: the path holds the address of the archived page. */
const ARCHIVE_HOSTS = ['web.archive.org', 'archive.ph', 'archive.today', 'archive.is'];
/**
 * Brand labels that are ordinary words. Look-alike checks for them only accept
 * look-alike characters, repeated letters and swapped letters, so "officer.com"
 * is not reported as a fake "office.com".
 */
const GENERIC_LABELS: ReadonlySet<string> = new Set([
  'office', 'live', 'windows', 'azure', 'bing', 'skype', 'outlook', 'messenger', 'android', 'chrome', 'steam', 'apple',
  'chase', 'ledger', 'zoom', 'grab', 'meta', 'citi', 'halifax', 'santander', 'lloyds', 'adobe', 'amazon', 'yahoo',
  'twitter', 'dropbox', 'discord', 'monzo', 'correios', 'acrobat', 'revolut', 'fortnite',
]);
/** Sites whose sub-domains are named after the product they are about (wikis, download catalogues, review pages). */
const BRAND_TOPIC_SITES: ReadonlySet<string> = new Set(['fandom.com', 'softonic.com', 'uptodown.com', 'pissedconsumer.com']);
const LOOSE_KINDS: ReadonlySet<string> = new Set(['omission', 'insertion', 'adjacent-key', 'two-edits']);
const CLAIM_CACHE = new Map<string, RegExp>();

/** "Sign in to <brand>", "<brand> account", "verify your <brand>" for one brand (compiled once). */
function pageClaimRegex(br: Brand): RegExp {
  let re = CLAIM_CACHE.get(br.id);
  if (!re) {
    const names = [br.name.toLowerCase(), ...br.keywords].map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (br.id === 'microsoft') names.push('outlook', 'office 365', 'microsoft 365');
    const alt = names.join('|');
    re = new RegExp(
      `\\b(?:sign|log) ?in to (?:your )?(?:${alt})\\b|\\b(?:${alt}) (?:account|login|log in|sign in|sign-in|password|id)\\b|\\bverify your (?:${alt})\\b|\\bwelcome to (?:${alt})\\b`,
      'i',
    );
    CLAIM_CACHE.set(br.id, re);
  }
  return re;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * Parameters for a brand finding: the brand name plus its main official domain
 * (`official`), so a warning can show the real address. Also records the brand
 * and up to eight official domains in `meta.brand` (first brand only).
 */
function bp(b: VerdictBuilder, brand: Brand, extra: Record<string, string> = {}): Record<string, string> {
  if (b.meta['brand'] === undefined) b.meta['brand'] = { id: brand.id, name: brand.name, officialDomains: brand.domains.slice(0, 8) };
  return { brand: brand.name, official: brand.domains[0] ?? '', ...extra };
}

function brandDomainForLabel(brand: Brand, label: string): string {
  return brand.domains.find((d) => d.split('.')[0] === label) ?? brand.domains[0] ?? brand.name;
}

/** Decode "a1" + base64url values used by Bing click-tracking links. */
function decodeBingTarget(v: string): string | undefined {
  if (!v.startsWith('a1')) return undefined;
  const bytes = base64ToBytes(v.slice(2));
  if (!bytes) return undefined;
  const s = utf8ToString(bytes);
  return /^https?:\/\//i.test(s) ? s : undefined;
}

function decodeProofpointV2(v: string): string {
  return safeDecode(v.replace(/-/g, '%').replace(/_/g, '/'));
}

/** IPFS content ids: CIDv0 ("Qm" + 44 base58 letters) or CIDv1 in base32 ("b" + 50 or more letters). */
const IPFS_CID_RE = /^(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{50,})$/;

/** A content id in an IPFS gateway path ("/ipfs/<cid>") or sub-domain ("<cid>.ipfs.<gateway>"), on any host. */
function ipfsContentId(host: string, path: string): boolean {
  const inPath = /^\/ip[fn]s\/([^/?#]+)/.exec(path)?.[1];
  if (inPath && IPFS_CID_RE.test(inPath)) return true;
  const sub = /^([a-z2-7]{50,})\.ip[fn]s\./.exec(host)?.[1];
  return sub !== undefined && IPFS_CID_RE.test(sub);
}

/** Query parameters that name where to go next ("?next=", "?redirect_uri="). */
const REDIRECT_PARAM_RE = /^(?:url|uri|u|r|q|next|dest|destination|redir|redirect|redirect_?url|redirect_?uri|return|return_?url|return_?to|returnurl|goto|go|continue|target|to|link|out|forward|callback|back)$/i;

/**
 * A destination written without "https://", as open-redirect tricks do: "//evil.example", "/\evil.example",
 * "\\evil.example" or "https:\\evil.example". Only for parameters that name a destination; a plain "/account" is a
 * path on the same site and does not count.
 */
function schemelessTarget(value: string): string | undefined {
  const v = safeDecode(safeDecode(value.trim()));
  const m = /^(?:(https?):)?(?:\/\/|\\\\|\/\\|\\\/)([a-z0-9-]+(?:\.[a-z0-9-]+)+)((?:[/?#\\][^\s]*)?)$/i.exec(v);
  if (!m || !/\.[a-z]{2,24}$/i.test(m[2] as string)) return undefined;
  return `${(m[1] ?? 'https').toLowerCase()}://${m[2] as string}${(m[3] ?? '').replace(/\\/g, '/')}`;
}

/** Extract an embedded http(s) URL from a query-parameter value, if any. */
function embeddedUrl(value: string): string | undefined {
  const v = value.trim();
  if (/^https?:\/\//i.test(v)) return v;
  const dec = safeDecode(v);
  if (/^https?:\/\//i.test(dec)) return dec;
  if (/^aHR0c[A-Za-z0-9+/_-]{8,}={0,2}$/.test(v)) {
    const bytes = base64ToBytes(v);
    const s = bytes ? utf8ToString(bytes) : '';
    if (/^https?:\/\//i.test(s)) return s;
  }
  return undefined;
}

function registrable(url: string): string {
  try {
    const u = new URL(url);
    const info = hostInfo(u.hostname);
    return info.domain ?? info.host;
  } catch {
    return '';
  }
}

/**
 * Check a link before it is opened or before a page is trusted with a
 * password. Optional page context (title, visible text, password field)
 * enables brand-impersonation checks.
 */
export function analyzeUrl(url: string, ctx?: UrlContext): Verdict {
  return guarded('url', () => analyzeUrlInternal(url, ctx ?? {}, 0));
}

/** @internal `depth` limits how far embedded and redirect targets are followed. */
export function analyzeUrlInternal(input: unknown, ctx: UrlContext, depth: number): Verdict {
  const b = new VerdictBuilder('url');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    b.add('url.unparseable');
    return b.build();
  }
  const invisible = countInvisible(trimmed);
  if (invisible > 0) b.add('url.hidden-chars', { evidence: trimmed });
  if (trimmed.length > 2000) b.add('url.very-long', { params: { length: String(trimmed.length) } });

  const parsed = parseUrlLoose(trimmed);
  if (!parsed) {
    b.add('url.unparseable', { evidence: trimmed });
    b.meta['parsed'] = false;
    return b.build();
  }
  const { url, scheme } = parsed;
  b.meta['scheme'] = scheme;
  b.meta['href'] = safeEvidence(url.href, 500);

  if (SCRIPT_SCHEMES.has(scheme)) {
    b.add('url.scheme.script', { params: { scheme }, evidence: trimmed });
    return b.build();
  }
  if (scheme === 'data') {
    if (/^data:\s{0,3}(?:text\/html|application\/xhtml|image\/svg\+xml|text\/javascript|application\/(?:x-)?javascript)/i.test(trimmed)) {
      b.add('url.scheme.data-html', { evidence: trimmed.slice(0, 80) });
    } else {
      b.add('url.scheme.data', { evidence: trimmed.slice(0, 80) });
    }
    return b.build();
  }
  if (scheme === 'file') {
    const fileHost = url.hostname.toLowerCase();
    if (fileHost && fileHost !== 'localhost') b.add('url.scheme.file-remote', { params: { host: fileHost }, evidence: trimmed });
    else b.add('url.scheme.file', { evidence: trimmed });
    return b.build();
  }
  if (APP_HANDLER_SCHEMES.has(scheme)) {
    b.add('url.scheme.app-handler', { params: { scheme }, evidence: trimmed });
    return b.build();
  }
  if (scheme === 'blob') {
    b.add('url.scheme.blob', { evidence: trimmed });
    const inner = trimmed.slice(5);
    if (depth < MAX_DEPTH && /^https?:\/\//i.test(inner)) b.merge(analyzeUrlInternal(inner, {}, depth + 1), { minSeverity: 'low' });
    return b.build();
  }
  if (!WEB_SCHEMES.has(scheme)) {
    b.add('url.scheme.other', { params: { scheme } });
    return b.build();
  }

  const host = url.hostname.toLowerCase();
  const info = hostInfo(host);
  const path = url.pathname;
  const pathLower = safeDecode(path).toLowerCase();
  b.meta['host'] = host;
  if (info.hadPunycode) b.meta['hostUnicode'] = info.unicode;
  b.meta['domain'] = info.domain;
  if (info.tenantDomain && info.tenantDomain !== info.domain) b.meta['tenantDomain'] = info.tenantDomain;

  if (scheme === 'http' && !info.isPrivateIp) b.add('url.insecure-http');

  if (url.username || url.password) {
    const fake = safeDecode(url.username) + (url.password ? `:${safeDecode(url.password)}` : '');
    b.add('url.userinfo', { params: { fake, host }, evidence: `${fake}@${host}` });
  }
  if (parsed.rawHost.includes('%')) b.add('url.encoded-host', { evidence: parsed.rawHost });
  if (url.port) b.add('url.port', { params: { port: url.port } });

  const official = officialBrandOf(info);
  if (official) b.meta['officialBrand'] = official.name;
  const platform = platformOf(host, path);
  if (platform) b.meta['platform'] = platform.name;

  if (info.isIp) {
    if (info.isPrivateIp) b.add('url.ip-private', { params: { host } });
    else b.add('url.ip-host', { params: { host } });
    const raw = parsed.rawHost.replace(/^\[|\]$/g, '');
    if (!host.startsWith('[') && raw !== host && /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(raw)) {
      b.add('url.ip-obfuscated', { params: { raw, host } });
    }
  } else {
    checkIdn(b, info);
    if (!official || platform) checkBrands(b, info, url, pathLower, platform !== undefined ? platform.name : undefined);
    checkStructure(b, info, host);
  }

  if (platform) {
    const params = { platform: platform.name, platformId: platform.id };
    if (platform.kind === 'ai-share') b.add('url.ai-share-page', { params });
    else if (platform.kind === 'tunnel') b.add('url.tunnel', { params });
    else if (platform.kind === 'ipfs') b.add('url.ipfs', { params });
    else b.add('url.ugc-platform', { params });
  } else if (!info.isIp && ipfsContentId(host, path)) {
    // 0.1.15: most IPFS phishing is served through gateways on no public list (Kastantin et al., WWW 2026: 573 of
    // 588), so the content id itself is the sign. Pictures and metadata (NFT images) stay low.
    const asset = /\.(?:png|jpe?g|gif|webp|svg|json|mp4|mp3)$/i.test(path);
    b.add('url.ipfs', { params: { platform: 'an IPFS gateway', platformId: 'ipfs-generic' }, ...(asset ? { severity: 'low' as const } : {}) });
  }

  if (!info.isIp) {
    for (const sig of IDP_PATH_SIGNATURES) {
      const brand = BRANDS.find((x) => x.id === sig.brandId);
      if (brand && sig.re.test(path) && !isOfficialFor(brand, info)) {
        b.add('url.idp-path-impersonation', { params: bp(b, brand, { brand: sig.brand, domain: info.domain ?? host }), evidence: path });
        break;
      }
    }
  }

  if (depth < MAX_DEPTH) checkRedirects(b, url, info, depth);

  const ext = EXECUTABLE_EXT_RE.exec(path);
  if (ext && ext[1]) b.add('url.executable-path', { params: { ext: ext[1].toLowerCase() }, evidence: path.slice(-80) });

  const email = emailInLink(url);
  // A fragment that is nothing but an address ("…/login#you@example.com") is how phishing kits
  // carry the victim's address; honest prefilled links name a field ("?email=", "#email=").
  if (email) b.add('url.email-in-url', email === 'fragment' ? { severity: 'medium' } : {});

  if (ctx.hasPasswordField === true) checkPasswordContext(b, info, scheme, platform?.name, platform?.kind, ctx);
  // Several weak structural signals (plain http, an unusual port, hyphens...) may add up,
  // but without at least one high finding a link is reported as medium at most.
  if (!b.findings.some((f) => levelRank(f.severity) >= levelRank('high'))) b.capLevel('medium');
  return b.build();
}

/** A whole string that is one e-mail address. */
const WHOLE_EMAIL_RE = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,6}\.[a-z]{2,24}$/i;

/** True when `s` is one e-mail address, as text or as its Base64 form. */
function isEmailOrBase64Email(s: string): boolean {
  if (s.length < 6 || s.length > 340) return false;
  if (WHOLE_EMAIL_RE.test(s)) return true;
  if (s.length < 12 || s.length > 200 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) return false;
  const bytes = base64ToBytes(s);
  return bytes !== undefined && WHOLE_EMAIL_RE.test(utf8ToString(bytes).trim());
}

/**
 * Where a link carries an e-mail address: `fragment` when the fragment is only the
 * address (or its Base64 form), `other` for an address in the query, elsewhere in the
 * fragment or as the last part of the path.
 */
function emailInLink(url: URL): 'fragment' | 'other' | undefined {
  if (url.hash.length > 6 && isEmailOrBase64Email(safeDecode(url.hash.slice(1)).trim())) return 'fragment';
  const tail = safeDecode(url.search + url.hash);
  if (EMAIL_RE.test(tail) || hasBase64Email(url.hash) || hasBase64Email(url.search)) return 'other';
  const path = url.pathname;
  const last = safeDecode(path.slice(path.lastIndexOf('/') + 1)).trim();
  if (last.length >= 6 && isEmailOrBase64Email(last.startsWith('$') ? last.slice(1) : last)) return 'other';
  return undefined;
}

function hasBase64Email(part: string): boolean {
  // The pieces of part.split(/[#?&=/]/) that look like Base64, in order, first ten only;
  // walking the separators avoids building every piece of a long query string.
  let found = 0;
  let start = 0;
  for (let i = 0; i <= part.length && found < 10; i++) {
    const c = i < part.length ? part.charCodeAt(i) : -1;
    if (c !== -1 && c !== 0x23 && c !== 0x3f && c !== 0x26 && c !== 0x3d && c !== 0x2f) continue;
    const len = i - start;
    if (len >= 12 && len <= 200) {
      const piece = part.slice(start, i);
      if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(piece)) {
        found++;
        const bytes = base64ToBytes(piece);
        if (bytes && EMAIL_RE.test(utf8ToString(bytes))) return true;
      }
    }
    start = i + 1;
  }
  return false;
}

function checkIdn(b: VerdictBuilder, info: HostInfo): void {
  if (!info.hadPunycode) return;
  if (info.punycodeInvalid) {
    b.add('url.idn', { params: { unicode: info.host } });
    return;
  }
  const labels = info.unicode.split('.');
  const uniDomainLabel = labels.length >= 2 ? (labels[labels.length - 2] ?? '') : (labels[0] ?? '');
  // Homograph of a brand: the skeleton of the registrable label (or any label) spells a brand.
  for (const label of labels) {
    if (/^[\x00-\x7f]*$/.test(label)) continue;
    const skel = skeleton(label);
    for (const brand of BRANDS) {
      const brandHit = labelsOf(brand).some((l) => skel === l || (l.length >= 6 && skel.includes(l))) || (brand.tokens ?? []).some((t) => t.length >= 4 && skel === t);
      if (brandHit && !isOfficialFor(brand, info)) {
        b.add('url.idn.homograph-brand', { params: bp(b, brand, { unicode: info.unicode }), evidence: info.unicode });
        return;
      }
    }
  }
  for (const label of labels) {
    if (/^[\x00-\x7f]*$/.test(label)) continue;
    if (isMixedScript(label)) {
      b.add('url.idn.mixed-script', { params: { unicode: info.unicode, scripts: [...scriptsOf(label)].join(' + ') }, evidence: info.unicode });
      return;
    }
  }
  if (isWholeScriptConfusable(uniDomainLabel)) {
    b.add('url.idn.whole-script-confusable', { params: { unicode: info.unicode, skeleton: skeleton(uniDomainLabel) }, evidence: info.unicode });
    return;
  }
  b.add('url.idn', { params: { unicode: info.unicode } });
}

function checkBrands(b: VerdictBuilder, info: HostInfo, url: URL, pathLower: string, platformName: string | undefined): void {
  const domain = info.domain ?? info.host;
  let brandFound = false;

  // Long hosts and paths get a trigram index, so the many keyword checks below do not each rescan them.
  const hostIndex = new TextIndex(info.host);
  const pathIndex = new TextIndex(pathLower);

  // a) A full official brand domain used as a prefix: paypal.com.example.net, paypal.com-login.example.
  outer: for (const brand of BRANDS) {
    if (isOfficialFor(brand, info)) continue;
    for (const d of brand.domains) {
      if (d.length < 6 || !d.includes('.')) continue;
      if (!hostIndex.has(d)) continue;
      const idx = info.host.indexOf(d);
      if (idx < 0 || info.host === d) continue;
      // "google.com.tw": the brand domain runs into the registrable domain itself (a name on a
      // country suffix such as com.tw), so it is judged as that domain below, not as a sub-domain trick.
      if (idx >= info.host.length - domain.length) continue;
      const before = idx === 0 ? '.' : info.host[idx - 1];
      const after = info.host[idx + d.length];
      if ((before === '.' || before === '-') && (after === '.' || after === '-')) {
        b.add('url.brand-domain-in-subdomain', { params: bp(b, brand, { official: d, domain }), evidence: info.host });
        brandFound = true;
        break outer;
      }
    }
  }

  // b) The registrable label itself (paypal-secure.com, paypa1.com, amazon.xyz).
  const rawLabel = info.domainLabel ?? '';
  const decodedLabel = rawLabel.startsWith('xn--') ? punycodeDecode(rawLabel.slice(4)) : undefined;
  const label = decodedLabel !== undefined ? skeleton(decodedLabel) : rawLabel;
  if (!brandFound && label && !platformName && !b.has('url.idn.homograph-brand')) {
    const variants = [label, ...leetVariants(label)];
    const leetOnly = variants.slice(1);
    const action = actionWordIn(label);
    const tokens = tokenize(label);
    for (const brand of BRANDS) {
      if (isOfficialFor(brand, info) || brand.notTyposquats?.includes(label)) continue;
      const blabels = labelsOf(brand);
      if (blabels.includes(label)) {
        b.add('url.brand-tld-swap', { severity: GENERIC_LABELS.has(label) ? 'medium' : 'high', params: bp(b, brand, { domain }), evidence: domain });
        brandFound = true;
        break;
      }
      const plainKeyword = keywordInLabel(brand, label);
      const leetKeyword = plainKeyword ? undefined : leetOnly.map((v) => keywordInLabel(brand, v)).find((k) => k !== undefined && k.length >= 5 && !label.includes(k));
      if (leetKeyword) {
        b.add('url.lookalike-domain', { params: bp(b, brand, { domain, kind: 'lookalike-chars', kindText: 'look-alike characters' }), evidence: domain });
        brandFound = true;
        break;
      }
      const tokenHit = (brand.tokens ?? []).find((t) => tokens.includes(t));
      if ((plainKeyword && (action || !brand.genericKeywords?.includes(plainKeyword))) || (tokenHit && action)) {
        b.add('url.brand-in-domain', { severity: action ? 'high' : 'medium', params: bp(b, brand, { domain }), evidence: domain });
        brandFound = true;
        break;
      }
    }
    if (!brandFound && label.length >= 4) {
      const leet = variants.slice(1);
      for (const brand of BRANDS) {
        if (brand.notTyposquats?.includes(label)) continue;
        // A label that holds the brand's keyword inside another word ("revolution", "hicloud") was judged above: it is not a typo either.
        if (brand.keywords.some((k) => variants.some((v) => v.includes(k)))) continue;
        for (const bl of labelsOf(brand)) {
          if (Math.abs(bl.length - label.length) > 2 && !leet.some((v) => v.length === bl.length)) continue;
          const kind = classifyTyposquat(label, bl, leet);
          if (kind && isOfficialFor(brand, info)) break;
          if (kind && !(GENERIC_LABELS.has(bl) && LOOSE_KINDS.has(kind))) {
            b.add('url.lookalike-domain', { params: bp(b, brand, { domain, official: brandDomainForLabel(brand, bl), kind, kindText: kind.replace(/-/g, ' ') }), evidence: domain });
            brandFound = true;
            break;
          }
        }
        if (brandFound) break;
      }
    }
  }

  // b2) 0.1.17: a misspelt brand joined to an action word ("amazn-verify.com",
  // "secure.micorsoft-login.net"): typo plus combination squatting (Kintis et al., CCS 2017).
  // Only beside an action word and only for parts of five letters or more, so ordinary
  // hyphenated names stay quiet. The whole-label typo check above sees no hyphenated label.
  if (!brandFound && !platformName && !b.has('url.idn.homograph-brand')) {
    const parts: string[] = [];
    if (label.includes('-')) parts.push(label);
    if (info.subdomain && !BRAND_TOPIC_SITES.has(domain)) for (const s of info.subdomain.split('.')) if (s.includes('-') && /^[a-z0-9-]+$/.test(s)) parts.push(s);
    typo: for (const part of parts) {
      const action = actionWordIn(part);
      if (!action) continue;
      for (const tok of part.split('-')) {
        if (tok.length < 5 || actionWordIn(tok) === tok) continue;
        const leet = leetVariants(tok);
        for (const brand of BRANDS) {
          if (brand.notTyposquats?.includes(tok) || brand.keywords.some((k) => tok.includes(k))) continue;
          for (const bl of labelsOf(brand)) {
            if (Math.abs(bl.length - tok.length) > 2 && !leet.some((v) => v.length === bl.length)) continue;
            const kind = classifyTyposquat(tok, bl, leet);
            // Brand names that are also words (amazon, apple, chase) are allowed the loose typo kinds
            // here, unlike above: the action word beside them is what makes the name suspicious.
            if (!kind || kind === 'hyphenated') continue;
            if (isOfficialFor(brand, info)) break typo;
            b.add('url.lookalike-domain', { params: bp(b, brand, { domain, official: brandDomainForLabel(brand, bl), kind, kindText: kind.replace(/-/g, ' ') }), evidence: info.host });
            brandFound = true;
            break typo;
          }
        }
      }
    }
  }

  // c) Sub-domain labels (paypal.secure-login.example, microsoft-verify.pages.dev).
  if (!brandFound && !BRAND_TOPIC_SITES.has(domain)) {
    const subLabels = platformName
      ? (info.tenantDomain ?? info.host).split('.').slice(0, 1).concat(info.subdomain ? info.subdomain.split('.') : [])
      : info.subdomain
        ? info.subdomain.split('.')
        : [];
    for (const raw of subLabels) {
      const sub = /^[\x00-\x7f]*$/.test(raw) ? raw : skeleton(raw);
      if (!sub || sub === 'www') continue;
      const hit = brandInLabel(sub) ?? leetVariants(sub).map((v) => brandInLabel(v)).find((h) => h?.via === 'keyword');
      if (!hit || isOfficialFor(hit.brand, info)) continue;
      const action = actionWordIn(sub);
      if (platformName) {
        if (hit.via === 'keyword' || action) {
          b.add('url.brand-on-platform', { params: bp(b, hit.brand, { platform: platformName }), evidence: info.host });
          brandFound = true;
          break;
        }
        continue;
      }
      if (hit.via === 'keyword') {
        b.add('url.brand-in-subdomain', { severity: action ? 'high' : 'medium', params: bp(b, hit.brand, { domain }), evidence: info.host });
        brandFound = true;
        break;
      }
      if (action) {
        b.add('url.brand-in-subdomain', { params: bp(b, hit.brand, { domain }), evidence: info.host });
        brandFound = true;
        break;
      }
    }
  }

  // d) Brand in the path of an unrelated site (low on its own).
  // Web archives keep the archived address in the path; a brand name there is the archived site's own.
  if (!brandFound && pathLower.length > 1 && !ARCHIVE_HOSTS.some((h) => hostMatches(info.host, h))) {
    for (const brand of BRANDS) {
      const k = brand.keywords.find((kw) => kw.length >= 6 && pathIndex.has(kw));
      if (k && !isOfficialFor(brand, info)) {
        // Sign-in words make it a warning, unless the name sits in a long article-style segment ("how-do-i-log-in-to-my-paypal-account").
        const segment = pathLower.split('/').find((seg) => seg.includes(k)) ?? '';
        const article = segment.split(/[^a-z0-9]+/).filter((w) => w.length > 0).length >= 5 && !/\.(?:php|html?|aspx?|jsp|cgi)$/.test(pathLower);
        b.add('url.brand-in-path', { severity: CREDENTIAL_PATH_RE.test(pathLower) && !article ? 'medium' : 'low', params: bp(b, brand, { domain }), evidence: url.pathname.slice(0, 120) });
        brandFound = true;
        break;
      }
    }
  }

  // e) Sign-in words in a host that belongs to nobody we know.
  if (!brandFound && !platformName) {
    const hostLabels = [rawLabel, ...(info.subdomain ? info.subdomain.split('.') : [])];
    for (const l of hostLabels) {
      const w = HOST_CREDENTIAL_WORDS.find((word) => l.includes(word));
      if (w) {
        b.add('url.credential-words', { params: { word: w } });
        break;
      }
    }
  }
}

function checkStructure(b: VerdictBuilder, info: HostInfo, host: string): void {
  const subLabels = info.subdomain ? info.subdomain.split('.').filter((l) => l.length > 0) : [];
  if (subLabels.length >= 4) b.add('url.many-subdomains', { severity: subLabels.length >= 6 ? 'medium' : 'low', params: { count: String(subLabels.length), domain: info.domain ?? host } });
  // Count hyphens on the decoded host: Punycode labels ("xn--...") contain hyphens of their own.
  const uniLabels = info.unicode.split('.');
  const uniDomainLabel = info.domainLabel?.startsWith('xn--') ? (uniLabels[uniLabels.length - 1 - (info.publicSuffix ?? '').split('.').length] ?? '') : (info.domainLabel ?? '');
  const labelHyphens = uniDomainLabel.split('-').length - 1;
  const hostHyphens = info.unicode.split('-').length - 1;
  if (labelHyphens >= 3 || hostHyphens >= 5) b.add('url.many-hyphens');
  if (host.length > 60) b.add('url.long-host');
  const suffix = info.publicSuffix ?? '';
  const tld = suffix.slice(suffix.lastIndexOf('.') + 1);
  if (FILE_EXTENSION_TLDS.includes(tld)) b.add('url.tld-file-extension', { params: { tld, domain: info.domain ?? host } });
  else if (RISKY_TLDS.includes(suffix) || RISKY_TLDS.includes(tld)) b.add('url.risky-tld', { params: { tld: RISKY_TLDS.includes(suffix) ? suffix : tld } });
  if (SHORTENERS.some((s) => hostMatches(host, s))) b.add('url.shortener', { params: { host } });
  if (host.endsWith('.translate.goog')) {
    const first = host.split('.')[0] ?? '';
    const target = first.replace(/--/g, '\u0000').replace(/-/g, '.').replace(/\u0000/g, '-');
    b.add('url.translate-proxy', { params: { target }, evidence: host });
    b.meta['proxiedHost'] = target;
  }
}

function checkRedirects(b: VerdictBuilder, url: URL, info: HostInfo, depth: number): void {
  const host = url.hostname.toLowerCase();
  const ownDomain = info.domain ?? host;
  const follow = (target: string, label: string | undefined, wrapper: boolean): void => {
    const targetDomain = registrable(target);
    if (!targetDomain || targetDomain === ownDomain) return;
    if (!wrapper) {
      if (label) b.add('url.open-redirect', { params: { name: label, target: targetDomain }, evidence: target });
      else b.add('url.embedded-url', { params: { target: targetDomain }, evidence: target });
    } else {
      b.meta['unwrapped'] = safeEvidence(target, 500);
    }
    const sub = analyzeUrlInternal(target, {}, depth + 1);
    b.merge(sub, { minSeverity: wrapper ? 'low' : 'medium', exclude: (f) => f.ruleId === 'url.insecure-http' });
  };

  if (host.endsWith('.translate.goog')) {
    const proxied = b.meta['proxiedHost'];
    if (typeof proxied === 'string' && proxied.includes('.')) {
      const sub = analyzeUrlInternal(`https://${proxied}${url.pathname}`, {}, depth + 1);
      b.merge(sub, { minSeverity: 'medium' });
    }
    return;
  }

  // Proofpoint v3 puts the URL in the path: /v3/__https://example.com__;...
  if (hostMatches(host, 'urldefense.com') && url.pathname.startsWith('/v3/__')) {
    const inner = url.pathname.slice(6).split('__;')[0] ?? '';
    if (/^https?:/.test(inner)) return follow(inner, undefined, true);
  }

  // 0.1.15: Google AMP links show another site under google.com ("/amp/s/<host>/..."), abused for phishing since
  // 2023 (Cofense). Followed like a wrapper: the AMP page itself is not a warning, the site it shows is checked.
  if (/^(?:www\.)?google\.[a-z.]{2,8}$/.test(host)) {
    const amp = /^\/amp\/(s\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(\/[^\s]*)?$/i.exec(url.pathname);
    if (amp) return follow(`http${amp[1] ? 's' : ''}://${amp[2] as string}${amp[3] ?? '/'}${url.search}`, undefined, true);
  }

  for (const r of REDIRECTORS) {
    if (!(host === r.host || (r.host === 'google.com' && /^(?:www\.)?google\.[a-z.]{2,8}$/.test(host)) || hostMatches(host, r.host)) || !url.pathname.startsWith(r.path)) continue;
    for (const p of r.params) {
      const v = url.searchParams.get(p);
      if (!v) continue;
      let target = embeddedUrl(v) ?? schemelessTarget(v);
      if (!target && r.name === 'Bing') target = decodeBingTarget(v);
      if (!target && r.name.startsWith('Proofpoint')) {
        const d = decodeProofpointV2(v);
        if (/^https?:\/\//i.test(d)) target = d;
      }
      if (target) return follow(target, r.name, r.wrapper === true);
    }
  }
  // A whole link inside the path: "/go/https://example.net/x" (also written "https:/" after path clean-up).
  const inPath = /\/(https?):\/{1,2}([a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{1,5})?(?:[/?#][^\s]*)?)$/i.exec(url.pathname.length <= 2000 ? url.pathname : '');
  if (inPath) return follow(`${(inPath[1] as string).toLowerCase()}://${inPath[2] as string}${url.search}`, undefined, ARCHIVE_HOSTS.some((h) => hostMatches(host, h)));
  let count = 0;
  for (const [name, value] of url.searchParams) {
    if (count++ >= MAX_REDIRECT_PARAMS) break;
    const target = embeddedUrl(value) ?? (REDIRECT_PARAM_RE.test(name) ? schemelessTarget(value) : undefined);
    if (target) return follow(target, undefined, false);
  }
}

function checkPasswordContext(b: VerdictBuilder, info: HostInfo, scheme: string, platformName: string | undefined, platformKind: string | undefined, ctx: UrlContext): void {
  if (scheme === 'http' && !info.isPrivateIp) {
    // The password finding already says "no encryption"; do not count plain http twice.
    b.remove((f) => f.ruleId === 'url.insecure-http');
    b.add('url.password-insecure');
  }
  if (platformName && platformKind !== 'ai-share') b.add('url.password-on-ugc', { params: { platform: platformName } });
  const title = typeof ctx.pageTitle === 'string' ? ctx.pageTitle.slice(0, 300) : '';
  const pageText = typeof ctx.pageText === 'string' ? ctx.pageText.slice(0, 5000) : '';
  const mentioned = new Map<string, Brand>();
  for (const br of brandsInTitle(title)) mentioned.set(br.id, br);
  if (pageText) {
    const lower = pageText.toLowerCase();
    for (const br of BRANDS) {
      if (mentioned.has(br.id)) continue;
      const m = pageClaimRegex(br).exec(lower);
      if (m && !/\b(?:with|using|via|continue with)\s*$/.test(lower.slice(Math.max(0, m.index - 20), m.index))) mentioned.set(br.id, br);
    }
  }
  if (mentioned.size === 0) return;
  const brands = [...mentioned.values()];
  if (brands.some((br) => isOfficialFor(br, info))) return;
  const first = brands[0] as Brand;
  b.add('url.brand-impersonation', { params: bp(b, first, { domain: info.domain ?? info.host }), evidence: title || first.name });
}
