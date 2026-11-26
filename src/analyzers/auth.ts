// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { isOfficialFor, platformOf } from '../core/brand-match.ts';
import { hostInfo, type HostInfo, hostMatches } from '../core/domain.ts';
import { levelRank, maxLevel } from '../core/levels.ts';
import { capInput, safeEvidence } from '../core/text.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import {
  AUTH_RULES,
  DEVICE_CODE_ENDPOINTS,
  DEVICE_CODE_PARAMS,
  type DeviceCodeEndpoint,
  FIRST_PARTY_CLIENTS,
  IDP_PATH_SIGNATURES,
  OAUTH_ENDPOINTS,
  type OAuthEndpoint,
  PROVIDER_DOMAINS,
  SCOPE_RISKS,
  type ScopeRisk,
} from '../rules/auth.ts';
import { BRANDS } from '../rules/brands.ts';
import { MESSAGE_HOSTS } from '../rules/platforms.ts';
import type { AuthContext, RiskLevel, Verdict } from '../types.ts';

const MAX_SCOPES = 60;

function pathMatches(pattern: string, path: string): boolean {
  const p = pattern.toLowerCase();
  if (!p.includes('{tenant}')) return path === p || path.startsWith(p.endsWith('/') ? p : `${p}/`) || path === `${p}/`;
  const re = new RegExp(`^${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\{tenant\\\}/g, '[^/]{1,128}')}(?:/|$)`);
  return re.test(path);
}

function matchDevice(host: string, path: string, hash: string): DeviceCodeEndpoint | undefined {
  return DEVICE_CODE_ENDPOINTS.find((e) => {
    const hostOk = e.host ? host === e.host : e.hostRe ? e.hostRe.test(host) : false;
    if (!hostOk) return false;
    if (e.fragment && !hash.toLowerCase().includes(e.fragment)) return false;
    return e.paths.some((p) => (p === '/' ? true : pathMatches(p, path)));
  });
}

function matchOAuth(host: string, path: string): OAuthEndpoint | undefined {
  return OAUTH_ENDPOINTS.find((e) => host === e.host && e.paths.some((p) => pathMatches(p, path)));
}

/** True when the host is webmail, chat or social media (the link came from a message). */
export function isMessageHost(host: string): boolean {
  const h = host.toLowerCase();
  return MESSAGE_HOSTS.some((m) => h === m) || /^(?:mail|webmail|owa)\./.test(h);
}

function providerOwns(provider: string, info: HostInfo): boolean {
  const domains = PROVIDER_DOMAINS[provider] ?? [];
  if (info.domain && domains.includes(info.domain)) return true;
  const brand = BRANDS.find((b) => b.name.toLowerCase().startsWith(provider.toLowerCase()) || b.id === provider.toLowerCase());
  return brand ? isOfficialFor(brand, info) : false;
}

/** Normalise a scope string to the form used in {@link SCOPE_RISKS}. */
function normalizeScope(scope: string, provider: string): string {
  const s = scope.trim();
  if (provider === 'Google') {
    if (/^https:\/\/mail\.google\.com\/?$/i.test(s)) return 'https://mail.google.com/';
    return s.replace(/^https:\/\/www\.googleapis\.com\/auth\//i, '').toLowerCase();
  }
  if (provider === 'Microsoft') return s.replace(/^https?:\/\/[^/]+\//i, '').toLowerCase();
  return s.toLowerCase();
}

function parseHashParams(hash: string): URLSearchParams {
  const q = hash.indexOf('?');
  return new URLSearchParams(q >= 0 ? hash.slice(q + 1) : '');
}

/**
 * Check a sign-in URL for device-code phishing and OAuth consent phishing.
 * Pass the referrer (the page that sent the person here) when known: a device
 * login reached from an email or an unrelated site is far riskier.
 */
export function analyzeAuthFlow(url: string, ctx?: AuthContext): Verdict {
  return guarded('auth', () => analyzeAuthInternal(url, ctx ?? {}));
}

/** Result of {@link matchAuthEndpoint}. */
export interface AuthEndpointMatch {
  flow: 'device-code' | 'oauth-consent' | 'admin-consent';
  provider: string;
}

/**
 * Cheap pre-filter: which sign-in flow a URL starts, if any, using the same
 * endpoint tables as {@link analyzeAuthFlow} (no scoring). Never throws.
 */
export function matchAuthEndpoint(url: string): AuthEndpointMatch | undefined {
  try {
    const p = parseUrlLoose(typeof url === 'string' ? url : '');
    if (!p || (p.scheme !== 'https' && p.scheme !== 'http')) return undefined;
    const host = p.url.hostname.toLowerCase();
    const path = p.url.pathname.toLowerCase();
    const device = matchDevice(host, path, p.url.hash);
    if (device) return { flow: 'device-code', provider: device.provider };
    const oauth = matchOAuth(host, path);
    if (oauth) return { flow: oauth.adminConsent ? 'admin-consent' : 'oauth-consent', provider: oauth.provider };
  } catch {
    // fall through
  }
  return undefined;
}

/** @internal */
export function analyzeAuthInternal(input: unknown, ctx: AuthContext): Verdict {
  const b = new VerdictBuilder('auth');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  const parsed = parseUrlLoose(text);
  if (!parsed) {
    b.meta['flow'] = 'none';
    if (text.trim().length > 0) b.add('url.unparseable', { evidence: text });
    return b.build();
  }
  const { url, scheme } = parsed;
  if (scheme !== 'https' && scheme !== 'http') {
    b.meta['flow'] = 'none';
    return b.build();
  }
  const host = url.hostname.toLowerCase();
  const path = url.pathname.toLowerCase();
  const info = hostInfo(host);
  const sp = url.searchParams;

  let refHost = '';
  let refInfo: HostInfo | undefined;
  if (typeof ctx.referrer === 'string' && ctx.referrer.trim().length > 0) {
    const ref = parseUrlLoose(ctx.referrer);
    if (ref && ref.url.hostname) {
      refHost = ref.url.hostname.toLowerCase();
      refInfo = hostInfo(refHost);
    }
  }
  const fromMessage = ctx.via === 'message';
  const refIsMessage = fromMessage || (refHost !== '' && isMessageHost(refHost));
  const refLabel = fromMessage ? 'a message' : refHost;
  b.meta['flow'] = 'none';

  // Device authorization ("enter the code shown on your device").
  const device = matchDevice(host, path, url.hash);
  if (device) {
    b.meta['flow'] = 'device-code';
    b.meta['provider'] = device.provider;
    b.add('auth.device-code', { params: { provider: device.provider } });
    const hashParams = parseHashParams(url.hash);
    const prefilled = DEVICE_CODE_PARAMS.find((p) => (sp.get(p) ?? hashParams.get(p) ?? '').trim().length >= 4);
    if (prefilled) b.add('auth.device-code.prefilled', { evidence: `${prefilled}=…` });
    if (ctx.via === 'qr') b.add('auth.device-code.from-qr', { params: { provider: device.provider } });
    else if (refIsMessage) b.add('auth.device-code.from-message', { params: { ...(fromMessage ? {} : { referrer: refHost }), referrerText: refLabel, provider: device.provider } });
    else if (refInfo && !providerOwns(device.provider, refInfo)) {
      b.add('auth.device-code.unrelated-referrer', { params: { referrer: refInfo.domain ?? refHost, provider: device.provider } });
    }
  }

  // OAuth authorization / consent.
  const oauth = device ? undefined : matchOAuth(host, path);
  if (oauth) {
    const provider = oauth.provider;
    b.meta['flow'] = oauth.adminConsent ? 'admin-consent' : 'oauth-consent';
    b.meta['provider'] = provider;
    b.add('auth.oauth.consent', { params: { provider } });
    const prompt = (sp.get('prompt') ?? '').toLowerCase();
    if (oauth.adminConsent || prompt.includes('admin_consent')) b.add('auth.oauth.admin-consent', { params: { provider } });
    else if (prompt.includes('consent')) b.add('auth.oauth.prompt-consent');
    if ((sp.get('response_type') ?? '').toLowerCase().split(/[\s+]+/).includes('token')) b.add('auth.oauth.implicit-token');

    const rawScopes: string[] = [];
    for (const name of ['scope', ...(oauth.extraScopeParams ?? [])]) {
      const v = sp.get(name);
      if (v) rawScopes.push(...v.split(oauth.scopeSeparator).filter((s) => s.length > 0));
    }
    const scopes = rawScopes.slice(0, MAX_SCOPES);
    const byCategory = new Map<string, { severity: RiskLevel; scopes: string[] }>();
    const metaScopes: Array<{ scope: string; category?: string; severity?: RiskLevel }> = [];
    for (const s of scopes) {
      const norm = normalizeScope(s, provider);
      const risk: ScopeRisk | undefined = SCOPE_RISKS.find((r) => r.provider === provider && r.match.toLowerCase() === norm);
      metaScopes.push(risk ? { scope: safeEvidence(s, 120), category: risk.category, severity: risk.severity } : { scope: safeEvidence(s, 120) });
      if (!risk) continue;
      const entry = byCategory.get(risk.category) ?? { severity: 'safe' as RiskLevel, scopes: [] };
      entry.severity = maxLevel(entry.severity, risk.severity);
      entry.scopes.push(s);
      byCategory.set(risk.category, entry);
    }
    if ((sp.get('access_type') ?? '').toLowerCase() === 'offline' || (sp.get('token_access_type') ?? '').toLowerCase() === 'offline') {
      const entry = byCategory.get('offline') ?? { severity: 'low' as RiskLevel, scopes: [] };
      entry.scopes.push(sp.get('access_type') ? 'access_type=offline' : 'token_access_type=offline');
      byCategory.set('offline', entry);
    }
    for (const [category, entry] of byCategory) {
      const ruleId = `auth.scope.${category}`;
      const rule = AUTH_RULES.find((r) => r.id === ruleId);
      if (!rule) continue;
      const severity = levelRank(entry.severity) > levelRank(rule.severity) ? entry.severity : entry.severity === 'safe' ? rule.severity : entry.severity;
      b.add(ruleId, { severity, params: { scopes: entry.scopes.slice(0, 8).join(', ') }, evidence: entry.scopes.slice(0, 4).join(' ') });
    }
    b.meta['scopes'] = metaScopes;
    if (scopes.length === 0 && provider !== 'GitHub' && !oauth.adminConsent) b.add('auth.oauth.scopes-hidden', { params: { provider } });

    if (provider === 'Discord' && scopes.includes('bot')) {
      const perm = sp.get('permissions') ?? '';
      if (/^\d{1,20}$/.test(perm)) {
        try {
          if ((BigInt(perm) & 8n) === 8n) b.add('auth.scope.server-admin');
        } catch {
          // ignore malformed numbers
        }
      }
    }

    const clientId = (sp.get('client_id') ?? '').toLowerCase();
    const firstParty = provider === 'Microsoft' ? FIRST_PARTY_CLIENTS[clientId] : undefined;
    if (firstParty) {
      b.add('auth.oauth.first-party-client', { params: { client: firstParty } });
      if (refInfo && !refIsMessage && !providerOwns(provider, refInfo)) b.setTag('from-elsewhere');
    }
    if (clientId) b.meta['clientId'] = safeEvidence(clientId, 80);

    const redirect = sp.get('redirect_uri');
    if (redirect) {
      const r = parseUrlLoose(redirect);
      if (r && (r.scheme === 'http' || r.scheme === 'https')) {
        const rHost = r.url.hostname.toLowerCase();
        const rInfo = hostInfo(rHost);
        const loopback = rHost === 'localhost' || rHost === '127.0.0.1' || rHost === '[::1]';
        b.meta['redirectUri'] = safeEvidence(r.url.origin + r.url.pathname, 200);
        if (!loopback && r.scheme === 'http') b.add('auth.oauth.redirect-insecure', { params: { host: rHost } });
        let reason: string | undefined;
        let reasonCode = '';
        const rPlatform = platformOf(rHost, r.url.pathname);
        if (rInfo.isIp && !loopback) [reason, reasonCode] = ['a raw IP address', 'ip-address'];
        else if (rPlatform?.kind === 'tunnel') [reason, reasonCode] = ['a temporary tunnel', 'tunnel'];
        else if (rPlatform && !providerOwns(provider, rInfo)) [reason, reasonCode] = [`${rPlatform.name}, where anyone can host a site`, 'free-hosting'];
        if (reason) b.add('auth.oauth.redirect-risky-host', { params: { host: rHost, reasonCode, reasonText: reason } });
        if (refInfo && !refIsMessage && refInfo.domain && rInfo.domain && refInfo.domain !== rInfo.domain && !providerOwns(provider, refInfo)) {
          b.add('auth.oauth.redirect-unrelated', { params: { referrer: refInfo.domain, host: rInfo.domain } });
        }
      }
    }
    if (refIsMessage) b.add('auth.oauth.from-message', { params: { ...(fromMessage ? {} : { referrer: refHost }), referrerText: refLabel } });
  }

  // Look-alike sign-in pages copying identity-provider paths (AiTM relays).
  if (!device && !oauth && !info.isIp) {
    for (const sig of IDP_PATH_SIGNATURES) {
      const brand = BRANDS.find((x) => x.id === sig.brandId);
      if (brand && sig.re.test(url.pathname) && !isOfficialFor(brand, info) && !hostMatches(host, 'localhost')) {
        b.meta['flow'] = 'impersonation';
        b.add('auth.idp-path-impersonation', { params: { brand: sig.brand, domain: info.domain ?? host, official: brand.domains[0] ?? '' }, evidence: url.pathname });
        break;
      }
    }
  }

  b.applyCombos(AUTH_RULES);
  return b.build();
}
