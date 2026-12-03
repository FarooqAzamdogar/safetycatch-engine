// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { hostMatches } from '../core/domain.ts';
import { capInput, safeEvidence } from '../core/text.ts';
import { extractUrls, parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { RECEIVE_LURE_RE } from '../rules/qr.ts';
import type { Verdict } from '../types.ts';
import { analyzeAuthInternal } from './auth.ts';
import { analyzeMessageInternal } from './message.ts';
import { analyzeUrlInternal } from './url.ts';

const WHATSAPP_LINK_RE = /^\d@[^,\s]{6,512},[^,\s]{16,512},[^,\s]{16,512}(?:,[^,\s]{8,512}){0,2}$/;
const CRYPTO_SCHEMES: Readonly<Record<string, string>> = {
  bitcoin: 'bitcoin', litecoin: 'litecoin', dogecoin: 'dogecoin', bitcoincash: 'Bitcoin Cash', monero: 'Monero', tron: 'TRON',
  ripple: 'XRP', xrp: 'XRP', zcash: 'Zcash', dash: 'Dash', cardano: 'Cardano', tether: 'USDT', usdt: 'USDT', ton: 'Toncoin', cosmos: 'Cosmos',
};
const APPROVAL_METHODS = new Set(['approve', 'setapprovalforall', 'increaseallowance', 'permit', 'transferfrom', 'safetransferfrom']);
const CURRENCIES: Readonly<Record<string, string>> = { '986': 'BRL', '356': 'INR', '764': 'THB', '458': 'MYR', '702': 'SGD', '360': 'IDR', '840': 'USD', '978': 'EUR', '608': 'PHP', '704': 'VND', '586': 'PKR', '050': 'BDT', '404': 'KES', '156': 'CNY', '344': 'HKD', '036': 'AUD' };

/** Parse a `WIFI:T:WPA;S:name;P:pass;;` payload. */
function parseWifi(payload: string): Record<string, string> {
  const out: Record<string, string> = {};
  const body = payload.replace(/^wifi:/i, '');
  let key = '';
  let value = '';
  let inValue = false;
  for (let i = 0; i < body.length && i < 4096; i++) {
    const ch = body[i] as string;
    if (ch === '\\' && i + 1 < body.length) {
      value += body[i + 1];
      i++;
      continue;
    }
    if (!inValue) {
      if (ch === ':') {
        inValue = true;
        value = '';
      } else if (ch !== ';') key += ch;
      continue;
    }
    if (ch === ';') {
      if (key) out[key.trim().toUpperCase()] = value;
      key = '';
      value = '';
      inValue = false;
    } else value += ch;
  }
  if (inValue && key) out[key.trim().toUpperCase()] = value;
  return out;
}

/** CRC-16/CCITT-FALSE as used by EMVCo QR codes. */
export function crc16Ccitt(data: string): string {
  let crc = 0xffff;
  for (let i = 0; i < data.length; i++) {
    crc ^= (data.charCodeAt(i) & 0xff) << 8;
    for (let k = 0; k < 8; k++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

/** Result of {@link parseEmv}. */
export interface EmvInfo {
  fields: Map<string, string>;
  merchant?: string;
  city?: string;
  amount?: string;
  currency?: string;
  scheme?: string;
  crcValid: boolean;
}

/** Parse an EMVCo merchant-presented QR payload ("000201..."). Returns undefined when malformed. */
export function parseEmv(payload: string): EmvInfo | undefined {
  const fields = new Map<string, string>();
  let i = 0;
  let crcStart = -1;
  let guard = 0;
  while (i + 4 <= payload.length && guard++ < 100) {
    const tag = payload.slice(i, i + 2);
    const len = Number(payload.slice(i + 2, i + 4));
    if (!/^\d{2}$/.test(tag) || !Number.isInteger(len) || i + 4 + len > payload.length) return undefined;
    if (tag === '63') crcStart = i;
    fields.set(tag, payload.slice(i + 4, i + 4 + len));
    i += 4 + len;
  }
  if (fields.get('00') !== '01') return undefined;
  const crc = fields.get('63');
  const crcValid = crc !== undefined && crcStart >= 0 && crc.toUpperCase() === crc16Ccitt(payload.slice(0, crcStart + 4));
  const info: EmvInfo = { fields, crcValid };
  const merchant = fields.get('59');
  if (merchant) info.merchant = merchant;
  const city = fields.get('60');
  if (city) info.city = city;
  const amount = fields.get('54');
  if (amount) info.amount = amount;
  const cur = fields.get('53');
  if (cur) info.currency = CURRENCIES[cur] ?? cur;
  for (let t = 26; t <= 51; t++) {
    const v = fields.get(String(t));
    if (!v) continue;
    const gui = v.startsWith('00') ? v.slice(4, 4 + Number(v.slice(2, 4))) : '';
    const g = gui.toLowerCase();
    if (g.includes('pix')) info.scheme = 'Pix';
    else if (g.includes('a000000677')) info.scheme = 'PromptPay';
    else if (g.includes('upi') || g.includes('a000000524')) info.scheme = 'UPI';
    else if (g.includes('paynow')) info.scheme = 'PayNow';
    else if (g.includes('duitnow')) info.scheme = 'DuitNow';
    else if (g.includes('qris') || g.includes('id.co.')) info.scheme = 'QRIS';
    if (info.scheme) break;
  }
  return info;
}

// Finding params are clean values (amount '0.01', currency 'INR'); the `...Text`
// params carry the spacing and punctuation that only the message templates use,
// and are left out when there is nothing to say (no empty parentheses).

/** `amount` and `currency` values plus an `amountText` fragment for templates. */
function amountParams(amount: string | null | undefined, currency: string | null | undefined, text: (amount: string, currency: string) => string): Record<string, string> {
  const am = (amount ?? '').trim();
  const cu = (currency ?? '').trim();
  const out: Record<string, string> = {};
  if (cu) out['currency'] = cu;
  if (am) {
    out['amount'] = am;
    out['amountText'] = text(am, cu);
  }
  return out;
}

/** `host` value (when known) and a `hostText` for templates with a fallback phrase. */
function hostParams(host: string | null | undefined, fallback: string): Record<string, string> {
  const h = (host ?? '').trim();
  return h ? { host: h, hostText: h } : { hostText: fallback };
}

/** `target` value (app id or package) and a parenthesised `targetText` for templates. */
function targetParams(target: string | null | undefined): Record<string, string> {
  const t = (target ?? '').trim();
  return t ? { target: t, targetText: ` (${t})` } : {};
}

function queryOf(payload: string): URLSearchParams {
  const q = payload.indexOf('?');
  return new URLSearchParams(q >= 0 ? payload.slice(q + 1) : '');
}

/**
 * Classify and explain a decoded QR code: web links (checked with the URL and
 * sign-in analyzers), Wi-Fi, payments (UPI, EMVCo/Pix), crypto wallets and
 * WalletConnect, 2-step verification codes, "link a device" codes for WhatsApp,
 * Signal, Telegram, Discord and Steam, app installs and more.
 */
export function analyzeQrPayload(payload: string): Verdict {
  return guarded('qr', () => analyzeQrInternal(payload));
}

/** @internal Also used by analyzeMessage to classify app links found in messages. */
export function analyzeQrInternal(input: unknown): Verdict {
  const b = new VerdictBuilder('qr');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  const t = text.trim();
  const type = (name: string): void => {
    b.meta['type'] = name;
  };
  if (t.length === 0) {
    type('empty');
    b.add('qr.empty');
    return b.build();
  }

  if (WHATSAPP_LINK_RE.test(t)) {
    type('device-link');
    b.add('qr.device-link', { params: { app: 'WhatsApp' }, evidence: t.slice(0, 24) });
    return b.build();
  }

  const schemeMatch = /^([a-z][a-z0-9+.-]{0,31}):/i.exec(t);
  const scheme = schemeMatch?.[1]?.toLowerCase() ?? '';
  const rest = schemeMatch ? t.slice(scheme.length + 1) : t;
  const lower = t.toLowerCase();

  switch (scheme) {
    case 'sgnl':
    case 'tsdevice':
      type('device-link');
      if (scheme === 'tsdevice' || /^\/\/linkdevice\b/i.test(rest)) b.add('qr.device-link', { params: { app: 'Signal' }, evidence: t.slice(0, 40) });
      else b.add('qr.app-link', { params: { scheme } });
      return b.build();
    case 'tg': {
      if (/^\/\/login\b/i.test(rest)) {
        type('device-link');
        b.add('qr.device-link', { params: { app: 'Telegram' }, evidence: t.slice(0, 40) });
      } else if (/^\/\/(?:proxy|socks)\b/i.test(rest)) {
        type('app');
        b.add('qr.telegram-proxy', { params: hostParams(queryOf(t).get('server'), 'an unknown server') });
      } else {
        type('app');
        b.add('qr.app-link', { params: { scheme } });
      }
      return b.build();
    }
    case 'wifi': {
      type('wifi');
      const w = parseWifi(t);
      const ssid = w['S'] ?? '';
      const security = (w['T'] ?? '').toUpperCase();
      b.meta['wifi'] = { ssid: safeEvidence(ssid, 64), security: security || 'none', hidden: (w['H'] ?? '').toLowerCase() === 'true' };
      if (security.includes('EAP') || w['E'] !== undefined) b.add('qr.wifi-enterprise', { params: { ssid } });
      else if (security === '' || security === 'NOPASS') b.add('qr.wifi-open', { params: { ssid, security: 'nopass', securityText: 'no password' } });
      else if (security === 'WEP') b.add('qr.wifi-open', { params: { ssid, security: 'WEP', securityText: 'old WEP encryption' } });
      else b.add('qr.wifi', { params: { ssid, security, securityText: security.startsWith('WPA') || security === 'SAE' ? 'WPA encryption' : security } });
      return b.build();
    }
    case 'upi': {
      type('payment');
      const q = queryOf(t);
      const payee = (q.get('pn') || q.get('pa') || 'unknown').trim();
      const amount = q.get('am');
      const note = q.get('tn') ?? '';
      b.meta['upi'] = { payee: safeEvidence(payee, 80), vpa: safeEvidence(q.get('pa') ?? '', 80), amount: amount ?? null, note: safeEvidence(note, 120) };
      if (/^\/\/(?:mandate|autopay)/i.test(rest)) b.add('qr.upi-mandate', { params: { payee } });
      else if (/^\/\/collect/i.test(rest)) b.add('qr.upi-mandate', { params: { payee } });
      else b.add('qr.upi-pay', { params: { payee, ...amountParams(amount, q.get('cu'), (am, cu) => ` (amount ${am}${cu ? ` ${cu}` : ''})`) } });
      if (note && RECEIVE_LURE_RE.test(note)) b.add('qr.upi-receive-lure', { params: { note } });
      return b.build();
    }
    case 'ethereum': {
      type('crypto');
      const m = /^(?:pay-)?([^@/?]{1,128})(?:@(\d{1,12}))?(?:\/([a-zA-Z]{1,64}))?/.exec(rest);
      const target = m?.[1] ?? '';
      const method = (m?.[3] ?? '').toLowerCase();
      const q = queryOf(t);
      if (APPROVAL_METHODS.has(method)) b.add('qr.crypto-approval', { params: { method: m?.[3] ?? method }, evidence: t.slice(0, 80) });
      else b.add('qr.crypto-payment', { params: { coin: method === 'transfer' ? 'tokens' : 'ETH', address: target, ...amountParams(q.get('value') ?? q.get('uint256'), null, (am) => ` (${am})`) }, evidence: target });
      b.meta['crypto'] = { chain: 'ethereum', address: safeEvidence(target, 80), method: method || null };
      return b.build();
    }
    case 'solana': {
      type('crypto');
      if (/^https?:/i.test(decodeSafe(rest))) {
        let host = '';
        try {
          host = new URL(decodeSafe(rest)).hostname;
        } catch {
          // keep default
        }
        b.add('qr.crypto-transaction-request', { params: hostParams(host, 'a website') });
      } else {
        const q = queryOf(t);
        const address = rest.split('?')[0] ?? '';
        b.add('qr.crypto-payment', { params: { coin: q.get('spl-token') ? 'tokens' : 'SOL', address, ...amountParams(q.get('amount'), null, (am) => ` (${am})`) } });
      }
      return b.build();
    }
    case 'wc':
      type('crypto');
      b.add('qr.walletconnect', { evidence: t.slice(0, 40) });
      return b.build();
    case 'otpauth': {
      type('otp');
      const label = decodeSafe(rest.replace(/^\/\/(?:totp|hotp)\//i, '').split('?')[0] ?? '');
      const issuer = queryOf(t).get('issuer');
      b.add('qr.otp-enrolment', { params: { ...(label ? { account: label } : {}), ...(issuer ? { issuer } : {}), accountText: issuer ? `${issuer} (${label})` : label || 'an account' } });
      return b.build();
    }
    case 'otpauth-migration':
      type('otp');
      b.add('qr.otp-export');
      return b.build();
    case 'phonefactor':
      type('otp');
      b.add('qr.authenticator-enrol');
      return b.build();
    case 'tel':
      type('phone');
      b.add('qr.phone-call', { params: { number: rest.slice(0, 32) } });
      return b.build();
    case 'sms':
    case 'smsto':
    case 'mms':
    case 'mmsto':
      type('sms');
      b.add('qr.send-sms', { params: { number: rest.split(/[:?]/)[0]?.slice(0, 32) ?? '' } });
      return b.build();
    case 'mailto':
    case 'matmsg':
      type('email');
      b.add('qr.send-email', { params: { address: scheme === 'mailto' ? (rest.split('?')[0] ?? '') : (/to:([^;]{1,128})/i.exec(rest)?.[1] ?? '') } });
      return b.build();
    case 'begin':
    case 'mecard':
      type('contact');
      b.add('qr.contact-card');
      for (const u of extractUrls(t, 3)) b.merge(analyzeUrlInternal(u.url, {}, 1), { minSeverity: 'medium' });
      return b.build();
    case 'market':
    case 'itms-apps':
    case 'itms-appss':
      type('app');
      b.add('qr.app-store', { params: targetParams(queryOf(t).get('id') ?? rest.slice(0, 80)) });
      return b.build();
    case 'itms-services':
      type('app');
      b.add('qr.ios-enterprise-app', { evidence: t.slice(0, 120) });
      return b.build();
    case 'intent': {
      type('app');
      const pkg = /;package=([^;]{1,128})/i.exec(t)?.[1] ?? /;scheme=([^;]{1,64})/i.exec(t)?.[1];
      b.add('qr.android-intent', { params: targetParams(pkg) });
      return b.build();
    }
    case 'geo':
      type('location');
      return b.build();
    case 'javascript':
    case 'vbscript':
    case 'data':
    case 'file':
    case 'search-ms':
    case 'search':
    case 'ms-search':
    case 'ms-msdt':
    case 'ms-appinstaller':
    case 'ms-officecmd':
    case 'smb':
    case 'jar':
    case 'hcp':
    case 'ms-its':
    case 'mk':
      type('dangerous-link');
      b.add('qr.dangerous-link', { params: { scheme }, evidence: t.slice(0, 80) });
      b.merge(analyzeUrlInternal(t, {}, 0));
      return b.build();
    case 'http':
    case 'https':
      return analyzeQrUrl(b, t);
    default:
      if (scheme && CRYPTO_SCHEMES[scheme]) {
        type('crypto');
        const q = queryOf(t);
        const address = rest.replace(/^\/\//, '').split('?')[0] ?? '';
        b.add('qr.crypto-payment', { params: { coin: CRYPTO_SCHEMES[scheme] ?? scheme, address, ...amountParams(q.get('amount'), null, (am) => ` (${am})`) }, evidence: address });
        return b.build();
      }
      if (scheme && !/^\d/.test(scheme) && !/^\s/.test(rest) && !lower.startsWith('000201') && !/^[a-z0-9-]+\.[a-z]/i.test(t.split(':')[0] ?? '')) {
        type('app');
        b.add('qr.app-link', { params: { scheme } });
        return b.build();
      }
  }

  if (/^000201/.test(t)) {
    const emv = parseEmv(t);
    if (emv) {
      type('payment');
      b.meta['emv'] = { merchant: emv.merchant ? safeEvidence(emv.merchant, 80) : null, city: emv.city ?? null, amount: emv.amount ?? null, currency: emv.currency ?? null, scheme: emv.scheme ?? 'EMVCo', crcValid: emv.crcValid };
      b.add('qr.emv-payment', {
        params: {
          ...(emv.merchant?.trim() ? { merchant: emv.merchant.trim() } : {}),
          merchantText: emv.merchant?.trim() || 'an unnamed merchant',
          ...(emv.city?.trim() ? { city: emv.city.trim(), cityText: ` in ${emv.city.trim()}` } : {}),
          ...amountParams(emv.amount, emv.currency, (am, cu) => ` for ${am}${cu ? ` ${cu}` : ''}`),
        },
      });
      if (!emv.crcValid) b.add('qr.emv-bad-checksum');
      return b.build();
    }
  }

  if (parseUrlLoose(t) && !/\s/.test(t)) return analyzeQrUrl(b, t);

  type('text');
  b.merge(analyzeMessageInternal(t, {}, 1), { minSeverity: 'low' });
  return b.build();
}

function decodeSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function analyzeQrUrl(b: VerdictBuilder, t: string): Verdict {
  b.meta['type'] = 'url';
  const parsed = parseUrlLoose(t);
  if (!parsed) {
    b.merge(analyzeUrlInternal(t, {}, 0));
    return b.build();
  }
  const u = parsed.url;
  const host = u.hostname.toLowerCase();
  const path = u.pathname.toLowerCase();
  b.meta['url'] = safeEvidence(u.href, 500);
  if ((hostMatches(host, 'discord.com') || hostMatches(host, 'discordapp.com')) && path.startsWith('/ra/')) {
    b.meta['type'] = 'device-link';
    b.add('qr.device-link', { params: { app: 'Discord' }, evidence: u.href.slice(0, 60) });
  } else if (host === 's.team' && path.startsWith('/q/')) {
    b.meta['type'] = 'device-link';
    b.add('qr.device-link', { params: { app: 'Steam' }, evidence: u.href.slice(0, 60) });
  } else if ((u.searchParams.get('uri') ?? '').toLowerCase().startsWith('wc:') || /^\/wc\b/.test(path)) {
    b.meta['type'] = 'crypto';
    b.add('qr.walletconnect');
  } else if (hostMatches(host, 'metamask.app.link') && path.startsWith('/dapp/')) {
    b.meta['type'] = 'crypto';
    b.add('qr.wallet-dapp', { params: { target: u.pathname.slice(6, 100) } });
  } else if ((host === 't.me' || host === 'telegram.me') && /^\/(?:proxy|socks)\b/.test(path)) {
    b.add('qr.telegram-proxy', { params: hostParams(u.searchParams.get('server'), 'an unknown server') });
  } else if (/\.(?:apk|xapk|apks|apkm)$/.test(path)) {
    b.add('qr.apk-download', { params: { file: decodeSafe(u.pathname.split('/').pop() ?? 'app.apk').slice(0, 80) } });
  } else if (/\.mobileconfig$/.test(path)) {
    b.add('qr.ios-profile');
  } else if (hostMatches(host, 'play.google.com') && path.startsWith('/store/apps/')) {
    b.add('qr.app-store', { params: targetParams(u.searchParams.get('id')) });
  } else if (hostMatches(host, 'apps.apple.com')) {
    b.add('qr.app-store', { params: targetParams(u.pathname.slice(0, 80)) });
  }
  const link = analyzeUrlInternal(t, {}, 0);
  b.merge(link);
  // 0.1.15: a printed code has no reason to bounce through someone else's redirect or carry your email address.
  // QR phishing ("quishing") does both to get past mail filters (Cofense 2023: 26% of the links went through Bing).
  // Shorteners and dynamic-QR services are left out: honest printed codes use them all the time.
  const ids = new Set(link.findings.map((f) => f.ruleId));
  const hop = ['url.open-redirect', 'url.translate-proxy', 'url.ipfs'].find((id) => ids.has(id));
  // Only the phishing form (the address alone, often in the #fragment, rated medium); a mailing-list or unsubscribe
  // link with an address in its path stays low and does not count.
  const mail = link.findings.some((f) => f.ruleId === 'url.email-in-url' && f.severity !== 'low');
  if (hop || mail) {
    b.add('qr.hidden-destination', { params: { how: hop && mail ? 'redirect+email' : hop ? 'redirect' : 'email' }, ...(hop && mail ? { severity: 'high' as const } : {}) });
  }
  b.merge(analyzeAuthInternal(t, { via: 'qr' }));
  return b.build();
}
