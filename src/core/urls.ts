// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { parse } from 'tldts';
import { charClass, stripInvisible, trimEndWhile } from './text.ts';

/** Result of {@link parseUrlLoose}. */
export interface LooseUrl {
  url: URL;
  /** Scheme without the colon, lower case. */
  scheme: string;
  /** Host exactly as written in the input (before WHATWG normalisation), lower case; '' when none. */
  rawHost: string;
  /** False when we had to add `http://` to parse a bare domain. */
  hadScheme: boolean;
}

const SCHEME_RE = /^([a-z][a-z0-9+.-]{0,31}):/i;
const RAW_HOST_RE = /^[a-z][a-z0-9+.-]{0,31}:\/\/(?:[^@/?#\\]{0,512}@)?(\[[^\]/?#]{0,64}\]|[^/?#:\\]{0,512})/i;
// Host characters: ASCII letters/digits or any non-ASCII character (IDN). Built from
// explicit ranges because Unicode property classes are slow to compile.
const HOST_CHAR = charClass([[0x30, 0x39], [0x41, 0x5a], [0x61, 0x7a], [0xa1, 0xffff]]);
const HOST_CHAR_OR_DASH = charClass([[0x2d, 0x2d], [0x30, 0x39], [0x41, 0x5a], [0x61, 0x7a], [0xa1, 0xffff]]);
const HOST_LETTER = charClass([[0x41, 0x5a], [0x61, 0x7a], [0xa1, 0xffff]]);
const BARE_DOMAIN_RE = new RegExp(`^(?:${HOST_CHAR}${HOST_CHAR_OR_DASH}{0,62}\\.)+${HOST_LETTER}{2,63}(?::\\d{1,5})?(?:[/?#]|$)`);

/** The host part of a URL string as the author wrote it (lower case, not normalised). */
function rawHostOf(input: string): string {
  const m = RAW_HOST_RE.exec(input);
  return (m?.[1] ?? '').toLowerCase();
}

/**
 * Parse a URL the way a browser address bar would: trims, removes invisible
 * characters and accepts a bare domain such as `example.com/path`.
 * Returns `undefined` when the text is not a URL.
 */
export function parseUrlLoose(input: string): LooseUrl | undefined {
  const text = stripInvisible(input).trim();
  if (text.length === 0 || text.length > 100_000) return undefined;
  const hasScheme = SCHEME_RE.test(text) && !/^[a-z0-9-]+\.[a-z]/i.test(text.slice(0, text.indexOf(':')));
  if (hasScheme) {
    try {
      const url = new URL(text);
      return { url, scheme: url.protocol.slice(0, -1).toLowerCase(), rawHost: rawHostOf(text), hadScheme: true };
    } catch {
      return undefined;
    }
  }
  if (text.startsWith('//')) {
    try {
      const url = new URL(`https:${text}`);
      return { url, scheme: 'https', rawHost: rawHostOf(`https:${text}`), hadScheme: false };
    } catch {
      return undefined;
    }
  }
  if (!BARE_DOMAIN_RE.test(text) || /\s/.test(text)) return undefined;
  try {
    const url = new URL(`http://${text}`);
    return { url, scheme: 'http', rawHost: rawHostOf(`http://${text}`), hadScheme: false };
  } catch {
    return undefined;
  }
}

/** A URL found inside free text. */
export interface FoundUrl {
  /** The URL with a scheme added when it was written without one. */
  url: string;
  /** As written in the text. */
  raw: string;
  /** UTF-16 offset of `raw` in the text. */
  index: number;
  /** `web` for http(s) and bare-domain links, `app` for app links such as `tg://login?...` (only with `appLinks: true`). */
  kind?: 'web' | 'app';
}

/** Options for {@link extractUrls}. */
export interface ExtractUrlsOptions {
  /**
   * Also return app links that matter for account takeover and payments:
   * tg:, sgnl:, tsdevice:, whatsapp:, wc:, upi:, otpauth:, otpauth-migration:,
   * phonefactor:, intent:, itms-services:, market:, ethereum:, bitcoin:, solana:,
   * search-ms:, ms-msdt:, ms-appinstaller:. Default false (web links only).
   */
  appLinks?: boolean | undefined;
}

const APP_LINK_RE =
  /\b(?:tg|sgnl|tsdevice|whatsapp|wc|upi|otpauth-migration|otpauth|phonefactor|intent|itms-services|market|ethereum|bitcoin|solana|search-ms|ms-msdt|ms-appinstaller):[^\s<>"'`{}|\\^]{2,2048}/gi;

// Explicit scheme URLs, www. URLs, and bare domains followed by an optional path.
const URL_IN_TEXT_RE =
  /\b(?:(?:https?|hxxps?):\/\/[^\s<>"'`{}|\\^\u00a0\u3000]{1,2048}|www\.[^\s<>"'`{}|\\^\u00a0\u3000]{1,2048}|(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.){1,8}[a-z]{2,24}(?:\/[^\s<>"'`{}|\\^\u00a0\u3000]{0,2048})?)/gi;

// Top-level domains that are also common file extensions; a bare "notes.md" is a file, not a site.
const FILE_LIKE_TLDS: ReadonlySet<string> = new Set([
  'md', 'py', 'sh', 'rs', 'pl', 'cs', 'ps', 'ts', 'go', 'zip', 'mov', 'rar', 'exe', 'so', 'js', 'txt', 'doc', 'pdf', 'png', 'jpg',
]);

/** Punctuation that ends a sentence rather than a link: . , ; : ! ? ' " » ” ’ ) ] } > */
const TRAILING_PUNCTUATION: ReadonlySet<number> = new Set([...'.,;:!?\'"»”’)]}>'].map((c) => c.charCodeAt(0)));

function trimTrailing(url: string): string {
  let u = trimEndWhile(url, (c) => TRAILING_PUNCTUATION.has(c));
  // Keep a closing parenthesis only when the URL opened one (Wikipedia-style links).
  if (url.length > u.length && url[u.length] === ')' && u.includes('(')) u += ')';
  return u;
}

/**
 * Find URLs in free text (messages, page text, commands). Returns objects
 * `{ url, raw, index, kind }` in order of appearance: `url` is normalised (a
 * scheme is added to `www.` and bare-domain links), `raw` is the text as
 * written, `index` its offset. Bare domains are only accepted when their suffix
 * is in the ICANN Public Suffix List and is not a common file extension. With
 * `{ appLinks: true }` app links such as `tg://login?token=…` are included
 * (`kind: 'app'`). At most `limit` results.
 */
export function extractUrls(text: string, limit = 10, options: ExtractUrlsOptions = {}): FoundUrl[] {
  if (typeof text !== 'string') return [];
  const out: FoundUrl[] = [];
  const seen = new Set<string>();
  // Every app link has a ":", and every web link "://" or a ".": skip scans that cannot match.
  if (options?.appLinks === true && text.includes(':')) {
    APP_LINK_RE.lastIndex = 0;
    let a: RegExpExecArray | null;
    while ((a = APP_LINK_RE.exec(text)) !== null && out.length < limit) {
      const raw = trimTrailing(a[0]);
      const before = a.index > 0 ? text[a.index - 1] : '';
      if (before === '.' || before === '/' || before === '-') continue;
      const key = raw.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ url: raw, raw, index: a.index, kind: 'app' });
    }
    APP_LINK_RE.lastIndex = 0;
  }
  const appCount = out.length;
  URL_IN_TEXT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  // A scheme link needs "://", a www link "www.", a bare domain a dot and two letters (its TLD).
  const webPossible = text.includes('://') || /www\.|\.[a-z]{2}/i.test(text);
  while (webPossible && (m = URL_IN_TEXT_RE.exec(text)) !== null && out.length - appCount < limit) {
    const raw = trimTrailing(m[0]);
    if (raw.length < 4) continue;
    const before = m.index > 0 ? text[m.index - 1] : '';
    if (before === '@' || before === '.' || before === '/') continue; // part of an email or a longer token
    let url: string;
    if (/^hxxps?:\/\//i.test(raw)) url = raw.replace(/^hxxp/i, 'http');
    else if (/^https?:\/\//i.test(raw)) url = raw;
    else if (/^www\./i.test(raw)) url = `http://${raw}`;
    else {
      const host = raw.split('/')[0] ?? '';
      const tld = host.slice(host.lastIndexOf('.') + 1).toLowerCase();
      if (FILE_LIKE_TLDS.has(tld) && !raw.includes('/')) continue;
      const info = parse(host, { extractHostname: false });
      if (!info.isIcann || !info.domain) continue;
      url = `http://${raw}`;
    }
    const key = url.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (out.some((o) => o.kind === 'app' && m !== null && o.index <= m.index && m.index < o.index + o.raw.length)) continue;
    // `kind` is only added when the caller opted into app links, so default results keep their 0.1.0 shape.
    out.push(appCount > 0 || options?.appLinks === true ? { url, raw, index: m.index, kind: 'web' } : { url, raw, index: m.index });
  }
  URL_IN_TEXT_RE.lastIndex = 0;
  return out.sort((x, y) => x.index - y.index).slice(0, limit);
}
