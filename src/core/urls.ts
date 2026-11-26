// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { parse } from 'tldts';
import { stripInvisible } from './text.ts';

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
const BARE_DOMAIN_RE = /^(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62})\.)+[\p{L}]{2,63}(?::\d{1,5})?(?:[/?#]|$)/u;

/** The host part of a URL string as the author wrote it (lower case, not normalised). */
export function rawHostOf(input: string): string {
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
  index: number;
}

// Explicit scheme URLs, www. URLs, and bare domains followed by an optional path.
const URL_IN_TEXT_RE =
  /\b(?:(?:https?|hxxps?):\/\/[^\s<>"'`{}|\\^\u00a0\u3000]{1,2048}|www\.[^\s<>"'`{}|\\^\u00a0\u3000]{1,2048}|(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.){1,8}[a-z]{2,24}(?:\/[^\s<>"'`{}|\\^\u00a0\u3000]{0,2048})?)/gi;

// Top-level domains that are also common file extensions; a bare "notes.md" is a file, not a site.
const FILE_LIKE_TLDS: ReadonlySet<string> = new Set([
  'md', 'py', 'sh', 'rs', 'pl', 'cs', 'ps', 'ts', 'go', 'zip', 'mov', 'rar', 'exe', 'so', 'js', 'txt', 'doc', 'pdf', 'png', 'jpg',
]);

function trimTrailing(url: string): string {
  let u = url.replace(/[.,;:!?'"»”’)\]}>]+$/u, '');
  // Keep a closing parenthesis only when the URL opened one (Wikipedia-style links).
  if (url.length > u.length && url[u.length] === ')' && u.includes('(')) u += ')';
  return u;
}

/**
 * Find URLs in free text (messages, page text, commands). Bare domains are only
 * accepted when their suffix is in the ICANN Public Suffix List and is not a
 * common file extension. At most `limit` results.
 */
export function extractUrls(text: string, limit = 10): FoundUrl[] {
  const out: FoundUrl[] = [];
  const seen = new Set<string>();
  URL_IN_TEXT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_IN_TEXT_RE.exec(text)) !== null && out.length < limit) {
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
    out.push({ url, raw, index: m.index });
  }
  URL_IN_TEXT_RE.lastIndex = 0;
  return out;
}
