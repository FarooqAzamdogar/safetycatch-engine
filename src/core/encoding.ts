// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Small, dependency-free decoders. They deliberately avoid `atob`, `Buffer`
 * and `TextDecoder` so the engine behaves identically in every runtime.
 */

import { trimEndWhile } from './text.ts';

const B64_VALUES: Int16Array = (() => {
  const t = new Int16Array(128).fill(-1);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) t[alphabet.charCodeAt(i)] = i;
  // base64url
  t['-'.charCodeAt(0)] = 62;
  t['_'.charCodeAt(0)] = 63;
  return t;
})();

/** Maximum number of bytes any decoder will produce. */
const MAX_DECODED_BYTES = 64 * 1024;

/**
 * Decode standard or URL-safe base64. Whitespace is ignored, padding is optional.
 * Returns `undefined` for invalid input or when the output would exceed `maxBytes`.
 */
export function base64ToBytes(input: string, maxBytes = MAX_DECODED_BYTES): Uint8Array | undefined {
  let clean = '';
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) continue;
    clean += input[i];
  }
  clean = trimEndWhile(clean, (c) => c === 0x3d);
  if (clean.length === 0 || clean.length % 4 === 1) return undefined;
  const outLen = Math.floor((clean.length * 3) / 4);
  if (outLen > maxBytes) return undefined;
  const out = new Uint8Array(outLen);
  let buffer = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < clean.length; i++) {
    const c = clean.charCodeAt(i);
    const v = c < 128 ? (B64_VALUES[c] ?? -1) : -1;
    if (v < 0) return undefined;
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buffer >> bits) & 0xff;
    }
  }
  return o === outLen ? out : out.slice(0, o);
}

/** Encode bytes as standard base64 (used by tests and fixtures). */
export function bytesToBase64(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + alphabet[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = (bytes[i] ?? 0) << 16;
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + '==';
  } else if (rest === 2) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8);
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + '=';
  }
  return out;
}

/** Decode UTF-16LE bytes (lone surrogates are kept as-is; odd trailing byte dropped). */
function utf16leToString(bytes: Uint8Array): string {
  const parts: string[] = [];
  let chunk: number[] = [];
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    chunk.push((bytes[i] ?? 0) | ((bytes[i + 1] ?? 0) << 8));
    if (chunk.length >= 4096) {
      parts.push(String.fromCharCode(...chunk));
      chunk = [];
    }
  }
  if (chunk.length) parts.push(String.fromCharCode(...chunk));
  return parts.join('');
}

/** Decode UTF-8 bytes, replacing malformed sequences with U+FFFD. */
export function utf8ToString(bytes: Uint8Array): string {
  const cps: number[] = [];
  const parts: string[] = [];
  let i = 0;
  const flush = (): void => {
    if (cps.length) {
      parts.push(String.fromCodePoint(...cps));
      cps.length = 0;
    }
  };
  while (i < bytes.length) {
    const b0 = bytes[i] ?? 0;
    let cp = 0xfffd;
    let need = 0;
    if (b0 < 0x80) {
      cp = b0;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      need = 1;
      cp = b0 & 0x1f;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      need = 2;
      cp = b0 & 0x0f;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      need = 3;
      cp = b0 & 0x07;
    } else {
      cps.push(0xfffd);
      i++;
      continue;
    }
    let ok = true;
    for (let k = 1; k <= need; k++) {
      const b = bytes[i + k];
      if (b === undefined || (b & 0xc0) !== 0x80) {
        ok = false;
        break;
      }
      cp = (cp << 6) | (b & 0x3f);
    }
    if (!ok || (need === 2 && cp < 0x800) || (need === 3 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff)) {
      cps.push(0xfffd);
      i++;
      continue;
    }
    cps.push(cp);
    i += need + 1;
    if (cps.length >= 4096) flush();
  }
  flush();
  return parts.join('');
}

/** Encode a string as UTF-16LE bytes (used by tests to build PowerShell -EncodedCommand samples). */
export function stringToUtf16le(text: string): Uint8Array {
  const out = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    out[i * 2] = c & 0xff;
    out[i * 2 + 1] = c >> 8;
  }
  return out;
}

/** Encode a string as UTF-8 bytes. */
export function stringToUtf8(text: string): Uint8Array {
  const out: number[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0xfffd;
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
  }
  return Uint8Array.from(out);
}

/** Share of characters that are printable text (letters, digits, punctuation, common whitespace). */
function printableRatio(text: string): number {
  if (text.length === 0) return 0;
  let ok = 0;
  let total = 0;
  for (const ch of text) {
    total++;
    const cp = ch.codePointAt(0) ?? 0;
    if (cp === 0x09 || cp === 0x0a || cp === 0x0d || (cp >= 0x20 && cp < 0x7f) || (cp >= 0xa0 && cp !== 0xfffd && !(cp >= 0xd800 && cp <= 0xdfff))) ok++;
  }
  return total === 0 ? 0 : ok / total;
}

/** Share of characters that are printable ASCII or common whitespace. */
function asciiRatio(text: string): number {
  if (text.length === 0) return 0;
  let ok = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x09 || c === 0x0a || c === 0x0d || (c >= 0x20 && c < 0x7f)) ok++;
  }
  return ok / text.length;
}

/**
 * Decode a PowerShell `-EncodedCommand` value (base64 of UTF-16LE text).
 * Falls back to UTF-8 because some samples encode it that way. Returns
 * `undefined` unless the result is printable and mostly ASCII (scripts are),
 * so random Base64-looking words do not "decode" into CJK noise.
 */
export function decodePowerShellEncoded(value: string): string | undefined {
  const bytes = base64ToBytes(value.trim().replace(/^['"]|['"]$/g, ''));
  if (!bytes || bytes.length < 2) return undefined;
  let zeroOdd = 0;
  for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeroOdd++;
  const looksUtf16 = zeroOdd >= Math.floor(bytes.length / 2) * 0.6;
  const ok = (s: string): boolean => printableRatio(s) >= 0.9 && asciiRatio(s) >= 0.8;
  const first = looksUtf16 ? utf16leToString(bytes) : utf8ToString(bytes);
  if (ok(first)) return first;
  const second = looksUtf16 ? utf8ToString(bytes) : utf16leToString(bytes);
  if (ok(second)) return second;
  return undefined;
}

/**
 * Decode generic base64 text (UTF-8 or UTF-16LE). Returns `undefined` unless the
 * result is at least 90% printable and has some letters.
 */
export function decodeBase64Text(value: string): string | undefined {
  const decoded = decodePowerShellEncoded(value);
  if (decoded === undefined) return undefined;
  return /[A-Za-z]{2}/.test(decoded) ? decoded : undefined;
}
