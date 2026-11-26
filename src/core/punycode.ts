// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Punycode decoder (RFC 3492), written from the RFC so the engine needs no
 * dependency for IDN handling. Only decoding is needed: WHATWG URL parsing
 * already converts Unicode host names to their ASCII `xn--` form.
 */

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_INT = 0x7fffffff;

function adapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - TMIN) * TMAX) >> 1) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

function basicToDigit(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 22; // '0'..'9' -> 26..35
  if (code >= 0x41 && code <= 0x5a) return code - 0x41; // 'A'..'Z'
  if (code >= 0x61 && code <= 0x7a) return code - 0x61; // 'a'..'z'
  return BASE;
}

/**
 * Decode one Punycode string (without the `xn--` prefix). Returns `undefined`
 * for malformed input instead of throwing.
 */
export function punycodeDecode(input: string): string | undefined {
  if (input.length > 256) return undefined;
  const output: number[] = [];
  let n = INITIAL_N;
  let bias = INITIAL_BIAS;
  let i = 0;
  let basic = input.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) return undefined;
    output.push(c);
  }
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length; ) {
    const oldi = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (index >= input.length) return undefined;
      const digit = basicToDigit(input.charCodeAt(index++));
      if (digit >= BASE) return undefined;
      if (digit > Math.floor((MAX_INT - i) / w)) return undefined;
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      if (w > Math.floor(MAX_INT / (BASE - t))) return undefined;
      w *= BASE - t;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi === 0);
    if (Math.floor(i / out) > MAX_INT - n) return undefined;
    n += Math.floor(i / out);
    i %= out;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return undefined;
    output.splice(i++, 0, n);
    if (output.length > 128) return undefined;
  }
  try {
    return String.fromCodePoint(...output);
  } catch {
    return undefined;
  }
}

/** Result of {@link toUnicodeHost}. */
export interface UnicodeHost {
  /** Host with every valid `xn--` label decoded. */
  unicode: string;
  /** True when at least one label was Punycode. */
  hadPunycode: boolean;
  /** True when a label started with `xn--` but could not be decoded. */
  invalid: boolean;
}

/** Decode every `xn--` label of a host name. */
export function toUnicodeHost(host: string): UnicodeHost {
  // No "xn--" anywhere: no label changes and split + join would rebuild the same string.
  if (!/xn--/i.test(host)) return { unicode: host, hadPunycode: false, invalid: false };
  let hadPunycode = false;
  let invalid = false;
  const labels = host.split('.').map((label) => {
    if (label.length > 4 && label.slice(0, 4).toLowerCase() === 'xn--') {
      hadPunycode = true;
      const decoded = punycodeDecode(label.slice(4));
      if (decoded === undefined || decoded.length === 0) {
        invalid = true;
        return label;
      }
      return decoded;
    }
    return label;
  });
  return { unicode: labels.join('.'), hadPunycode, invalid };
}
