// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Test helpers. Attack samples are written with "¦" (U+00A6) inside sensitive
// words and "armed" at runtime, so test files never contain realistic attack
// strings that antivirus software would quarantine (CONVENTIONS.md section 6).
// Invisible characters are built with String.fromCharCode, never typed.

import { bytesToBase64, stringToUtf16le, stringToUtf8 } from '../src/core/encoding.ts';
import { crc16Ccitt } from '../src/analyzers/qr.ts';
import type { Verdict } from '../src/types.ts';

/** Remove the "¦" fragment markers. */
export const arm = (s: string): string => s.replace(/¦/g, '');

/** Base64 of UTF-16LE text, as PowerShell -EncodedCommand expects. */
export const psEncode = (script: string): string => bytesToBase64(stringToUtf16le(script));

/** Base64 of UTF-8 text. */
export const b64 = (text: string): string => bytesToBase64(stringToUtf8(text));

/** Base64url without padding. */
export const b64url = (text: string): string => b64(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export const ch = (cp: number): string => String.fromCodePoint(cp);
export const ZWSP = ch(0x200b);
export const RLO = ch(0x202e);
export const NBSP = ch(0xa0);

/** Rule ids present in a verdict. */
export const ids = (v: Verdict): string[] => v.findings.map((f) => f.ruleId);

/** Append a Verhoeff check digit (for synthetic Aadhaar-format numbers). */
export function withVerhoeff(base: string): string {
  const d = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];
  const p = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
  ];
  const inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
  let c = 0;
  const rev = base.split('').reverse().map(Number);
  for (let i = 0; i < rev.length; i++) c = d[c]![p[(i + 1) % 8]![rev[i]!]!]!;
  return base + String(inv[c]);
}

/** Build an EMVCo merchant QR payload with a correct (or deliberately wrong) CRC. */
export function emvPayload(fields: Array<[string, string]>, breakCrc = false): string {
  const tlv = (tag: string, value: string): string => tag + String(value.length).padStart(2, '0') + value;
  const body = fields.map(([t, v]) => tlv(t, v)).join('') + '6304';
  const crc = crc16Ccitt(body);
  return body + (breakCrc ? (crc === '0000' ? '0001' : '0000') : crc);
}

/** A synthetic Pix merchant QR. */
export const PIX_QR = (breakCrc = false): string =>
  emvPayload(
    [
      ['00', '01'],
      ['01', '11'],
      ['26', '0014br.gov.bcb.pix0114+5561999990000'],
      ['52', '0000'],
      ['53', '986'],
      ['54', '12.50'],
      ['58', 'BR'],
      ['59', 'LOJA EXEMPLO'],
      ['60', 'SAO PAULO'],
    ],
    breakCrc,
  );

/** A JWT-shaped token with a valid header (signature is fake). */
export const fakeJwt = (): string => `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"sub":"1234567890","name":"Test User"}')}.${'s'.repeat(43)}`;

/** Repeat a character class to build key-shaped test values without typing real keys. */
export const fill = (prefix: string, length: number, alphabet = 'aB3dE6gH9jK2mN5pQ8sT1vW4yZ7'): string => {
  let out = prefix;
  for (let i = 0; out.length < prefix.length + length; i++) out += alphabet[i % alphabet.length];
  return out;
};
