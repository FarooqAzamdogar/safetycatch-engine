// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { base64ToBytes, utf8ToString } from '../core/encoding.ts';
import { isRiskLevel, levelRank } from '../core/levels.ts';
import { allMatches, capInput } from '../core/text.ts';
import { errorVerdict, VerdictBuilder } from '../core/verdict.ts';
import { LONG_TEXT, mayMatchAll, TextIndex } from '../core/prefilter.ts';
import { tableClauses } from '../rules/prefilter-table.ts';
import { asLangPattern, ignoresCase } from '../rules/types.ts';
import { PLACEHOLDER_RE, SECRET_RULES, type SecretRule } from '../rules/secrets.ts';
import type { RiskLevel, SecretsVerdict } from '../types.ts';

interface Hit {
  start: number;
  end: number;
  rule: SecretRule;
  value: string;
  /** Variable name for password-style assignments. */
  name?: string | undefined;
}

/** Luhn checksum used by payment cards. */
export function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** True when the number starts like a real card network (Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay, RuPay, Maestro). */
function cardPrefixValid(d: string): boolean {
  const n2 = Number(d.slice(0, 2));
  const n3 = Number(d.slice(0, 3));
  const n4 = Number(d.slice(0, 4));
  const len = d.length;
  if (d[0] === '4') return len === 13 || len === 16 || len === 19;
  if ((n2 >= 51 && n2 <= 55) || (n4 >= 2221 && n4 <= 2720)) return len === 16;
  if (n2 === 34 || n2 === 37) return len === 15;
  if (n4 === 6011 || n2 === 65 || (n3 >= 644 && n3 <= 649)) return len >= 16 && len <= 19;
  if (n4 >= 3528 && n4 <= 3589) return len >= 16 && len <= 19;
  if ((n3 >= 300 && n3 <= 305) || n2 === 36 || n2 === 38 || n2 === 39) return len >= 14 && len <= 19;
  if (n2 === 62) return len >= 16 && len <= 19;
  if (n2 === 60 || n2 === 81 || n2 === 82 || n3 === 508) return len === 16;
  if (n2 === 50 || (n2 >= 56 && n2 <= 69)) return len >= 12 && len <= 19;
  return false;
}

const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24,
  DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28,
  HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
  LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29,
  RO: 24, RS: 22, SA: 24, SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22,
  VG: 24, XK: 20,
};

/** IBAN check: known country length and ISO 7064 mod-97 = 1. */
export function ibanValid(value: string): boolean {
  const iban = value.replace(/\s+/g, '').toUpperCase();
  const len = IBAN_LENGTHS[iban.slice(0, 2)];
  if (!len || iban.length !== len || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const part = code >= 65 ? String(code - 55) : ch;
    for (const digit of part) rem = (rem * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/** Verhoeff checksum used by Aadhaar numbers. */
export function verhoeffValid(digits: string): boolean {
  let c = 0;
  const rev = digits.split('').reverse();
  for (let i = 0; i < rev.length; i++) {
    const d = Number(rev[i]);
    c = VERHOEFF_D[c]?.[VERHOEFF_P[i % 8]?.[d] ?? 0] ?? 0;
  }
  return c === 0;
}

function isRepetitive(digits: string): boolean {
  return /^(\d)\1+$/.test(digits) || '0123456789012345678901234567890'.includes(digits) || '9876543210987654321098765432109'.includes(digits);
}

function jwtValid(token: string): boolean {
  const header = token.split('.')[0] ?? '';
  const bytes = base64ToBytes(header);
  if (!bytes) return false;
  try {
    const parsed: unknown = JSON.parse(utf8ToString(bytes));
    return typeof parsed === 'object' && parsed !== null && 'alg' in parsed;
  } catch {
    return false;
  }
}

/** The second branch of the `secret.private-key` pattern (a key header without its footer). */
const KEY_HEADER_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/;

const SEED_WORDS_RE = /(?:^|[\s:,"'(])((?:(?:\d{1,2}[.)]\s{0,2})?[a-z]{3,8}[\s,]{1,3}){11,23}(?:\d{1,2}[.)]\s{0,2})?[a-z]{3,8})(?=$|[\s.,"')])/;

function findSeedPhrase(text: string, keywordIndex: number): { start: number; end: number } | undefined {
  const from = Math.max(0, keywordIndex - 200);
  const window = text.slice(from, Math.min(text.length, keywordIndex + 600));
  const m = SEED_WORDS_RE.exec(window);
  if (!m || !m[1]) return undefined;
  const words = m[1].split(/[\s,]+/).filter((w) => /^[a-z]{3,8}$/.test(w));
  if (![12, 15, 18, 21, 24].includes(words.length)) return undefined;
  const start = from + m.index + m[0].indexOf(m[1]);
  return { start, end: start + m[1].length };
}

/** Words that show a value is a stand-in ("my-secret", "testpassword", "foobar"), when the value has letters only. */
const DUMMY_WORD_RE = /pass(?:word|wd)?|secret|example|sample|dummy|fake|foo|bar|baz|test|changeme|token|apikey|some|your/;
/** Unquoted values that are code, not a secret: keywords, type names and the usual variable names. */
const CODE_WORDS: ReadonlySet<string> = new Set([
  'string', 'str', 'text', 'varchar', 'char', 'bytes', 'int', 'integer', 'bool', 'boolean', 'object', 'any', 'option', 'optional', 'required', 'nullable',
  'nil', 'null', 'none', 'undefined', 'true', 'false', 'self', 'this', 'new', 'typeof', 'function', 'return', 'await', 'value', 'val', 'key', 'token', 'pass',
  'pwd', 'passwd', 'password', 'secret', 'args', 'opts', 'options', 'config', 'conf', 'cfg', 'input', 'data', 'user', 'req', 'request', 'params', 'env', 'props', 'state',
]);

/**
 * True when the value of a `name = value` match is clearly not a real secret:
 * code on the right-hand side (a variable, a call, a type), a stand-in word, or a
 * label where a long random key was expected.
 */
function notASecretValue(name: string, v: string, quoted: boolean, text: string, index: number): boolean {
  const lettersOnly = /^[A-Za-z][A-Za-z _-]*$/.test(v);
  // "foobar", "my-secret", "bad password", "too short": words, not a secret. A value with a digit or symbol is kept.
  if (lettersOnly && (DUMMY_WORD_RE.test(v.toLowerCase()) || (v.includes(' ') && v.split(' ').length <= 3))) return true;
  // A private key is long; "PrivateKey=BOB_secp128r2" names one.
  if (/^private[_-]?key$/i.test(name) && v.length < 40) return true;
  if (quoted) return false;
  // Unquoted: code on the right-hand side.
  if (/^[&@*?!([{]|^(?:new|await|typeof)\b/.test(v)) return true;
  if (/[(){}[\]<>]|->|::|=>|\?\?/.test(v)) return true;
  const word = /^[A-Za-z_$][\w$]*/.exec(v)?.[0] ?? '';
  if (word.length > 0) {
    const rest = v.slice(word.length);
    if (rest.startsWith('.')) return true; // config.apiKey, self.password
    if (rest === '' || /^[,;:)]*$/.test(rest)) {
      if (CODE_WORDS.has(word.toLowerCase())) return true;
      // camelCase, PascalCase, snake_case or CONSTANT without digits: an identifier ("SecretKey", "new_password", "DOCKER_PASSWORD").
      if (!/\d/.test(word) && (/[a-z][A-Z]/.test(word) || /^[A-Z][a-z]+$/.test(word) || word.includes('_') || /^[A-Z]{4,}$/.test(word))) return true;
    }
  }
  // "self.password = x", "ntlm->identity.Password = x", "$this->secret = x": a member being assigned in code.
  const before = text[index - 1];
  if (before === '.' || before === '>' || before === '$' || before === '@') return true;
  return false;
}

/** Names with "key" or "token" in them that hold an identifier, a public value or a setting, not a secret. */
const NOT_A_KEY_NAME_RE = /public|pubkey|peerkey|fingerprint|thumbprint|ids?$|keyword|keyboard|keys?_?(?:id|name|path|file|type|size|len|length|count|index|prefix|code|press|down|up|frame|usage|spec|alg)|(?:primary|foreign|sort|partition|cache|row|object|hash|map|group|order|idempotency|registry|i18n|translation|message|config|property|column)_?key|token_?(?:type|count|id|name|url|uri|endpoint|path|file|expir|ttl|limit|length|size|index)|tokeniz|monkey|hockey|turkey|keynote|keystone/i;

/** Test-vector keys that count up or down: "000102030405…", "00112233…", "fffefdfc…". */
function isByteSequence(hex: string): boolean {
  const steps = new Map<number, number>();
  let n = 0;
  for (let i = 2; i + 2 <= hex.length; i += 2, n++) {
    const d = (Number.parseInt(hex.slice(i, i + 2), 16) - Number.parseInt(hex.slice(i - 2, i), 16)) & 0xff;
    steps.set(d, (steps.get(d) ?? 0) + 1);
  }
  return n > 0 && Math.max(...steps.values()) / n >= 0.6;
}

/** Shannon entropy of the characters of `v`, in bits per character. */
function charEntropy(v: string): number {
  const counts = new Map<string, number>();
  for (const c of v) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / v.length) * Math.log2(n / v.length);
  return h;
}

/**
 * True when `v` looks machine-made: a hex string or UUID with letters and digits, or a
 * Base64-like string whose characters keep switching between lower case, upper case and
 * digits (words and identifiers such as "user_profile_12345678" do not).
 */
function looksRandom(v: string, quoted: boolean): boolean {
  const hex = v.replace(/-/g, '');
  // Hex in one letter case (mixed case is more likely Base64).
  if (/^(?:[0-9a-f]{20,}|[0-9A-F]{20,})$/.test(hex)) return /[0-9]/.test(hex) && /[a-f]/i.test(hex) && new Set(hex.toLowerCase()).size >= 8 && !isByteSequence(hex);
  // A label made of words: "ALICE_cf_secp160r1_PUB", "KAS-ECC-CDH_P-192_C0".
  const parts = v.split(/[-_]/);
  if (parts.length >= 3 && parts.filter((x) => /^(?:[A-Z]{2,}|[a-z]{2,}|[A-Z][a-z]+)$/.test(x)).length >= 2) return false;
  // Base32 (seeds and keys in capitals with the digits 2-7).
  if (/^[A-Z2-7]{24,}={0,6}$/.test(v)) return (v.match(/[2-7]/g)?.length ?? 0) >= 3 && new Set(v).size >= 12;
  if (v.length < 20 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(v)) return false;
  let digits = 0;
  let switches = 0;
  let prev = 0;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const cls = c >= 48 && c <= 57 ? 1 : c >= 65 && c <= 90 ? 2 : c >= 97 && c <= 122 ? 3 : 4;
    if (cls === 1) digits++;
    if (i > 0 && cls !== prev) switches++;
    prev = cls;
  }
  return digits >= (quoted ? 1 : 2) && switches / v.length >= 0.3 && charEntropy(v) >= 3.5;
}

/** "user:password@" stand-ins in example addresses. */
const DUMMY_LOGIN_RE = /^(?:pass(?:word|wd)?|pwd|pw|secret|foo|bar|baz|yeah|xxx+|\*+|user(?:name)?|test|example|changeme|my ?pass(?:word)?|<[^>]*>|\$\{?\w+\}?|:\w+'?|%\w+%?)$/i;

function validate(rule: SecretRule, value: string, text: string, index: number, m?: RegExpExecArray): { start: number; end: number } | true | false {
  switch (rule.validate) {
    case 'luhn': {
      const d = value.replace(/\D/g, '');
      return d.length >= 12 && d.length <= 19 && !isRepetitive(d) && cardPrefixValid(d) && luhnValid(d);
    }
    case 'iban':
      return ibanValid(value);
    case 'jwt':
      return jwtValid(value);
    case 'aadhaar': {
      const d = value.replace(/\D/g, '');
      return d.length === 12 && !isRepetitive(d) && verhoeffValid(d);
    }
    case 'ssn': {
      const [area = '', group = '', serial = ''] = value.split('-');
      return area !== '000' && area !== '666' && !area.startsWith('9') && group !== '00' && serial !== '0000';
    }
    case 'placeholder': {
      const v = value.replace(/^["']|["']$/g, '');
      if (!(v.length >= 4 && !PLACEHOLDER_RE.test(v) && !/^(.)\1+$/.test(v) && !/^[a-z_][a-z0-9_]*\(\)?$/i.test(v) && !/^\$|^\{\{|^%|^<|^\[/.test(v))) return false;
      if (m && rule.id === 'secret.password-assignment') return !notASecretValue(m[1] ?? '', v, m[2] !== undefined || m[3] !== undefined, text, index);
      return true;
    }
    case 'generic-key': {
      // name = value: the name says key, secret or token and the value looks machine-made.
      const name = m?.[1] ?? '';
      if (NOT_A_KEY_NAME_RE.test(name)) return false;
      const v = value.replace(/\\$/, '');
      const quoted = m?.[2] !== undefined || m?.[3] !== undefined;
      // Unquoted and followed by "(" or ".": a call or a member, not a value.
      if (!quoted && m && /[(.[]/.test(text[m.index + m[0].length] ?? '')) return false;
      if (PLACEHOLDER_RE.test(v) || /^(.)\1+$/.test(v) || /example/i.test(v)) return false;
      return looksRandom(v, quoted);
    }
    case 'connection': {
      // scheme://user:password@host — skip documentation examples such as "ftp://username:password@host".
      const login = /:\/\/([^\s:/@]*):([^\s@/]*)@/.exec(value);
      if (!login) return true;
      let pw = login[2] ?? '';
      try {
        pw = decodeURIComponent(pw);
      } catch {
        // keep the raw text
      }
      return !DUMMY_LOGIN_RE.test(pw) && !PLACEHOLDER_RE.test(pw) && !/^(.)\1+$/.test(pw) && pw.toLowerCase() !== (login[1] ?? '').toLowerCase();
    }
    case 'phone': {
      const d = value.replace(/\D/g, '');
      return d.length >= 8 && d.length <= 15 && !isRepetitive(d);
    }
    case 'opaque':
      // An opaque token: long, not a placeholder, and not one repeated character.
      return value.length >= 12 && !PLACEHOLDER_RE.test(value) && !/^(.)\1+$/.test(value) && /[0-9]/.test(value) && /[A-Za-z]/.test(value);
    case 'seed-phrase':
      return findSeedPhrase(text, index) ?? false;
    default:
      return true;
  }
}

/** A short, non-revealing description of a secret for display. */
function mask(rule: SecretRule, value: string): string {
  const v = value.replace(/^["']|["']$/g, '');
  switch (rule.kind) {
    case 'card-number': {
      const d = v.replace(/\D/g, '');
      return `card ending ${d.slice(-4)}`;
    }
    case 'email': {
      const [local = '', domain = ''] = v.split('@');
      return `${local.slice(0, 1)}…@${domain}`;
    }
    case 'phone':
      return `phone ending ${v.replace(/\D/g, '').slice(-2)}`;
    case 'private-key':
      return 'private key block';
    case 'seed-phrase':
      return `${v.split(/\s+/).length} words`;
    default: {
      const keep = Math.min(4, Math.floor(v.length / 5));
      return `${v.slice(0, keep)}… (${v.length} characters)`;
    }
  }
}

/** Options for {@link scanSecrets}. */
export interface ScanSecretsOptions {
  /**
   * Only findings at or above this severity are replaced in `redacted`.
   * Default `'low'` (everything found is redacted, as in 0.1.0). Use `'medium'`
   * to leave email addresses and phone numbers visible. Findings are reported either way.
   */
  redactMinSeverity?: RiskLevel | undefined;
}

/**
 * Find passwords, API keys, private keys, tokens, payment cards, IBANs and
 * personal numbers in text that is about to be pasted somewhere (for example an
 * AI chat). Returns a verdict plus `redacted`: the text with each secret replaced
 * by `[REDACTED:<type>]` (quotes around a value are kept). Evidence never
 * contains the secret itself.
 */
export function scanSecrets(text: string, options?: ScanSecretsOptions): SecretsVerdict {
  try {
    return scanSecretsInternal(text, options ?? {});
  } catch {
    return { ...errorVerdict('secrets'), redacted: '[REDACTED:unscanned]' };
  }
}

function scanSecretsInternal(input: unknown, options: ScanSecretsOptions): SecretsVerdict {
  const threshold: RiskLevel = isRiskLevel(options.redactMinSeverity) ? options.redactMinSeverity : 'low';
  const b = new VerdictBuilder('secrets');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  const hits: Hit[] = [];
  let exact: TextIndex | undefined;
  let lowered: TextIndex | undefined;
  for (const rule of SECRET_RULES) {
    for (const [i, p] of (rule.patterns ?? []).entries()) {
      const lits = tableClauses(rule.id, i, p, text.length >= LONG_TEXT);
      if (lits !== undefined && !mayMatchAll(lits, ignoresCase(p) ? (lowered ??= new TextIndex(text.toLowerCase())) : (exact ??= new TextIndex(text)))) continue;
      // Without a PEM footer only the header branch of the private-key pattern can match: use it
      // alone instead of looking up to 12,000 characters ahead from every header.
      const re = rule.id === 'secret.private-key' && !text.includes('-----END ') ? KEY_HEADER_RE : asLangPattern(p).re;
      for (const m of allMatches(re, text, 200)) {
        const groupIndex = rule.groups ? rule.groups.find((g) => m[g] !== undefined) : rule.group;
        const value = groupIndex !== undefined ? (m[groupIndex] ?? '') : m[0];
        if (!value) continue;
        const offset = groupIndex !== undefined ? m[0].lastIndexOf(value) : 0;
        let start = m.index + Math.max(0, offset);
        let end = start + value.length;
        const ok = validate(rule, value, text, m.index, m);
        if (ok === false) continue;
        let shown = value;
        if (ok !== true) {
          start = ok.start;
          end = ok.end;
          shown = text.slice(start, end);
        }
        if (rule.kind === 'private-key' && !/-----END /.test(value)) {
          // Header without footer (truncated paste): redact to the end of the key block.
          const blank = text.indexOf('\n\n', end);
          end = blank > 0 ? blank : Math.min(text.length, start + 12000);
          shown = text.slice(start, end);
        }
        hits.push({ start, end, rule, value: shown, name: rule.id === 'secret.password-assignment' ? m[1] : undefined });
      }
    }
  }

  // Keep the most severe, then the longest, non-overlapping matches.
  hits.sort((a, c) => levelRank(c.rule.severity) - levelRank(a.rule.severity) || c.end - c.start - (a.end - a.start) || a.start - c.start);
  const kept: Hit[] = [];
  for (const h of hits) if (!kept.some((k) => h.start < k.end && k.start < h.end)) kept.push(h);
  kept.sort((a, c) => a.start - c.start);

  const counts: Record<string, number> = {};
  const firstByRule = new Map<string, Hit>();
  for (const h of kept) {
    counts[h.rule.kind] = (counts[h.rule.kind] ?? 0) + 1;
    if (!firstByRule.has(h.rule.id)) firstByRule.set(h.rule.id, h);
  }
  for (const [ruleId, h] of firstByRule) {
    const params: Record<string, string> = { count: String(counts[h.rule.kind] ?? 1) };
    if (ruleId === 'secret.password-assignment') params['name'] = h.name ?? 'password';
    b.add(ruleId, { span: [h.start, h.end], evidence: mask(h.rule, h.value), params });
  }

  let redacted = '';
  let cursor = 0;
  let redactions = 0;
  for (const h of kept) {
    if (levelRank(h.rule.severity) < levelRank(threshold)) continue;
    redacted += text.slice(cursor, h.start) + `[REDACTED:${h.rule.kind}]`;
    cursor = h.end;
    redactions++;
  }
  redacted += text.slice(cursor);

  b.meta['counts'] = counts;
  b.meta['redactions'] = redactions;
  return { ...b.build(), redacted };
}
