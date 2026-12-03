// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Turn the cached public datasets (bench/.data/) into labelled samples with a
// fixed dev/test split. All decoding happens in memory; nothing here writes the
// data anywhere.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { registrableDomain } from '../src/index.ts';
import { type Dataset, readDecoded, readManifest, sha256, unzip } from './data.ts';

/** `holdout`: data added after a release was frozen (ClickGrab reports after 2026-02); never used for tuning. */
export type Split = 'dev' | 'test' | 'holdout';

export interface Sample {
  dataset: string;
  domain: Dataset['domain'];
  /** 1 = phishing, scam or attack; 0 = benign. */
  label: 0 | 1;
  text: string;
  split: Split;
  /** Optional breakdown (executor, platform, message class). */
  slice?: string;
}

/** Deterministic split from a grouping key: equal keys always land in the same split. */
export type HashSplit = 'dev' | 'test';
export const splitOf = (key: string): HashSplit => (Number.parseInt(sha256(Buffer.from(key, 'utf8')).slice(0, 2), 16) % 2 === 0 ? 'dev' : 'test');
/** Normalised form used to drop near-duplicates (case, digits and spacing ignored). */
const normal = (s: string): string => s.toLowerCase().replace(/\d/g, '0').replace(/\s+/g, ' ').trim();

/** RFC 4180 CSV parser (quoted fields, doubled quotes, CRLF), yielding rows as string arrays. */
export function* csvRows(text: string): Generator<string[]> {
  let row: string[] = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field);
      field = '';
      if (row.length > 1 || row[0] !== '') yield row;
      row = [];
    } else field += c;
  }
  if (field !== '' || row.length > 0) {
    row.push(field);
    yield row;
  }
}

function firstFile(files: Map<string, Buffer>, test: (name: string) => boolean, what: string): Buffer {
  for (const [name, data] of files) if (test(name)) return data;
  throw new Error(`no ${what} in archive (${[...files.keys()].slice(0, 5).join(', ')})`);
}

function dedupe(samples: Sample[]): Sample[] {
  const seen = new Set<string>();
  return samples.filter((s) => {
    const k = `${s.label}\u0001${normal(s.text)}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function phiusiil(ds: Dataset): Sample[] {
  const zip = unzip(readDecoded(ds.files[0] as Dataset['files'][number]));
  const csv = firstFile(zip, (n) => n.toLowerCase().endsWith('.csv'), 'CSV').toString('utf8');
  const out: Sample[] = [];
  let urlCol = -1;
  let labelCol = -1;
  for (const row of csvRows(csv)) {
    if (urlCol < 0) {
      urlCol = row.findIndex((h) => h.trim() === 'URL');
      labelCol = row.findIndex((h) => h.trim() === 'label');
      if (urlCol < 0 || labelCol < 0) throw new Error('PhiUSIIL: URL or label column missing');
      continue;
    }
    const url = row[urlCol] ?? '';
    const lab = (row[labelCol] ?? '').trim();
    if (!url || (lab !== '0' && lab !== '1')) continue;
    // Inverted labels in this dataset: 1 = legitimate, 0 = phishing.
    out.push({ dataset: ds.name, domain: 'url', label: lab === '0' ? 1 : 0, text: url, split: splitOf(registrableDomain(url) ?? url) });
  }
  return dedupe(out);
}

/** Links inside legitimate e-mail: the ham folders of the SpamAssassin public corpus. */
function spamassassinHam(ds: Dataset): Sample[] {
  const out: Sample[] = [];
  for (const f of ds.files) {
    // tar reads the bzip2 archive from stdin and writes every message to stdout.
    const tar = spawnSync('tar', ['-xjOf', '-'], { input: readDecoded(f), maxBuffer: 1 << 28 });
    if (tar.status !== 0) throw new Error(`tar could not read ${f.name} (a tar with bzip2 support is needed): ${String(tar.stderr).slice(0, 200)}`);
    // Undo quoted-printable line folding and "=3D", then take http(s) links as written.
    const text = tar.stdout.toString('latin1').replace(/=\r?\n/g, '').replace(/=3D/gi, '=').replace(/&amp;/g, '&');
    for (const m of text.matchAll(/https?:\/\/[^\s"'<>()[\]{}\^`|]{4,2000}/gi)) {
      let url = m[0];
      let end = url.length;
      while (end > 0 && '.,;:!?*='.includes(url[end - 1] as string)) end--;
      url = url.slice(0, end);
      const domain = registrableDomain(url);
      if (domain) out.push({ dataset: ds.name, domain: 'url', label: 0, text: url, split: splitOf(domain) });
    }
  }
  return dedupe(out);
}

function tranco(ds: Dataset): Sample[] {
  const text = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8');
  const out: Sample[] = [];
  for (const line of text.split(/\r?\n/)) {
    const domain = line.split(',')[1]?.trim();
    if (domain) out.push({ dataset: ds.name, domain: 'url', label: 0, text: `https://${domain}/`, split: splitOf(domain) });
  }
  return out;
}

function uciSms(ds: Dataset): Sample[] {
  const zip = unzip(readDecoded(ds.files[0] as Dataset['files'][number]));
  const tsv = firstFile(zip, (n) => /SMSSpamCollection$/i.test(n), 'SMSSpamCollection').toString('utf8');
  const out: Sample[] = [];
  for (const line of tsv.split(/\r?\n/)) {
    const tab = line.indexOf('\t');
    if (tab < 0) continue;
    const lab = line.slice(0, tab).trim();
    const text = line.slice(tab + 1);
    out.push({ dataset: ds.name, domain: 'message', label: lab === 'spam' ? 1 : 0, text, split: splitOf(normal(text)), slice: lab });
  }
  return dedupe(out);
}

function mishraSoni(ds: Dataset): Sample[] {
  const zip = unzip(readDecoded(ds.files[0] as Dataset['files'][number]));
  const csv = firstFile(zip, (n) => n.toLowerCase().endsWith('.csv'), 'CSV').toString('utf8');
  const out: Sample[] = [];
  let textCol = -1;
  let labelCol = -1;
  for (const row of csvRows(csv)) {
    if (textCol < 0) {
      textCol = row.findIndex((h) => h.trim().toUpperCase() === 'TEXT');
      labelCol = row.findIndex((h) => h.trim().toUpperCase() === 'LABEL');
      if (textCol < 0 || labelCol < 0) throw new Error(`Mishra & Soni: columns missing (${row.join('|')})`);
      continue;
    }
    const lab = (row[labelCol] ?? '').trim().toLowerCase();
    const text = row[textCol] ?? '';
    if (!text || !['ham', 'spam', 'smishing'].includes(lab)) continue;
    out.push({ dataset: ds.name, domain: 'message', label: lab === 'ham' ? 0 : 1, text, split: splitOf(normal(text)), slice: lab });
  }
  return dedupe(out);
}

/** Languages SafetyCatch has rules or an interface for; every other language is reported together. */
const IMC25_LANGUAGES = new Set(['english', 'spanish', 'french', 'portuguese', 'indonesian', 'hindi', 'urdu', 'arabic', 'german', 'italian', 'dutch']);

/**
 * The IMC25 authors replaced every link and phone number by a placeholder. A real
 * message had a link or a number there, so a neutral one is put back: rules that ask
 * "is there a link?" or "is there a number to call?" work as on the real message, and
 * rules that judge the link itself (look-alike names, odd endings) still see nothing.
 */
const unmask = (text: string): string => text.replace(/<URL>/g, 'https://link.example/a').replace(/<PHONE_NUMBER>/g, '0000 000 0000');

function imc25(ds: Dataset): Sample[] {
  const csv = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8');
  const out: Sample[] = [];
  let textCol = -1;
  let langCol = -1;
  for (const row of csvRows(csv)) {
    if (textCol < 0) {
      textCol = row.findIndex((h) => h.trim() === 'text');
      langCol = row.findIndex((h) => h.trim() === 'language');
      if (textCol < 0 || langCol < 0) throw new Error(`IMC25: columns missing (${row.join('|')})`);
      continue;
    }
    const text = unmask(row[textCol] ?? '');
    if (!text.trim()) continue;
    const lang = (row[langCol] ?? '').trim().toLowerCase();
    out.push({ dataset: ds.name, domain: 'message', label: 1, text, split: splitOf(normal(text)), slice: IMC25_LANGUAGES.has(lang) ? lang : 'other languages' });
  }
  return dedupe(out);
}

function rahmiId(ds: Dataset): Sample[] {
  const csv = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8');
  const out: Sample[] = [];
  let header = true;
  for (const row of csvRows(csv)) {
    if (header) {
      header = false;
      if (row[0]?.trim().replace(/^﻿/, '').toLowerCase() !== 'teks' || row[1]?.trim().toLowerCase() !== 'label') throw new Error(`Rahmi & Wibisono: columns missing (${row.join('|')})`);
      continue;
    }
    const text = row[0] ?? '';
    const lab = (row[1] ?? '').trim();
    if (!text.trim() || !['0', '1', '2'].includes(lab)) continue;
    out.push({ dataset: ds.name, domain: 'message', label: lab === '1' ? 1 : 0, text, split: splitOf(normal(text)), slice: lab === '0' ? 'normal' : lab === '1' ? 'fraud' : 'promo' });
  }
  return dedupe(out);
}

function nl2bash(ds: Dataset): Sample[] {
  const text = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8');
  return dedupe(
    text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0)
      .map((cmd) => ({ dataset: ds.name, domain: 'command' as const, label: 0 as const, text: cmd, split: splitOf(cmd) })),
  );
}

/** "{{path/to/file}}" → "path/to/file"; "{{[-a|--all]}}" → "-a". */
const fillPlaceholders = (s: string): string =>
  s.replace(/\{\{(.*?)\}\}/g, (_m, inner: string) => {
    const alt = /^\[([^|\]]*)\|/.exec(inner);
    return alt ? (alt[1] ?? '') : inner;
  });

function tldr(ds: Dataset): Sample[] {
  const zip = unzip(readDecoded(ds.files[0] as Dataset['files'][number]));
  const out: Sample[] = [];
  for (const [name, data] of zip) {
    const m = /(?:^|\/)([a-z0-9]+)\/([^/]+)\.md$/i.exec(name);
    if (!m) continue;
    const platform = m[1] ?? 'other';
    const page = m[2] ?? name;
    for (const line of data.toString('utf8').split(/\r?\n/)) {
      const code = /^`(.+)`$/.exec(line.trim());
      if (code?.[1]) out.push({ dataset: ds.name, domain: 'command', label: 0, text: fillPlaceholders(code[1]), split: splitOf(page), slice: platform });
    }
  }
  return dedupe(out);
}

/** Unquote a YAML scalar written on one line. */
function yamlScalar(v: string): string {
  const t = v.trim();
  if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) return t.slice(1, -1).replace(/''/g, "'");
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    try {
      return JSON.parse(t) as string;
    } catch {
      return t.slice(1, -1);
    }
  }
  return t;
}

/**
 * Atomic tests from the Atomic Red Team index: executor name and command with the
 * default input arguments filled in. A small line-based reader for the fields
 * needed here, not a general YAML parser.
 */
function atomicRedTeam(ds: Dataset): Sample[] {
  const lines = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8').split(/\r?\n/);
  const out: Sample[] = [];
  const seenGuids = new Set<string>();
  let technique = '';
  let test: { guid: string; args: Map<string, string>; executor: string; command: string } | undefined;
  let section = '';
  let arg = '';
  const flush = (): void => {
    if (test && test.command && test.executor !== 'manual' && !seenGuids.has(test.guid)) {
      seenGuids.add(test.guid);
      let cmd = test.command;
      for (const [k, v] of test.args) cmd = cmd.split(`#{${k}}`).join(v);
      out.push({ dataset: ds.name, domain: 'command', label: 1, text: cmd.trim(), split: splitOf(technique), slice: test.executor });
    }
    test = undefined;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    const tech = /^ {2}(T\d{4}(?:\.\d{3})?):\s*$/.exec(line);
    if (tech) {
      flush();
      technique = tech[1] ?? '';
      continue;
    }
    if (/^ {4}- name:/.test(line)) {
      flush();
      test = { guid: `${technique}:${i}`, args: new Map(), executor: '', command: '' };
      section = '';
      continue;
    }
    if (!test) continue;
    const guid = /^ {6}auto_generated_guid:\s*(\S+)/.exec(line);
    if (guid) test.guid = guid[1] ?? test.guid;
    if (/^ {6}input_arguments:/.test(line)) section = 'args';
    else if (/^ {6}executor:/.test(line)) section = 'executor';
    else if (/^ {6}[a-z_]+:/.test(line)) section = '';
    if (section === 'args') {
      const a = /^ {8}([A-Za-z0-9_]+):\s*$/.exec(line);
      if (a) arg = a[1] ?? '';
      const d = /^ {10}default:\s*(.*)$/.exec(line);
      if (d && arg) test.args.set(arg, yamlScalar(d[1] ?? ''));
    } else if (section === 'executor') {
      const n = /^ {8}name:\s*(.+)$/.exec(line);
      if (n) test.executor = yamlScalar(n[1] ?? '');
      const c = /^ {8}command:\s*(.*)$/.exec(line);
      if (c) {
        const head = (c[1] ?? '').trim();
        if (head.startsWith('|') || head.startsWith('>')) {
          const body: string[] = [];
          while (i + 1 < lines.length && (/^ {10}/.test(lines[i + 1] as string) || (lines[i + 1] as string).trim() === '')) body.push((lines[++i] as string).slice(10));
          test.command = head.startsWith('>') ? body.join(' ') : body.join('\n');
        } else test.command = yamlScalar(head);
      }
    }
  }
  flush();
  return dedupe(out);
}

/** Text ClickFix pages put on the clipboard, from ClickGrab's per-site analyses. */
function clickgrab(ds: Dataset): Sample[] {
  const devKeys = new Set<string>();
  const dev: Sample[] = [];
  const test: Sample[] = [];
  const holdout: Sample[] = [];
  const strings = (v: unknown): string[] => {
    if (typeof v === 'string') return [v];
    if (Array.isArray(v)) return v.flatMap(strings);
    if (v && typeof v === 'object') return Object.values(v).flatMap(strings);
    return [];
  };
  for (const f of ds.files) {
    const report = JSON.parse(readDecoded(f).toString('utf8')) as Record<string, unknown>;
    const sites = (report['sites'] ?? report['Sites'] ?? []) as Array<Record<string, unknown>>;
    const date = f.date ?? '';
    const split: Split = date.startsWith('2025') ? 'dev' : date <= '2026-02-28' ? 'test' : 'holdout';
    for (const site of sites) {
      const candidates = [
        ...strings(site['ClipboardCommands']),
        ...strings(site['PowerShellCommands']),
        ...['HighRiskCommands', 'SuspiciousCommands'].flatMap((k) => (Array.isArray(site[k]) ? (site[k] as Array<Record<string, unknown>>).map((x) => String(x['Command'] ?? '')) : [])),
        ...(Array.isArray(site['PowerShellDownloads']) ? (site['PowerShellDownloads'] as Array<Record<string, unknown>>).map((x) => String(x['FullMatch'] ?? '')) : []),
      ];
      for (const cmd of candidates) {
        const text = cmd.trim();
        // ClickGrab extracts with patterns, so its fields also hold fragments. Keep whole
        // commands only, by structure (independent of SafetyCatch's rules): 20-4,000
        // characters, not truncated ("..."), no HTML tags, no JavaScript source, not a bare URL.
        if (text.length < 20 || text.length > 4000 || text.startsWith('...') || text.endsWith('...')) continue;
        if (/<\/?[a-z][^>]*>/i.test(text) || /\bfunction\s*\(|\bnavigator\.|\bdocument\.|=>|\b(?:var|const|let)\s+\w+\s*=/.test(text)) continue;
        if (/^https?:\/\/\S+$/i.test(text)) continue;
        const sample: Sample = { dataset: ds.name, domain: 'command', label: 1, text, split };
        if (split === 'dev') {
          devKeys.add(normal(text));
          dev.push(sample);
        } else (split === 'test' ? test : holdout).push(sample);
      }
    }
  }
  // Near-duplicates of payloads in an earlier split are not new evidence: drop them.
  const testNew = dedupe(test).filter((s) => !devKeys.has(normal(s.text)));
  const seen = new Set([...devKeys, ...testNew.map((s) => normal(s.text))]);
  return [...dedupe(dev), ...testNew, ...dedupe(holdout).filter((s) => !seen.has(normal(s.text)))];
}

/** Undo the usual defanging of threat reports ("example[.]com", "hxxps://"). */
const refang = (s: string): string => s.replace(/\[\.\]|\(\.\)/g, '.').replace(/\[:\]/g, ':').replace(/hxxp/gi, 'http');

/** A command with addresses, numbers and long ids blanked: the payloads of one campaign share it. */
export const templateKey = (t: string): string =>
  t
    .toLowerCase()
    .replace(/https?:\/\/[^\s'"|)]+/g, 'U')
    .replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s'"|)]*)?/g, 'U')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\S*/g, 'U')
    .replace(/[a-z0-9+/=_-]{16,}/g, 'X')
    .replace(/\d+/g, '0')
    .replace(/\s+/g, ' ');

/** Commands shown in clickfix.observer reports. */
function clickfixObserver(ds: Dataset): Sample[] {
  const out: Sample[] = [];
  for (const f of ds.files) {
    const reports = JSON.parse(readDecoded(f).toString('utf8')) as Array<Record<string, unknown>>;
    for (const r of reports) {
      const text = refang(String(r['Payload'] ?? '')).trim();
      if (text.length < 10 || text.length > 4000 || /^https?:\/\/\S+$/i.test(text)) continue;
      // Half of the templates may be read for tuning (dev); the other half stays unread (holdout).
      out.push({ dataset: ds.name, domain: 'command', label: 1, text, split: splitOf(templateKey(text)) === 'dev' ? 'dev' : 'holdout' });
    }
  }
  return dedupe(out);
}

function clickfixCatalog(ds: Dataset): Sample[] {
  const doc = JSON.parse(readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8')) as { entries: Array<Record<string, unknown>> };
  return dedupe(doc.entries.map((e) => ({ dataset: ds.name, domain: 'command' as const, label: 1 as const, text: refang(String(e['command'] ?? '')).trim(), split: 'holdout' as const, slice: String(e['executor'] ?? '') })).filter((x) => x.text.length >= 10));
}

/** MOZ-Smishing: Portuguese SMS from Mozambique, labelled Legitimate or Smishing. */
function mozSmishing(ds: Dataset): Sample[] {
  const csv = readDecoded(ds.files[0] as Dataset['files'][number]).toString('utf8');
  const out: Sample[] = [];
  let textCol = -1;
  let labelCol = -1;
  for (const row of csvRows(csv)) {
    if (textCol < 0) {
      textCol = row.findIndex((h) => h.trim().toLowerCase() === 'text');
      labelCol = row.findIndex((h) => h.trim().toLowerCase() === 'label');
      if (textCol < 0 || labelCol < 0) throw new Error(`MOZ-Smishing: columns missing (${row.join('|')})`);
      continue;
    }
    const text = row[textCol] ?? '';
    const lab = (row[labelCol] ?? '').trim().toLowerCase();
    if (!text.trim() || (lab !== 'legitimate' && lab !== 'smishing')) continue;
    out.push({ dataset: ds.name, domain: 'message', label: lab === 'smishing' ? 1 : 0, text, split: splitOf(normal(text)), slice: lab });
  }
  return dedupe(out);
}

/** MASSIVE test part: short everyday sentences, one gzipped JSON-lines file per language. All honest. */
function massiveShort(ds: Dataset): Sample[] {
  const out: Sample[] = [];
  for (const f of ds.files) {
    const lang = /^massive-([a-z]{2})\./.exec(f.name)?.[1];
    if (!lang) throw new Error(`MASSIVE: unexpected file name ${f.name}`);
    for (const line of gunzipSync(readDecoded(f)).toString('utf8').split('\n')) {
      if (!line.trim()) continue;
      const text = (JSON.parse(line) as { text?: unknown }).text;
      if (typeof text === 'string' && text.trim()) out.push({ dataset: ds.name, domain: 'message', label: 0, text, split: splitOf(normal(text)), slice: lang });
    }
  }
  return dedupe(out);
}

/** Hand-written honest service messages (bench/honest-service-sms.json). Used for tuning: dev only. */
export function honestServiceSms(): Sample[] {
  const doc = JSON.parse(readFileSync(new URL('./honest-service-sms.json', import.meta.url), 'utf8')) as { messages: Array<{ lang: string; text: string }> };
  return doc.messages.map((m) => ({ dataset: 'honest-service-sms', domain: 'message' as const, label: 0 as const, text: m.text, split: 'dev' as const, slice: m.lang }));
}

/** Hand-collected legitimate install commands (bench/legit-installers.json, -2.json, -3.json). */
export function legitInstallers(set: 1 | 2 | 3): Sample[] {
  const file = set === 1 ? './legit-installers.json' : `./legit-installers-${set}.json`;
  const doc = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as { commands: Array<{ command: string }> };
  // The first two sets were used for tuning (the second was held out until 0.1.5); the third is held out.
  return doc.commands.map((c) => ({ dataset: 'legit-installers', domain: 'command' as const, label: 0 as const, text: c.command, split: set === 3 ? ('holdout' as const) : ('dev' as const) }));
}

/** Phishing links from the OpenPhish community feed. */
function openphish(ds: Dataset): Sample[] {
  const out: Sample[] = [];
  for (const f of ds.files) {
    for (const line of readDecoded(f).toString('utf8').split(/\r?\n/)) {
      const url = line.trim();
      if (/^https?:[/][/]/i.test(url) && url.length <= 2000) out.push({ dataset: ds.name, domain: 'url', label: 1, text: url, split: 'holdout' });
    }
  }
  return dedupe(out);
}

/** Key for dropping payloads that already occur in another set. */
export const nearKey = (s: string): string => normal(s);

const LOADERS: Record<string, (ds: Dataset) => Sample[]> = {
  'spamassassin-ham': spamassassinHam,
  openphish,
  'clickfix-observer': clickfixObserver,
  'clickfix-catalog': clickfixCatalog,
  phiusiil,
  tranco,
  'uci-sms': uciSms,
  'mishra-soni': mishraSoni,
  'imc25-smishing': imc25,
  'rahmi-id-sms': rahmiId,
  'moz-smishing': mozSmishing,
  'massive-short': massiveShort,
  nl2bash,
  tldr,
  'atomic-red-team': atomicRedTeam,
  clickgrab,
};

/** Load every dataset in the manifest (or only `names`). */
export function loadSamples(names?: readonly string[]): Map<string, Sample[]> {
  const out = new Map<string, Sample[]>();
  for (const ds of readManifest().datasets) {
    if (names && !names.includes(ds.name)) continue;
    const loader = LOADERS[ds.name];
    if (!loader) throw new Error(`no loader for ${ds.name}`);
    out.set(ds.name, loader(ds));
  }
  return out;
}
