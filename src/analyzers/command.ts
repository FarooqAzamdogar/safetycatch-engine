// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { platformOf } from '../core/brand-match.ts';
import { hostInfo } from '../core/domain.ts';
import { decodeBase64Text, decodePowerShellEncoded } from '../core/encoding.ts';
import { levelRank } from '../core/levels.ts';
import { capInput, countInvisible, safeEvidence, stripInvisible, trimEndWhile } from '../core/text.ts';
import { extractUrls } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { COMMAND_RULES, HIDDEN_KEYWORDS, KNOWN_INSTALLERS } from '../rules/command.ts';
import type { Verdict } from '../types.ts';
import { analyzeUrlInternal } from './url.ts';

/** Maximum nesting when decoding payloads inside payloads. */
const MAX_DEPTH = 2;
const MAX_PAYLOADS = 5;

const ENCODED_FLAG_RE =
  /(?:^|[\s"'])[-/\u2013\u2014\u2015](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s{1,5}["']?([A-Za-z0-9+/]{4,}={0,2})/gi;
const FROM_B64_LITERAL_RE = /frombase64string\s*\(\s*["']([A-Za-z0-9+/]{16,}={0,2})["']/gi;
const SHELL_B64_RE =
  /\b(?:echo|printf)\s{1,5}(?:-[a-z]{1,3}\s{1,5})?["']?([A-Za-z0-9+/]{24,}={0,2})["']?\s*\|\s*base64\s{1,5}(?:-d|-D|--decode)|\bbase64\s{1,5}(?:-d|-D|--decode)\s{0,5}<<<\s{0,5}["']?([A-Za-z0-9+/]{24,}={0,2})/g;
// The look-behind makes the start of each run the only candidate (linear time); without it a
// long text of 119-character pieces was re-scanned from every position.
const BLOB_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{120,}={0,2}/g;
const PS_CONTEXT_RE = /\b(?:powershell|pwsh)\b/i;
const PADDING_RE = /\S([ \t\u00a0\u2000-\u200a\u202f\u205f\u3000]{40,})\S/;
const UNC_HOST_RE = /\\\\([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10})(?:@(?:ssl|\d{2,5}))?\\/gi;
const PRIVATE_SUFFIX_RE = /\.(?:local|lan|corp|internal|intranet|home|home\.arpa|localdomain|ad|domain)$/i;

const KEYWORD_RES: ReadonlyArray<readonly [string, RegExp]> = HIDDEN_KEYWORDS.map((k) => [
  k,
  new RegExp(`(?<![a-z0-9-])${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9-])`, 'i'),
]);

/** Tags whose presence means an "official installer" explanation is not enough. */
const DANGER_TAGS = ['lure', 'concealment', 'stealth', 'encoded', 'obfuscation', 'lolbin', 'defense-evasion', 'remote-access', 'destructive', 'credential-theft', 'in-memory'];
/** Tags explained away by an official installer URL. */
const INSTALLER_TAGS = ['download', 'execute', 'pipe-to-shell', 'powershell-flags', 'policy-bypass', 'tls-setup'];

/** Rules whose findings an install-script address explains (they carry an installer tag). */
const INSTALLER_RULE_IDS: ReadonlySet<string> = new Set([...COMMAND_RULES.filter((r) => r.tags?.some((t) => INSTALLER_TAGS.includes(t))).map((r) => r.id), 'url.executable-path']);
/** First host label that names an install or download service ("get.k0s.sh", "install.zerotier.com"). */
const INSTALL_HOST_LABEL_RE = /^(?:get|install|installer|setup|sh|sdk|dl|download|downloads|pkg|run|cli)[.-]/;
/** A file name that names an install script ("/install.sh", "/linux-installer.sh", "/get-cli", "/elan-init.sh"). */
const INSTALL_PATH_RE = /(?:^|[/_.-])(?:install|setup|bootstrap|kickstart|get|init|launch|download)/;
/** Things honest install one-liners do not do: send data, skip certificate checks, hide output, run in the background. */
const NOT_INSTALLER_RE = /\bcurl(?:\.exe)?\b[^|\n)]{0,300}\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure|-d|--data(?:-[a-z]+)?|-F|--form)(?=\s|$)|\bnohup\b|\bdisown\b|>\s{0,3}\/dev\/null|>\s{0,3}nul\b|[;&]\s{0,3}exit\b|\bcmd(?:\.exe)?\s{1,5}\/[ck]\b/;

/**
 * The host of a download-and-run command that has the shape of an honest
 * project installer, or undefined. Every address must be on one registrable
 * domain, plain (https or no scheme, no IP address, no long hex or UUID id, no
 * query) and at least one must name an install script. This is a shape, not a
 * reputation: an attacker can copy it, which is why the result stays medium.
 */
function unlistedInstallerHost(view: string, urls: readonly string[]): string | undefined {
  // Plain http is never an honest installer. Addresses written without a scheme come back from
  // extractUrls with one added, so the command text is checked, not the extracted address.
  if (urls.length === 0 || NOT_INSTALLER_RE.test(view) || /\bhttp:\/\//i.test(view)) return undefined;
  let domain: string | undefined;
  let host = '';
  let named = false;
  for (const raw of urls) {
    let parsed: URL;
    try {
      parsed = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      return undefined;
    }
    const info = hostInfo(parsed.hostname);
    if (info.isIp || !info.isIcann || !info.domain || parsed.search !== '' || parsed.port !== '') return undefined;
    if (domain !== undefined && info.domain !== domain) return undefined;
    domain = info.domain;
    // Shared hosting (GitHub raw files, cloud storage, tunnels, site builders): anyone can put a
    // script there, so the address says nothing about who published it.
    if (platformOf(parsed.hostname, parsed.pathname)) return undefined;
    const path = parsed.pathname.toLowerCase();
    if (path.split('/').some((seg) => /^[0-9a-f]{8,}$/.test(seg) && /\d/.test(seg) && /[a-f]/.test(seg)) || /[0-9a-f]{8}-[0-9a-f]{4}-/.test(path)) return undefined;
    // A host label counts only directly on the registrable domain ("get.k0s.sh"), so that
    // "get.docker.com.evil.example" does not.
    const label = parsed.hostname.slice(0, Math.max(0, parsed.hostname.length - info.domain.length - 1));
    // The install word must be in the file name, not in a folder ("/Get-System-Techniques/…/x.ps1").
    const file = path.split('/').filter((seg) => seg.length > 0).pop() ?? '';
    if ((INSTALL_HOST_LABEL_RE.test(`${label}.`) && !label.includes('.')) || INSTALL_PATH_RE.test(`/${file}`)) {
      named = true;
      host ||= parsed.hostname;
    }
  }
  return named ? host : undefined;
}

/** Undo common command obfuscation so that hidden words can be matched. */
export function deobfuscateCommand(text: string): { text: string; tricks: string[] } {
  const tricks: string[] = [];
  let t = stripInvisible(text);
  if (t.length !== text.length) tricks.push('invisible characters');
  const nfkc = t.normalize('NFKC');
  if (nfkc !== t) tricks.push('look-alike characters');
  t = nfkc.replace(/[\u2013\u2014\u2015]/g, '-');
  const steps: ReadonlyArray<readonly [RegExp, string, string]> = [
    [/(?<=[A-Za-z0-9])`(?=[A-Za-z0-9])/g, '', 'backticks'],
    [/(?<=[A-Za-z0-9])\^(?=[A-Za-z0-9])/g, '', 'carets'],
    [/(?<=[A-Za-z0-9])""(?=[A-Za-z0-9])/g, '', 'empty quotes'],
    [/(['"])\s{0,3}\+\s{0,3}\1/g, '', 'split strings'],
  ];
  for (const [re, rep, name] of steps) {
    const next = t.replace(re, rep);
    if (next !== t) {
      tricks.push(name);
      t = next;
    }
  }
  const charCodes = t.replace(/(?:\[char\]\s{0,3}(?:0x[0-9a-f]{1,4}|\d{1,5})\s{0,3}\+?\s{0,3}){2,}/gi, (run) => {
    const codes = run.match(/0x[0-9a-f]{1,4}|\d{1,5}/gi) ?? [];
    return codes.map((c) => String.fromCharCode(Number(c) & 0xffff)).join('');
  });
  const charArrays = charCodes.replace(/\[char\[\]\]\s{0,3}\(\s{0,3}((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s{0,3},\s{0,3}){1,500}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s{0,3}\)/gi, (_m, list: string) =>
    list
      .split(',')
      .map((c) => String.fromCharCode(Number(c.trim()) & 0xffff))
      .join(''),
  );
  if (charArrays !== t) {
    tricks.push('character codes');
    t = charArrays;
  }
  return { text: t, tricks };
}

const INSTALLER_URL_TAIL: ReadonlySet<number> = new Set([...')"\'`;,'].map((c) => c.charCodeAt(0)));

function normalizeForInstaller(url: string): string {
  return trimEndWhile(url.toLowerCase().replace(/^https?:\/\//, ''), (c) => INSTALLER_URL_TAIL.has(c));
}

function knownInstallerFor(url: string): string | undefined {
  const u = normalizeForInstaller(url);
  for (const inst of KNOWN_INSTALLERS) {
    for (const prefix of inst.prefixes) {
      const p = normalizeForInstaller(prefix);
      if (u === p || u.startsWith(p.endsWith('/') ? p : `${p}/`) || u.startsWith(`${p}?`) || u.startsWith(`${p}#`) || (p.endsWith('/') && u.startsWith(p))) {
        return inst.name;
      }
    }
  }
  return undefined;
}

/**
 * Analyse text that is about to be pasted into a terminal, the Windows Run box,
 * PowerShell, or File Explorer's address bar (ClickFix, FileFix and similar).
 * Encoded payloads (PowerShell -EncodedCommand, inline Base64) are decoded and
 * analysed too.
 */
export function analyzeCommand(text: string): Verdict {
  return guarded('command', () => analyzeCommandInternal(text, 0));
}

/** @internal Recursive implementation (depth counts decoded layers). */
export function analyzeCommandInternal(input: unknown, depth: number): Verdict {
  const b = new VerdictBuilder('command');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  if (text.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }

  const invisible = countInvisible(text);
  if (invisible > 0) b.add('cmd.hidden-chars', { params: { count: String(invisible) } });

  const pad = PADDING_RE.exec(text);
  if (pad && pad[1]) {
    const start = pad.index + 1;
    b.add('cmd.padding.spaces', { params: { count: String(pad[1].length) }, span: [start, start + pad[1].length], evidence: text.slice(Math.max(0, start - 30), start + pad[1].length + 60) });
  }

  // 1. Patterns on the raw text (exact spans), then on the de-obfuscated view.
  b.matchPatterns(COMMAND_RULES, text);
  const deob = deobfuscateCommand(text);
  if (deob.text !== text) {
    b.matchPatterns(COMMAND_RULES, deob.text, { spans: false, evidencePrefix: '(after removing disguises) ' });
    const rawLower = text.toLowerCase();
    for (const [kw, re] of KEYWORD_RES) {
      if (re.test(deob.text) && !re.test(rawLower)) {
        b.add('cmd.obfuscation.hidden-keyword', { params: { keyword: kw, trick: deob.tricks.join(', ') || 'character tricks' }, evidence: kw });
        break;
      }
    }
  }
  const view = deob.text;

  // 2. Encoded payloads: decode and analyse what is inside.
  const decoded: string[] = [];
  const seen = new Set<string>();
  const decodeAndMerge = (payload: string, source: string): void => {
    if (decoded.length >= MAX_PAYLOADS || seen.has(payload)) return;
    seen.add(payload);
    decoded.push(payload);
    if (depth >= MAX_DEPTH) return;
    const inner = analyzeCommandInternal(payload, depth + 1);
    b.merge(inner, { evidencePrefix: `decoded ${source}: ` });
  };

  ENCODED_FLAG_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let flagCount = 0;
  while ((m = ENCODED_FLAG_RE.exec(view)) !== null && flagCount++ < MAX_PAYLOADS) {
    const value = m[1] ?? '';
    const plain = decodePowerShellEncoded(value);
    if (plain !== undefined) {
      b.add('cmd.ps.encoded', { evidence: `decoded: ${plain.slice(0, 100)}` });
      decodeAndMerge(plain, '-EncodedCommand');
    } else if (PS_CONTEXT_RE.test(view)) {
      b.add('cmd.ps.encoded', { evidence: value.slice(0, 40) });
    }
  }
  ENCODED_FLAG_RE.lastIndex = 0;

  FROM_B64_LITERAL_RE.lastIndex = 0;
  while ((m = FROM_B64_LITERAL_RE.exec(view)) !== null && decoded.length < MAX_PAYLOADS) {
    const plain = decodeBase64Text(m[1] ?? '');
    if (plain !== undefined) decodeAndMerge(plain, 'Base64 text');
  }
  FROM_B64_LITERAL_RE.lastIndex = 0;

  SHELL_B64_RE.lastIndex = 0;
  while ((m = SHELL_B64_RE.exec(view)) !== null && decoded.length < MAX_PAYLOADS) {
    const plain = decodeBase64Text(m[1] ?? m[2] ?? '');
    if (plain !== undefined) decodeAndMerge(plain, 'Base64 text');
  }
  SHELL_B64_RE.lastIndex = 0;

  BLOB_RE.lastIndex = 0;
  while ((m = BLOB_RE.exec(view)) !== null && decoded.length < MAX_PAYLOADS) {
    const blob = m[0];
    if ([...seen].some((s) => s.length > 0 && blob.includes(s.slice(0, 16)))) continue;
    const plain = decodeBase64Text(blob);
    if (plain !== undefined && !decoded.includes(plain)) {
      b.add('cmd.encoded-blob', { evidence: `decoded: ${plain.slice(0, 100)}` });
      decodeAndMerge(plain, 'Base64 block');
    }
  }
  BLOB_RE.lastIndex = 0;

  // 3. Network shares on internet hosts (FileFix / WebDAV).
  UNC_HOST_RE.lastIndex = 0;
  while ((m = UNC_HOST_RE.exec(view)) !== null) {
    const host = (m[1] ?? '').toLowerCase();
    if (PRIVATE_SUFFIX_RE.test(host)) continue;
    const info = hostInfo(host);
    if (!info.isIp && info.isIcann && info.domain) {
      b.add('cmd.unc-remote', { params: { host }, evidence: m[0] });
      break;
    }
  }
  UNC_HOST_RE.lastIndex = 0;

  // 4. URLs: official installers, paste sites, and risky destinations.
  const urls = extractUrls(view, 10).map((u) => u.url);
  const installers = urls.map(knownInstallerFor);
  const allKnown = urls.length > 0 && installers.every((n) => n !== undefined);
  b.meta['urls'] = urls.map((u) => safeEvidence(u, 200));
  let urlChecks = 0;
  urls.forEach((u, i) => {
    if (installers[i]) return;
    let parsedHost = '';
    let parsedPath = '';
    try {
      const parsed = new URL(u);
      parsedHost = parsed.hostname;
      parsedPath = parsed.pathname;
    } catch {
      return;
    }
    const platform = platformOf(parsedHost, parsedPath);
    if (platform && (platform.kind === 'paste' || platform.kind === 'file-sharing')) {
      b.add('cmd.paste-site', { params: { platform: platform.name }, evidence: u });
    }
    if (urlChecks++ < 5 && depth === 0) {
      const v = analyzeUrlInternal(u, {}, 1);
      if (levelRank(v.level) >= levelRank('medium')) b.merge(v, { minSeverity: 'medium', extraTags: ['remote-payload'] });
    }
  });

  if (allKnown && !DANGER_TAGS.some((t) => b.hasTag(t)) && depth === 0) {
    const name = installers.find((n) => n !== undefined) ?? 'a known project';
    b.remove((_f, tags) => tags.some((t) => INSTALLER_TAGS.includes(t)));
    b.clearTag('download');
    b.clearTag('execute');
    b.add('cmd.known-installer', { params: { name }, evidence: urls[0] });
    b.meta['knownInstaller'] = name;
  } else if (depth === 0 && !DANGER_TAGS.some((t) => b.hasTag(t)) && b.findings.some((f) => !f.ruleId.startsWith('url.')) && b.findings.every((f) => INSTALLER_RULE_IDS.has(f.ruleId))) {
    // 0.1.14: an installer that is not on the list. Without this, every honest
    // `curl … | sh` from a project the list does not know was rated like an attack.
    const host = unlistedInstallerHost(view, urls);
    if (host !== undefined) {
      b.remove(() => true);
      b.clearTag('download');
      b.clearTag('execute');
      b.add('cmd.unlisted-installer', { params: { host }, evidence: urls[0] });
      b.meta['unlistedInstaller'] = host;
    }
  }

  if (decoded.length > 0) b.meta['decodedPayloads'] = decoded.length;
  b.applyCombos(COMMAND_RULES);

  // A link is not a command: if only the URL checks found something serious (for
  // example a copied look-alike link), report at most medium. analyzeUrl is the
  // right place to judge links.
  const trimmed = text.trim();
  if (urls.length === 1 && /^(?:https?:\/\/|www\.)\S+$/i.test(trimmed)) b.meta['bareLink'] = true;
  const findings = b.findings;
  const seriousUrl = findings.some((f) => f.ruleId.startsWith('url.') && levelRank(f.severity) >= levelRank('high'));
  const seriousCmd = findings.some((f) => !f.ruleId.startsWith('url.') && levelRank(f.severity) >= levelRank('high'));
  if (seriousUrl && !seriousCmd) b.capLevel('medium');
  return b.build();
}
