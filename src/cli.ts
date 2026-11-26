#!/usr/bin/env node
// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `safetycatch` command-line interface (Node.js only). Never sends data anywhere.

import { parseArgs } from 'node:util';
import {
  analyzeAuthFlow,
  analyzeCommand,
  analyzeDownload,
  analyzeMessage,
  analyzePageText,
  analyzeQrPayload,
  analyzeUrl,
  ENGINE_VERSION,
  levelLabel,
  localize,
  type MessageChannel,
  type RiskLevel,
  scanSecrets,
  type Verdict,
} from './index.ts';

const USAGE = `safetycatch ${ENGINE_VERSION} - check a link, command, page, sign-in flow, QR code, paste, download or message.

Usage:
  safetycatch <check> [input] [options]
  echo "<input>" | safetycatch <check> [options]

Checks:
  url        a link                       (--title, --page-text, --password-field, --referrer)
  cmd        text about to be pasted into a terminal or the Run box
  page       visible page text            (--page-url)
  auth       a sign-in / consent URL      (--referrer)
  qr         a decoded QR code payload
  secrets    text to scan for passwords, keys and personal data (prints redacted text)
  download   a file name                  (--url required, --referrer, --page-url)
  message    an SMS, chat or email text   (--sender, --channel sms|whatsapp|telegram|email|social|other)

Options:
  --json             print the verdict as JSON
  --locale <tag>     language for messages: en es fr pt ar hi ur id (default en)
  -h, --help         show this help
  -v, --version      show the engine version

Input is the remaining arguments, or standard input when omitted or "-".
Exit codes: 0 safe/low, 1 medium, 2 high/critical, 64 usage error, 70 internal error.
`;

const EXIT: Readonly<Record<RiskLevel, number>> = { safe: 0, low: 0, medium: 1, high: 2, critical: 2 };
const CHANNELS: readonly string[] = ['sms', 'whatsapp', 'telegram', 'email', 'social', 'other'];
const MAX_STDIN = 1024 * 1024;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += buf.length;
    chunks.push(buf);
    if (size > MAX_STDIN) break;
  }
  return Buffer.concat(chunks).toString('utf8');
}

function usage(message: string): never {
  process.stderr.write(`safetycatch: ${message}\n\n${USAGE}`);
  process.exit(64);
}

function render(v: Verdict & { redacted?: string }, locale: string): string {
  const lines: string[] = [];
  lines.push(`${levelLabel(v.level, locale).toUpperCase()} (score ${v.score}) - ${v.analyzer}${v.truncated ? ' [input truncated]' : ''}`);
  if (v.meta?.['incomplete'] === true) lines.push('  Could not finish checking: treat the result as incomplete.');
  for (const f of v.findings) {
    lines.push(`  [${f.severity}] ${f.title}  (${f.ruleId})`);
    lines.push(`      ${f.detail}`);
    if (f.evidence) lines.push(`      evidence: ${f.evidence}`);
  }
  if (v.advice.length > 0) {
    lines.push('What to do:');
    for (const a of v.advice) lines.push(`  - ${a}`);
  }
  if (typeof v.redacted === 'string') {
    lines.push('Redacted text:');
    lines.push(v.redacted);
  }
  return lines.join('\n');
}

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        json: { type: 'boolean' },
        locale: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
        referrer: { type: 'string' },
        title: { type: 'string' },
        'page-text': { type: 'string' },
        'password-field': { type: 'boolean' },
        'page-url': { type: 'string' },
        url: { type: 'string' },
        sender: { type: 'string' },
        channel: { type: 'string' },
      },
    });
  } catch (e) {
    usage(e instanceof Error ? e.message : 'invalid arguments');
  }
  const { values, positionals } = parsed;
  if (values.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (values.version) {
    process.stdout.write(`${ENGINE_VERSION}\n`);
    return 0;
  }
  const [check, ...rest] = positionals;
  if (!check) usage('missing check name');
  let input = rest.join(' ');
  if (rest.length === 0 || (rest.length === 1 && rest[0] === '-')) input = (await readStdin()).replace(/\r?\n$/, '');
  const locale = values.locale ?? 'en';

  let verdict: Verdict & { redacted?: string };
  switch (check) {
    case 'url':
      verdict = analyzeUrl(input.trim(), {
        pageTitle: values.title,
        pageText: values['page-text'],
        hasPasswordField: values['password-field'] === true,
        referrer: values.referrer,
      });
      break;
    case 'cmd':
    case 'command':
      verdict = analyzeCommand(input);
      break;
    case 'page':
      verdict = analyzePageText(input, { url: values['page-url'] });
      break;
    case 'auth':
      verdict = analyzeAuthFlow(input.trim(), { referrer: values.referrer });
      break;
    case 'qr':
      verdict = analyzeQrPayload(input);
      break;
    case 'secrets':
      verdict = scanSecrets(input);
      break;
    case 'download':
      if (!values.url) usage('download needs --url <where the file comes from>');
      verdict = analyzeDownload(input.trim(), { url: values.url, referrer: values.referrer, pageUrl: values['page-url'] });
      break;
    case 'message':
    case 'msg': {
      const channel = values.channel;
      if (channel !== undefined && !CHANNELS.includes(channel)) usage(`unknown channel "${channel}"`);
      verdict = analyzeMessage(input, { sender: values.sender, channel: channel as MessageChannel | undefined });
      break;
    }
    default:
      usage(`unknown check "${check}"`);
  }
  const out = locale === 'en' ? verdict : { ...localize(verdict, locale), ...(verdict.redacted !== undefined ? { redacted: verdict.redacted } : {}) };
  process.stdout.write(values.json ? `${JSON.stringify(out, null, 2)}\n` : `${render(out, locale)}\n`);
  return EXIT[out.level] ?? 2;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`safetycatch: internal error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 70;
  },
);
