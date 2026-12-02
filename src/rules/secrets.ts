// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Secret and personal-data patterns for the paste guard (DLP). Each rule has a
// `kind` used in the `[REDACTED:<kind>]` marker and an optional validator
// (Luhn, mod-97, Verhoeff, JWT header) that removes look-alike numbers.

import type { RuleDef } from './types.ts';

/** Extra fields for secret rules. */
export interface SecretRule extends RuleDef {
  /** Short type name used in `[REDACTED:<kind>]`. */
  readonly kind: string;
  /** Name of a validator in the secrets analyzer. */
  readonly validate?: 'luhn' | 'iban' | 'jwt' | 'aadhaar' | 'ssn' | 'placeholder' | 'seed-phrase' | 'phone' | 'opaque' | 'connection';
  /** Capture group holding the secret value (default: whole match). */
  readonly group?: number;
  /** Alternative capture groups; the first one that matched holds the value (quotes stay outside it). */
  readonly groups?: readonly number[];
}

const s = (r: Omit<SecretRule, 'analyzer'>): SecretRule => ({ analyzer: 'secrets', ...r });

export const SECRET_RULES: readonly SecretRule[] = [
  s({ id: 'secret.private-key', kind: 'private-key', severity: 'critical', weight: 95, title: 'Private key', detail: 'The text contains a private key block. Anyone with it can impersonate the key\'s owner.', patterns: [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,12000}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/], tags: ['credential'] }),
  s({ id: 'secret.aws-access-key', kind: 'aws-access-key', severity: 'high', weight: 70, title: 'AWS access key ID', detail: 'The text contains an Amazon Web Services access key ID. With its secret key it gives access to cloud resources.', patterns: [/\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/], tags: ['credential'] }),
  s({ id: 'secret.aws-secret-key', kind: 'aws-secret-key', severity: 'critical', weight: 90, title: 'AWS secret access key', detail: 'The text contains an AWS secret access key, which grants access to an Amazon Web Services account.', patterns: [/\baws_?secret_?access_?key\b["']?\s{0,3}[:=]\s{0,3}["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/i], group: 1, tags: ['credential'] }),
  s({ id: 'secret.github-token', kind: 'github-token', severity: 'critical', weight: 90, title: 'GitHub token', detail: 'The text contains a GitHub access token, which can read or change code and settings.', patterns: [/\bgh[pousr]_[A-Za-z0-9]{36,255}\b/, /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/], tags: ['credential'] }),
  s({ id: 'secret.gitlab-token', kind: 'gitlab-token', severity: 'critical', weight: 90, title: 'GitLab token', detail: 'The text contains a GitLab access token.', patterns: [/\b(?:glpat|gldt|glrt|glptt|glcbt|gloas)-[A-Za-z0-9_-]{20,80}\b/], tags: ['credential'] }),
  s({ id: 'secret.anthropic-key', kind: 'anthropic-key', severity: 'critical', weight: 90, title: 'Anthropic API key', detail: 'The text contains an Anthropic (Claude) API key. Others could run up charges or read data with it.', patterns: [/\bsk-ant-[A-Za-z0-9_-]{20,200}/], tags: ['credential'] }),
  s({ id: 'secret.openai-key', kind: 'openai-key', severity: 'critical', weight: 90, title: 'OpenAI-style API key', detail: 'The text contains an API key in the OpenAI "sk-" format. Others could use it at your expense.', patterns: [/\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,200}/], tags: ['credential'] }),
  s({ id: 'secret.google-api-key', kind: 'google-api-key', severity: 'high', weight: 70, title: 'Google API key', detail: 'The text contains a Google API key.', patterns: [/\bAIza[0-9A-Za-z_-]{35}\b/], tags: ['credential'] }),
  s({ id: 'secret.google-oauth', kind: 'google-oauth', severity: 'high', weight: 70, title: 'Google OAuth secret or token', detail: 'The text contains a Google OAuth client secret or access token.', patterns: [/\bGOCSPX-[A-Za-z0-9_-]{28}\b/, /\bya29\.[0-9A-Za-z_-]{20,}/], tags: ['credential'] }),
  s({ id: 'secret.stripe-live', kind: 'stripe-key', severity: 'critical', weight: 90, title: 'Stripe live secret key', detail: 'The text contains a live Stripe secret key, which can move real money.', patterns: [/\b(?:sk|rk)_live_[0-9a-zA-Z]{20,99}\b/, /\bwhsec_[0-9a-zA-Z]{24,64}\b/], tags: ['credential'] }),
  s({ id: 'secret.stripe-test', kind: 'stripe-test-key', severity: 'low', weight: 15, title: 'Stripe test key', detail: 'The text contains a Stripe test-mode secret key. It cannot move real money but should still stay private.', patterns: [/\bsk_test_[0-9a-zA-Z]{20,99}\b/], tags: ['credential'] }),
  s({ id: 'secret.slack-token', kind: 'slack-token', severity: 'high', weight: 75, title: 'Slack token or webhook', detail: 'The text contains a Slack token or incoming-webhook address, which can read or post messages.', patterns: [/\bxox[abposr]-[0-9A-Za-z-]{10,250}/, /\bxapp-\d-[A-Z0-9]{8,}-\d{6,}-[a-f0-9]{32,}/i, /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}/], tags: ['credential'] }),
  s({ id: 'secret.sendgrid-key', kind: 'sendgrid-key', severity: 'high', weight: 75, title: 'SendGrid API key', detail: 'The text contains a SendGrid key, which can send email in your name.', patterns: [/\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/], tags: ['credential'] }),
  s({ id: 'secret.npm-token', kind: 'npm-token', severity: 'critical', weight: 90, title: 'npm access token', detail: 'The text contains an npm token. With it someone could publish malicious versions of your packages.', patterns: [/\bnpm_[A-Za-z0-9]{36}\b/], tags: ['credential'] }),
  s({ id: 'secret.pypi-token', kind: 'pypi-token', severity: 'critical', weight: 90, title: 'PyPI API token', detail: 'The text contains a PyPI upload token. With it someone could publish malicious versions of your packages.', patterns: [/\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/], tags: ['credential'] }),
  s({ id: 'secret.huggingface-token', kind: 'huggingface-token', severity: 'high', weight: 70, title: 'Hugging Face token', detail: 'The text contains a Hugging Face access token.', patterns: [/\bhf_[A-Za-z0-9]{30,40}\b/], tags: ['credential'] }),
  s({ id: 'secret.discord-bot-token', kind: 'discord-token', severity: 'high', weight: 70, title: 'Discord bot token', detail: 'The text contains a Discord bot token, which gives full control of the bot.', patterns: [/\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b/], tags: ['credential'] }),
  s({ id: 'secret.telegram-bot-token', kind: 'telegram-token', severity: 'high', weight: 70, title: 'Telegram bot token', detail: 'The text contains a Telegram bot token, which gives full control of the bot.', patterns: [/\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/], tags: ['credential'] }),
  s({ id: 'secret.azure-storage-key', kind: 'azure-storage-key', severity: 'critical', weight: 90, title: 'Azure storage account key', detail: 'The text contains an Azure storage connection string with its account key.', patterns: [/\bAccountKey=[A-Za-z0-9+/]{80,100}={0,2}/], tags: ['credential'] }),
  s({ id: 'secret.connection-string', kind: 'connection-string', severity: 'high', weight: 70, title: 'Database or service password in a connection string', detail: 'The text contains a connection address with a username and password in it.', patterns: [/\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver|ftp|sftp|smtp|ldap)s?:\/\/[^\s:/@]{1,128}:[^\s@/]{3,256}@[^\s/]{2,256}/i, /\bhttps?:\/\/[^\s:/@]{1,128}:[^\s@/]{3,256}@[a-z0-9.-]{2,253}/i], validate: 'connection', tags: ['credential'] }),
  s({ id: 'secret.jwt', kind: 'jwt', severity: 'medium', weight: 40, title: 'Sign-in token (JWT)', detail: 'The text contains a JSON Web Token. Many are session tokens that let someone act as you until they expire.', patterns: [/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}/], validate: 'jwt', tags: ['credential'] }),
  s({ id: 'secret.password-assignment', kind: 'password', severity: 'high', weight: 60, title: 'Password or secret in the text', detail: 'The text contains something written like a password or secret value ("{name}=...").', patterns: [/\b((?:db_|admin_|root_|user_)?(?:password|passwd|pwd|pass|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key))\b["']?\s{0,3}[:=]\s{0,3}(?:"([^"\n]{4,200})"|'([^'\n]{4,200})'|([^\s"',;]{4,200}))/i], validate: 'placeholder', groups: [2, 3, 4], tags: ['credential'] }),
  s({ id: 'secret.bearer-token', kind: 'bearer-token', severity: 'high', weight: 65, title: 'Sign-in token in an Authorization header', detail: 'The text contains an Authorization header value (a bearer, token or basic credential). Anyone who has it can act as you until it expires.', patterns: [/\b(?:proxy-)?authorization\b["']?\s{0,3}[:=]\s{0,3}["']?(?:bearer|token|basic)\s{1,3}([A-Za-z0-9\-._~+/]{12,4096}={0,2})/i, /\bbearer\s{1,3}([A-Za-z0-9\-._~+/]{20,4096}={0,2})/i], validate: 'opaque', group: 1, tags: ['credential'] }),
  s({ id: 'secret.seed-phrase', kind: 'seed-phrase', severity: 'critical', weight: 90, title: 'Crypto wallet recovery phrase', detail: 'The text looks like a wallet recovery (seed) phrase. Anyone who sees it can take everything in the wallet. No support team ever needs it.', patterns: [/\b(?:seed|recovery|mnemonic|secret)\s{1,3}(?:phrase|words?)\b/i], validate: 'seed-phrase', tags: ['credential'] }),
  s({ id: 'secret.credit-card', kind: 'card-number', severity: 'high', weight: 65, title: 'Payment card number', detail: 'The text contains a valid-looking payment card number.', patterns: [/\b(?:\d[ -]?){12,18}\d\b/], validate: 'luhn', tags: ['financial'] }),
  s({ id: 'secret.iban', kind: 'iban', severity: 'medium', weight: 40, title: 'Bank account number (IBAN)', detail: 'The text contains a valid IBAN bank account number.', patterns: [/\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/], validate: 'iban', tags: ['financial'] }),
  s({ id: 'secret.us-ssn', kind: 'ssn', severity: 'medium', weight: 45, title: 'US Social Security number', detail: 'The text contains what looks like a US Social Security number.', patterns: [/\b\d{3}-\d{2}-\d{4}\b/], validate: 'ssn', tags: ['identity'] }),
  s({ id: 'secret.aadhaar', kind: 'aadhaar', severity: 'medium', weight: 45, title: 'Aadhaar number', detail: 'The text contains a valid-looking Indian Aadhaar number.', patterns: [/\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b/], validate: 'aadhaar', tags: ['identity'] }),
  s({ id: 'secret.pk-cnic', kind: 'cnic', severity: 'medium', weight: 40, title: 'Pakistani CNIC number', detail: 'The text contains what looks like a Pakistani national identity card number.', patterns: [/\b\d{5}-\d{7}-\d\b/], tags: ['identity'] }),
  s({ id: 'secret.email', kind: 'email', severity: 'low', weight: 10, title: 'Email address', detail: 'The text contains an email address.', patterns: [/\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b/], tags: ['personal'] }),
  s({ id: 'secret.phone', kind: 'phone', severity: 'low', weight: 10, title: 'Phone number', detail: 'The text contains a phone number.', patterns: [/(?<![\w+])\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,4}[ .-]?\d{3,4}[ .-]?\d{2,4}\b/, /(?<![\w(])\(\d{3}\)\s?\d{3}-\d{4}\b/], validate: 'phone', tags: ['personal'] }),
];

/** Values that are obviously placeholders, not real secrets. */
export const PLACEHOLDER_RE: RegExp =
  /^(?:["']?)(?:\*+|x{3,}|\.{3,}|<[^>]*>|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|\{\{[^}]*\}\}|your[_-]?\w*|changeme|change[_-]?me|example\w*|placeholder|dummy|test|password|secret|null|none|undefined|true|false|process\.env\.\w+|os\.environ.*|env\(.*|getenv\(.*|redacted|\[redacted[^\]]*\]|todo|fixme|\w+_here)(?:["']?)$/i;
