// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// English advice strings (the source language). Keep them short, concrete and
// at roughly a 12-year-old's reading level. Translations live in ./locales.

import type { AnalyzerName, RiskLevel } from '../types.ts';

export const ADVICE_EN: Readonly<Record<string, string>> = {
  'advice.safe': 'No warning signs found. That is not a guarantee, so stay alert.',
  'advice.incomplete': 'We could not finish checking this. Treat it with care until you know more.',
  'advice.cmd.dont-run': 'Do not paste or run this command.',
  'advice.cmd.no-human-check': 'Real websites never ask you to press keys or run commands to prove you are human.',
  'advice.cmd.if-ran': 'If you already ran it: disconnect from the internet, run a security scan, and change your passwords from another device.',
  'advice.cmd.verify-source': 'Only run commands you understand, from a source you trust.',
  'advice.cmd.installer': "Installer commands are normal for developer tools. Run it only if you copied it from the project's official website yourself.",
  'advice.page.close': 'Close this page. Do not follow its keyboard steps.',
  'advice.page.no-call': 'Do not call the number and do not let anyone connect to your computer. Real warnings from Windows, Apple or your antivirus never show a phone number.',
  'advice.page.close-tab': 'Close the tab. If it will not close, hold the Esc key, or close the whole browser, and do not restore the pages when it reopens.',
  'advice.auth.device-code': 'Only enter a code that your own TV, console or app is showing you right now.',
  'advice.auth.not-sent': 'If someone sent you this link or code, stop. Continuing would let them into your account.',
  'advice.auth.consent-review': 'Only give access to apps you know and trust. Check the app name and what it asks for.',
  'advice.auth.revoke': "If you already approved it, remove the app in your account's security settings and change your password.",
  'advice.url.dont-sign-in': 'Do not enter passwords, codes or card details on this page.',
  'advice.url.type-address': 'To reach the real site, type its address yourself or use a saved bookmark.',
  'advice.url.ugc': 'Anyone can publish on this platform. Judge the page by what it asks you to do, not by the website name.',
  'advice.url.dont-open': 'Do not open this link.',
  'advice.url.caution': 'Be careful with this link. If you were not expecting it, check with the sender another way.',
  'advice.qr.device-link': 'Never scan a "link device" or "log in" code that someone else sent you. It gives them access to your account.',
  'advice.qr.payment': 'This code sends money from you. You never need to scan a code or enter a PIN to receive money.',
  'advice.qr.crypto': 'Crypto payments cannot be reversed. Check the address and amount with the person through another channel.',
  'advice.qr.wallet-connect': 'Do not connect or approve anything in your wallet unless you opened the site yourself and trust it.',
  'advice.qr.app': 'Install apps only from the official app store.',
  'advice.qr.otp': 'Only scan 2-step verification codes on a site where you are turning it on yourself, and never share them.',
  'advice.qr.dont-open': 'Do not open or act on this code.',
  'advice.qr.caution': 'Be careful with this code. If you did not expect it, check with whoever gave it to you another way.',
  'advice.secrets.none': 'No passwords, keys or personal numbers found.',
  'advice.secrets.remove': 'Remove these details before you send or paste this text.',
  'advice.secrets.rotate': 'If a key or password was already shared, revoke it and create a new one.',
  'advice.download.dont-open': 'Do not open this file.',
  'advice.download.official': "Download software only from the maker's official website or app store.",
  'advice.download.ads': 'Ads in search results can lead to fake download sites. Scroll past the ads to the official site.',
  'advice.msg.dont-click': 'Do not click links or reply. Contact the company through its app or a phone number you already know.',
  'advice.msg.never-share-codes': 'Never share one-time codes. No real company or friend needs them.',
  'advice.msg.call-back': 'If a relative asks for money from a new number, call their old number first or ask something only they would know.',
  'advice.msg.no-gift-cards': 'No real company or government asks to be paid in gift cards or crypto.',
  'advice.msg.long-con': 'Do not send more money. Try to take out everything you put in; if you are asked to pay first, it is a scam. Show the chat to someone you trust.',
  'advice.msg.caution': 'If a message feels rushed or unusual, stop and check another way before you act.',
};

/** English names for the risk levels. */
export const LEVEL_LABELS_EN: Readonly<Record<RiskLevel, string>> = {
  safe: 'No warning signs',
  low: 'Low risk',
  medium: 'Medium risk',
  high: 'High risk',
  critical: 'Critical risk',
};

/** Advice shown for each analyzer and level when the findings carry no advice of their own. */
export const DEFAULT_ADVICE: Readonly<Record<AnalyzerName, Partial<Readonly<Record<RiskLevel, readonly string[]>>>>> = {
  command: {
    safe: ['advice.safe'],
    low: ['advice.cmd.verify-source'],
    medium: ['advice.cmd.verify-source'],
    high: ['advice.cmd.dont-run', 'advice.cmd.if-ran'],
    critical: ['advice.cmd.dont-run', 'advice.cmd.no-human-check', 'advice.cmd.if-ran'],
  },
  page: {
    safe: ['advice.safe'],
    medium: ['advice.cmd.verify-source'],
    high: ['advice.page.close', 'advice.cmd.no-human-check'],
    critical: ['advice.page.close', 'advice.cmd.dont-run', 'advice.cmd.if-ran'],
  },
  url: {
    safe: ['advice.safe'],
    low: ['advice.url.caution'],
    medium: ['advice.url.caution', 'advice.url.type-address'],
    high: ['advice.url.dont-sign-in', 'advice.url.type-address'],
    critical: ['advice.url.dont-open', 'advice.url.dont-sign-in'],
  },
  auth: {
    safe: ['advice.safe'],
    low: ['advice.auth.consent-review'],
    medium: ['advice.auth.not-sent'],
    high: ['advice.auth.not-sent', 'advice.auth.revoke'],
    critical: ['advice.auth.not-sent', 'advice.auth.revoke'],
  },
  qr: {
    safe: ['advice.safe'],
    medium: ['advice.qr.caution'],
    high: ['advice.qr.dont-open'],
    critical: ['advice.qr.dont-open'],
  },
  secrets: {
    safe: ['advice.secrets.none'],
    low: ['advice.secrets.remove'],
    medium: ['advice.secrets.remove'],
    high: ['advice.secrets.remove', 'advice.secrets.rotate'],
    critical: ['advice.secrets.remove', 'advice.secrets.rotate'],
  },
  download: {
    safe: ['advice.safe'],
    medium: ['advice.download.official'],
    high: ['advice.download.dont-open', 'advice.download.official'],
    critical: ['advice.download.dont-open', 'advice.download.official'],
  },
  message: {
    safe: ['advice.safe'],
    low: ['advice.msg.caution'],
    medium: ['advice.msg.caution', 'advice.msg.dont-click'],
    high: ['advice.msg.dont-click'],
    critical: ['advice.msg.dont-click'],
  },
};
