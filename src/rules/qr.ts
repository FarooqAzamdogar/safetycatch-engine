// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// QR payload rules. The QR analyzer classifies the decoded text (web link,
// Wi-Fi, payment, wallet, device-linking code...) and emits these by id.
// URL payloads are also passed through the URL and auth analyzers.

import type { RuleDef } from './types.ts';

const qr = (r: Omit<RuleDef, 'analyzer'>): RuleDef => ({ analyzer: 'qr', ...r });

export const QR_RULES: readonly RuleDef[] = [
  qr({ id: 'qr.device-link', severity: 'critical', weight: 95, title: 'Links someone else\'s device to your {app} account', detail: 'This is a {app} "link a device" or "log in with QR" code. Scanning it signs another computer or phone into your account, so whoever made the code can read your messages or take over the account.', tags: ['device-link'], advice: ['advice.qr.device-link'], refs: ['https://www.ic3.gov/PSA/2026/PSA260320'] }),
  qr({ id: 'qr.authenticator-enrol', severity: 'high', weight: 60, title: 'Adds an account to your authenticator app', detail: 'This code registers your phone as the 2-step verification device for a work or school account (Microsoft Authenticator). Only scan it while you are setting this up yourself on the official site.', tags: ['mfa'], advice: ['advice.qr.otp'] }),
  qr({ id: 'qr.otp-enrolment', severity: 'medium', weight: 35, title: '2-step verification setup code', detail: 'This code adds a one-time-code generator for {accountText} to your authenticator app. Whoever created the code knows its secret and can generate the same codes.', tags: ['mfa'], advice: ['advice.qr.otp'] }),
  qr({ id: 'qr.otp-export', severity: 'high', weight: 70, title: 'Contains your 2-step verification secrets', detail: 'This is an authenticator export code. Anyone who scans it can create your 2-step codes. Never send a photo of it to anyone.', tags: ['mfa'], advice: ['advice.qr.otp'] }),
  qr({ id: 'qr.wifi', severity: 'low', weight: 15, title: 'Joins Wi-Fi network "{ssid}"', detail: 'This code connects your device to the Wi-Fi network "{ssid}" ({securityText}). Whoever runs a network can see unencrypted traffic, so avoid signing in to anything important on networks you do not trust.', tags: ['wifi'] }),
  qr({ id: 'qr.wifi-open', severity: 'low', weight: 20, title: 'Joins an open or weakly protected Wi-Fi network', detail: 'The network "{ssid}" uses {securityText}, which anyone nearby can listen to or imitate.', tags: ['wifi'] }),
  qr({ id: 'qr.wifi-enterprise', severity: 'medium', weight: 35, title: 'Joins a network that asks for your work sign-in', detail: 'This Wi-Fi code uses enterprise sign-in. A fake access point with this name could collect your work username and password.', tags: ['wifi'] }),
  qr({ id: 'qr.upi-pay', severity: 'low', weight: 20, title: 'UPI payment to {payee}', detail: 'This code sends money from your account to {payee}{amountText}. You never need to scan a code or enter your UPI PIN to receive money.', tags: ['payment'], advice: ['advice.qr.payment'] }),
  qr({ id: 'qr.upi-receive-lure', severity: 'high', weight: 70, title: 'Says you will receive money, but it makes you pay', detail: 'The payment note says "{note}", but scanning a UPI code always sends money from you. This is a common refund, prize or cashback scam.', tags: ['payment', 'lure'], advice: ['advice.qr.payment'] }),
  qr({ id: 'qr.upi-mandate', severity: 'high', weight: 60, title: 'Sets up automatic repeating payments', detail: 'This UPI code creates a mandate that lets {payee} take money from your account again later.', tags: ['payment'], advice: ['advice.qr.payment'] }),
  qr({ id: 'qr.emv-payment', severity: 'low', weight: 15, title: 'Shop payment code: {merchantText}', detail: 'This is a standard merchant payment code for {merchantText}{cityText}{amountText}. Paying sends money from you; check that the name matches the shop or person.', tags: ['payment'], advice: ['advice.qr.payment'] }),
  qr({ id: 'qr.emv-bad-checksum', severity: 'medium', weight: 40, title: 'Payment code is damaged or altered', detail: 'The payment code\'s built-in checksum is wrong. It may be damaged, or someone may have changed the payee. Ask the merchant to show it again.', tags: ['payment'] }),
  qr({ id: 'qr.crypto-payment', severity: 'medium', weight: 35, title: 'Crypto payment request', detail: 'This code asks your wallet to send {coin}{amountText} to {address}. Crypto payments cannot be reversed.', tags: ['crypto'], advice: ['advice.qr.crypto'] }),
  qr({ id: 'qr.crypto-approval', severity: 'critical', weight: 90, title: 'Gives someone permission to take your tokens', detail: 'This wallet request calls "{method}". Approving it lets another address move your tokens later, which is how wallet drainers empty accounts.', tags: ['crypto'], advice: ['advice.qr.wallet-connect'] }),
  qr({ id: 'qr.crypto-transaction-request', severity: 'high', weight: 60, title: 'Wallet will sign whatever a website sends', detail: 'This Solana Pay code makes your wallet ask {hostText} what to sign. The website can request any transaction, including one that drains your wallet.', tags: ['crypto'], advice: ['advice.qr.wallet-connect'] }),
  qr({ id: 'qr.walletconnect', severity: 'high', weight: 65, title: 'Connects your crypto wallet to a website', detail: 'This WalletConnect code links your wallet to a site. Drainer sites use it to request approvals that empty wallets.', tags: ['crypto'], advice: ['advice.qr.wallet-connect'] }),
  qr({ id: 'qr.wallet-dapp', severity: 'medium', weight: 35, title: 'Opens a website inside your crypto wallet', detail: 'This link opens {target} in your wallet\'s browser, where it can ask you to sign transactions.', tags: ['crypto'] }),
  qr({ id: 'qr.apk-download', severity: 'high', weight: 65, title: 'Downloads an Android app from outside the Play Store', detail: 'This code downloads an app file ({file}) directly. Installing apps this way is the most common way banking trojans spread.', tags: ['app'], advice: ['advice.qr.app'] }),
  qr({ id: 'qr.ios-enterprise-app', severity: 'high', weight: 65, title: 'Installs an iPhone app outside the App Store', detail: 'This code installs an app through Apple\'s enterprise distribution, skipping App Store review. Scammers use it for fake trading and banking apps.', tags: ['app'], advice: ['advice.qr.app'] }),
  qr({ id: 'qr.ios-profile', severity: 'high', weight: 60, title: 'Installs a device configuration profile', detail: 'This code downloads a configuration profile, which can route your traffic, add a VPN or trust a new security certificate.', tags: ['app'], advice: ['advice.qr.app'] }),
  qr({ id: 'qr.app-store', severity: 'low', weight: 10, title: 'Opens an app store page', detail: 'This code opens an app store listing{targetText}. Check the developer name before installing.', tags: ['app'] }),
  qr({ id: 'qr.android-intent', severity: 'medium', weight: 30, title: 'Opens an Android app directly', detail: 'This code opens an app on your phone{targetText} and can pass it data.', tags: ['app'] }),
  qr({ id: 'qr.telegram-proxy', severity: 'medium', weight: 35, title: 'Routes your Telegram traffic through someone\'s server', detail: 'This code sets a proxy for Telegram at {hostText}. The proxy owner can see when and how you use Telegram.', tags: ['app'] }),
  qr({ id: 'qr.phone-call', severity: 'low', weight: 15, title: 'Calls a phone number', detail: 'This code calls {number}. Scam codes lead to fake support lines or premium-rate numbers.', tags: ['contact'] }),
  qr({ id: 'qr.send-sms', severity: 'low', weight: 20, title: 'Sends a text message', detail: 'This code prepares a text message to {number}. Sending it could sign you up for a paid service.', tags: ['contact'] }),
  qr({ id: 'qr.send-email', severity: 'low', weight: 10, title: 'Writes an email', detail: 'This code prepares an email to {address}.', tags: ['contact'] }),
  qr({ id: 'qr.contact-card', severity: 'low', weight: 10, title: 'Adds a contact', detail: 'This code adds a contact card. Scammers use saved contacts to look trustworthy later.', tags: ['contact'] }),
  qr({ id: 'qr.app-link', severity: 'low', weight: 15, title: 'Opens an app', detail: 'This code opens an app on your device ({scheme}).', tags: ['app'] }),
  qr({ id: 'qr.dangerous-link', severity: 'high', weight: 70, title: 'Code runs a script, an embedded page or a file', detail: 'This code does not open a normal website: it starts a {scheme}: link, which can run code, show a fake page that no blocklist knows, or open files from another computer. QR codes on posters, parcels and letters have no reason to do this.', tags: ['dangerous-link'], advice: ['advice.qr.dont-open'] }),
  qr({ id: 'qr.empty', severity: 'low', weight: 10, title: 'Empty or unreadable code', detail: 'The QR code contains no readable data.', tags: [] }),
  // 0.1.15: quishing. Low for a redirect or an email address in the link (the link's own finding already makes it
  // medium); high when both are there.
  qr({ id: 'qr.hidden-destination', severity: 'low', weight: 20, title: 'This code hides where it really goes', detail: 'The link in this code passes through another site\'s redirect or carries an email address. Printed codes for menus, parking or posters have no reason to do either; QR phishing does both to get past filters. Do not sign in or pay on the page it opens.', tags: ['redirect', 'deception'], advice: ['advice.url.dont-sign-in'], refs: ['https://cofense.com/blog/major-energy-company-targeted-in-large-qr-code-campaign'] }),
];

/** Payment notes that promise money to the scanner (UPI "receive" scams). */
export const RECEIVE_LURE_RE: RegExp =
  /\b(?:refund|cash ?back|prize|reward|receive|received|credit(?:ed)?|lottery|winner|won|gift|bonus|kyc|verification|verify|return(?:ed)?|reversal|deposit|claim|rifund)\b/i;
