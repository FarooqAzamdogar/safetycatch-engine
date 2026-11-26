// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Device-code and OAuth consent ("authorization phishing") rules. These flows
// end on the real identity provider, so domain reputation cannot see them; the
// risk is in what the person is asked to approve and where the link came from.

import type { RiskLevel } from '../types.ts';
import type { RuleDef } from './types.ts';

const auth = (r: Omit<RuleDef, 'analyzer'>): RuleDef => ({ analyzer: 'auth', ...r });

const DEVICE_REFS = [
  'https://www.ic3.gov/PSA/2026/PSA260521',
  'https://www.microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights/',
];

export const AUTH_RULES: readonly RuleDef[] = [
  auth({ id: 'auth.device-code', severity: 'medium', weight: 40, title: 'Device sign-in code page ({provider})', detail: 'This real {provider} page links a TV, console, app or command-line tool to your account using a short code. Attackers send people here with a code they generated, and then their device is signed in as you.', tags: ['device-code'], advice: ['advice.auth.device-code', 'advice.auth.not-sent'], refs: DEVICE_REFS }),
  auth({ id: 'auth.device-code.prefilled', severity: 'high', weight: 65, title: 'Sign-in code already filled in for you', detail: 'The link already contains a device code. That code was created by whoever made the link, so approving it signs their device into your account.', tags: ['device-code'], advice: ['advice.auth.not-sent'], refs: DEVICE_REFS }),
  auth({ id: 'auth.device-code.unrelated-referrer', severity: 'high', weight: 65, title: 'Sent to a device sign-in page by another website', detail: 'You arrived here from {referrer}, which has nothing to do with {provider}. Legitimate device sign-in starts on your own TV, console or computer, not from a link on another site.', tags: ['device-code', 'from-elsewhere'], advice: ['advice.auth.not-sent'], refs: DEVICE_REFS }),
  auth({ id: 'auth.device-code.from-message', severity: 'high', weight: 70, title: 'Device sign-in link from an email or chat', detail: 'You opened this device sign-in page from {referrerText}. Someone sent you this link; entering a code they gave you hands them your account.', tags: ['device-code', 'from-message'], advice: ['advice.auth.not-sent'], refs: DEVICE_REFS }),

  auth({ id: 'auth.device-code.from-qr', severity: 'high', weight: 65, title: 'Device sign-in link from a QR code', detail: 'Someone made this QR code to send you to a {provider} device sign-in page. Entering a code they show or send you signs their device into your account.', tags: ['device-code', 'from-elsewhere'], advice: ['advice.auth.not-sent'], refs: DEVICE_REFS }),
  auth({ id: 'auth.oauth.consent', severity: 'low', weight: 15, title: 'Asks you to give an app access to your {provider} account', detail: 'This is a real {provider} permission page. Whoever controls the app gets the access you approve, even after you close the page.', tags: ['consent'], advice: ['advice.auth.consent-review'] }),
  auth({ id: 'auth.oauth.admin-consent', severity: 'high', weight: 65, title: 'Asks an administrator to approve access for everyone', detail: 'This link asks a {provider} administrator to grant an app access for the whole organisation, not just one person.', tags: ['consent', 'admin-consent'], advice: ['advice.auth.consent-review'] }),
  auth({ id: 'auth.oauth.prompt-consent', severity: 'low', weight: 10, title: 'Forces the permission screen to appear', detail: 'The link forces the consent screen to appear even if you approved this app before.', tags: ['consent'] }),
  auth({ id: 'auth.oauth.implicit-token', severity: 'low', weight: 10, title: 'Hands the access token to the web page directly', detail: 'The app asks for its access token in the browser address (implicit flow), an older method that is easier to steal.', tags: ['consent'] }),
  auth({ id: 'auth.oauth.scopes-hidden', severity: 'low', weight: 10, title: 'Permissions are not listed in the link', detail: 'The link does not say which permissions the app wants. Read the {provider} permission screen carefully before you accept.', tags: ['consent'] }),
  auth({ id: 'auth.oauth.redirect-risky-host', severity: 'high', weight: 60, title: 'Access would go to a throwaway site', detail: 'After you approve, the access is sent to {host} ({reasonText}). Real apps receive access on their own website.', tags: ['risky-redirect'], advice: ['advice.auth.consent-review'] }),
  auth({ id: 'auth.oauth.redirect-insecure', severity: 'medium', weight: 35, title: 'Access would be sent without encryption', detail: 'After you approve, the access is sent to an unencrypted (http) address: {host}.', tags: ['risky-redirect'] }),
  auth({ id: 'auth.oauth.redirect-unrelated', severity: 'medium', weight: 35, title: 'The app is not the site that sent you here', detail: 'You came from {referrer}, but the access would go to {host}. If you did not mean to connect {host}, stop.', tags: ['from-elsewhere'] }),
  auth({ id: 'auth.oauth.from-message', severity: 'medium', weight: 40, title: 'Permission request opened from an email or chat', detail: 'You opened this permission request from {referrerText}. "Consent phishing" sends people links like this so a malicious app gets into their account without a password.', tags: ['from-message'], advice: ['advice.auth.not-sent'], refs: ['https://www.ic3.gov/PSA'] }),
  auth({ id: 'auth.oauth.first-party-client', severity: 'low', weight: 20, title: 'Signs in to {client}', detail: 'This sign-in is for {client}, a Microsoft tool. That is normal if you are using {client} yourself. Attackers also use it in "ConsentFix" tricks where they ask you to copy the address bar afterwards.', tags: ['first-party-client'] }),
  auth({ id: 'auth.idp-path-impersonation', severity: 'high', weight: 70, title: '{brand} sign-in address on the wrong site', detail: 'The address copies the path of {brand}\'s real sign-in page, but the site is {domain}. Phishing kits that relay your sign-in and 2-step code look exactly like this.', tags: ['aitm'], advice: ['advice.url.dont-sign-in'] }),

  // scope categories (one finding per category, listing the scopes)
  auth({ id: 'auth.scope.mail-full', severity: 'critical', weight: 85, title: 'Full control of your email', detail: 'The app asks for complete access to your mailbox: read, send and delete everything ({scopes}).', tags: ['risky-scope'], advice: ['advice.auth.consent-review'] }),
  auth({ id: 'auth.scope.mail-read', severity: 'high', weight: 60, title: 'Read all your email', detail: 'The app asks to read your email ({scopes}). Attackers use this to find password resets, invoices and contacts.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.mail-write', severity: 'high', weight: 65, title: 'Read, change and delete your email', detail: 'The app asks to read, change and delete your email ({scopes}).', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.mail-send', severity: 'high', weight: 65, title: 'Send email as you', detail: 'The app asks to send email from your account ({scopes}). Attackers use this to phish your contacts.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.mail-settings', severity: 'high', weight: 60, title: 'Change your mailbox settings', detail: 'The app asks to change mailbox settings ({scopes}), which can create hidden forwarding rules that copy your mail to someone else.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.files-all', severity: 'high', weight: 60, title: 'Read or change all your files', detail: 'The app asks for access to all your files ({scopes}), not just ones you choose.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.files-own', severity: 'medium', weight: 30, title: 'Access to your files', detail: 'The app asks for access to your own files ({scopes}).', tags: ['scope'] }),
  auth({ id: 'auth.scope.chat-read', severity: 'high', weight: 60, title: 'Read your chats and messages', detail: 'The app asks to read your chat messages ({scopes}).', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.directory-admin', severity: 'critical', weight: 85, title: 'Administrator control of your organisation', detail: 'The app asks for administrator-level permissions ({scopes}). Granting this can hand over the whole organisation.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.directory-read', severity: 'medium', weight: 35, title: 'List everyone in your organisation', detail: 'The app asks to read your organisation\'s directory ({scopes}), which helps attackers target your colleagues.', tags: ['scope'] }),
  auth({ id: 'auth.scope.code', severity: 'high', weight: 65, title: 'Control of your code repositories', detail: 'The app asks for powerful access to your code ({scopes}), such as private repositories, workflows or deleting projects.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.cloud-admin', severity: 'high', weight: 70, title: 'Manage your cloud resources', detail: 'The app asks to manage your cloud account ({scopes}), including servers and stored data.', tags: ['risky-scope'] }),
  auth({ id: 'auth.scope.contacts-calendar', severity: 'medium', weight: 30, title: 'Access to your contacts or calendar', detail: 'The app asks for your contacts or calendar ({scopes}).', tags: ['scope'] }),
  auth({ id: 'auth.scope.default', severity: 'medium', weight: 30, title: 'All permissions the app was set up with', detail: 'The app asks for ".default": every permission its owner configured, which this link does not show.', tags: ['scope'] }),
  auth({ id: 'auth.scope.offline', severity: 'low', weight: 10, title: 'Keeps access after you leave', detail: 'The app asks to keep access for a long time ({scopes}), until you remove it in your account settings.', tags: ['offline'] }),
  auth({ id: 'auth.scope.server-admin', severity: 'high', weight: 60, title: 'Administrator rights on your server', detail: 'This bot invite asks for administrator permission on your Discord server.', tags: ['risky-scope'] }),

  // combos
  auth({ id: 'auth.combo.consent-phishing', severity: 'critical', weight: 85, title: 'Looks like consent phishing', detail: 'A link from an email, chat or unrelated site asks you to give an app powerful access to your account. This is how attackers get in without needing your password or 2-step code.', tags: ['combo'], when: [['from-message', 'from-elsewhere', 'risky-redirect'], ['risky-scope', 'admin-consent']], advice: ['advice.auth.not-sent', 'advice.auth.revoke'] }),
  auth({ id: 'auth.combo.persistent-access', severity: 'high', weight: 65, title: 'Powerful access that keeps working', detail: 'The app asks for powerful permissions and to keep them long-term, so it could keep reading your data after you close the page.', tags: ['combo'], when: [['offline'], ['risky-scope']], advice: ['advice.auth.consent-review', 'advice.auth.revoke'] }),
  auth({ id: 'auth.combo.consentfix', severity: 'high', weight: 70, title: 'Possible "ConsentFix" trick', detail: 'Another website sent you to sign in to a Microsoft developer tool. If the page then asks you to copy the address bar and paste it back, do not: that hands over your account.', tags: ['combo'], when: [['first-party-client'], ['from-elsewhere', 'from-message']], advice: ['advice.auth.not-sent'] }),
];

/** A device-authorization ("enter the code shown on your device") page. */
export interface DeviceCodeEndpoint {
  readonly provider: string;
  /** Exact host (lower case). Either `host` or `hostRe` is set. */
  readonly host?: string;
  /** Host pattern for providers with one host per tenant or region. */
  readonly hostRe?: RegExp;
  /** Path prefixes (lower case); `{tenant}` matches one path segment. */
  readonly paths: readonly string[];
  /** When set, the URL fragment must contain this (single-page apps). */
  readonly fragment?: string;
}

export const DEVICE_CODE_ENDPOINTS: readonly DeviceCodeEndpoint[] = [
  { provider: 'Microsoft', host: 'microsoft.com', paths: ['/devicelogin', '/link'] },
  { provider: 'Microsoft', host: 'www.microsoft.com', paths: ['/devicelogin', '/link'] },
  { provider: 'Microsoft', host: 'aka.ms', paths: ['/devicelogin'] },
  { provider: 'Microsoft', host: 'login.microsoftonline.com', paths: ['/{tenant}/oauth2/deviceauth', '/{tenant}/oauth2/v2.0/deviceauth'] },
  { provider: 'Microsoft', host: 'login.microsoft.com', paths: ['/{tenant}/oauth2/deviceauth', '/{tenant}/oauth2/v2.0/deviceauth'] },
  { provider: 'Microsoft', host: 'login.live.com', paths: ['/oauth20_remoteconnect.srf'] },
  { provider: 'GitHub', host: 'github.com', paths: ['/login/device'] },
  { provider: 'Google', host: 'google.com', paths: ['/device'] },
  { provider: 'Google', host: 'www.google.com', paths: ['/device'] },
  { provider: 'AWS', hostRe: /^device\.sso\.[a-z0-9-]{2,30}\.amazonaws\.com$/, paths: ['/'] },
  { provider: 'AWS', hostRe: /^[a-z0-9-]{1,63}\.awsapps\.com$/, paths: ['/start'], fragment: '/device' },
  { provider: 'Okta', hostRe: /^[a-z0-9-]{1,63}\.okta(?:preview)?\.com$/, paths: ['/activate'] },
  { provider: 'Auth0', hostRe: /^[a-z0-9-]{1,63}(?:\.[a-z]{2})?\.auth0\.com$/, paths: ['/activate'] },
];

/** Parameters that carry a pre-filled device code. */
export const DEVICE_CODE_PARAMS: readonly string[] = ['otc', 'user_code', 'usercode', 'code'];

/** Registrable domains that belong to each identity provider (a referrer from these is not "unrelated"). */
export const PROVIDER_DOMAINS: Readonly<Record<string, readonly string[]>> = {
  Microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'aka.ms', 'microsoft365.com', 'cloud.microsoft', 'azure.com', 'windows.net', 'office365.com', 'visualstudio.com', 'msauth.net'],
  GitHub: ['github.com'],
  Google: ['google.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'android.com'],
  AWS: ['amazonaws.com', 'awsapps.com', 'amazon.com', 'aws.dev'],
  Okta: ['okta.com', 'oktapreview.com'],
  Auth0: ['auth0.com'],
  Slack: ['slack.com'],
  Dropbox: ['dropbox.com'],
  Discord: ['discord.com', 'discordapp.com'],
};

/** OAuth authorization endpoints. */
export interface OAuthEndpoint {
  readonly provider: string;
  readonly host: string;
  /** Path patterns; `{tenant}` matches one path segment. */
  readonly paths: readonly string[];
  /** Separator between scopes in the scope parameter. */
  readonly scopeSeparator: RegExp;
  /** Extra parameters that also carry scopes. */
  readonly extraScopeParams?: readonly string[];
  readonly adminConsent?: boolean;
}

export const OAUTH_ENDPOINTS: readonly OAuthEndpoint[] = [
  { provider: 'Microsoft', host: 'login.microsoftonline.com', paths: ['/{tenant}/oauth2/v2.0/authorize', '/{tenant}/oauth2/authorize'], scopeSeparator: /[\s+]+/ },
  { provider: 'Microsoft', host: 'login.microsoftonline.com', paths: ['/{tenant}/adminconsent', '/{tenant}/v2.0/adminconsent'], scopeSeparator: /[\s+]+/, adminConsent: true },
  { provider: 'Microsoft', host: 'login.microsoft.com', paths: ['/{tenant}/oauth2/v2.0/authorize', '/{tenant}/oauth2/authorize'], scopeSeparator: /[\s+]+/ },
  { provider: 'Microsoft', host: 'login.live.com', paths: ['/oauth20_authorize.srf'], scopeSeparator: /[\s+]+/ },
  { provider: 'Google', host: 'accounts.google.com', paths: ['/o/oauth2/v2/auth', '/o/oauth2/auth', '/signin/oauth', '/o/oauth2/v2/auth/oauthchooseaccount'], scopeSeparator: /[\s+]+/ },
  { provider: 'GitHub', host: 'github.com', paths: ['/login/oauth/authorize'], scopeSeparator: /[\s,+]+/ },
  { provider: 'Slack', host: 'slack.com', paths: ['/oauth/v2/authorize', '/oauth/authorize'], scopeSeparator: /[\s,+]+/, extraScopeParams: ['user_scope'] },
  { provider: 'Dropbox', host: 'www.dropbox.com', paths: ['/oauth2/authorize'], scopeSeparator: /[\s+]+/ },
  { provider: 'Dropbox', host: 'dropbox.com', paths: ['/oauth2/authorize'], scopeSeparator: /[\s+]+/ },
  { provider: 'Discord', host: 'discord.com', paths: ['/oauth2/authorize', '/api/oauth2/authorize'], scopeSeparator: /[\s+]+/ },
];

/** Plain-language risk table for OAuth scopes. `match` is compared case-insensitively against the scope with any resource prefix removed. */
export interface ScopeRisk {
  readonly provider: string;
  readonly match: string;
  readonly category: 'mail-full' | 'mail-read' | 'mail-write' | 'mail-send' | 'mail-settings' | 'files-all' | 'files-own' | 'chat-read' | 'directory-admin' | 'directory-read' | 'code' | 'cloud-admin' | 'contacts-calendar' | 'default' | 'offline';
  readonly severity: RiskLevel;
}

export const SCOPE_RISKS: readonly ScopeRisk[] = [
  // Microsoft Graph and Exchange
  { provider: 'Microsoft', match: 'mail.read', category: 'mail-read', severity: 'high' },
  { provider: 'Microsoft', match: 'mail.readbasic', category: 'mail-read', severity: 'medium' },
  { provider: 'Microsoft', match: 'mail.read.shared', category: 'mail-read', severity: 'high' },
  { provider: 'Microsoft', match: 'mail.readwrite', category: 'mail-write', severity: 'high' },
  { provider: 'Microsoft', match: 'mail.readwrite.shared', category: 'mail-write', severity: 'high' },
  { provider: 'Microsoft', match: 'mail.send', category: 'mail-send', severity: 'high' },
  { provider: 'Microsoft', match: 'mail.send.shared', category: 'mail-send', severity: 'high' },
  { provider: 'Microsoft', match: 'smtp.send', category: 'mail-send', severity: 'high' },
  { provider: 'Microsoft', match: 'mailboxsettings.readwrite', category: 'mail-settings', severity: 'high' },
  { provider: 'Microsoft', match: 'ews.accessasuser.all', category: 'mail-full', severity: 'critical' },
  { provider: 'Microsoft', match: 'imap.accessasuser.all', category: 'mail-full', severity: 'critical' },
  { provider: 'Microsoft', match: 'pop.accessasuser.all', category: 'mail-read', severity: 'high' },
  { provider: 'Microsoft', match: 'full_access_as_user', category: 'mail-full', severity: 'critical' },
  { provider: 'Microsoft', match: 'files.read.all', category: 'files-all', severity: 'high' },
  { provider: 'Microsoft', match: 'files.readwrite.all', category: 'files-all', severity: 'high' },
  { provider: 'Microsoft', match: 'files.read', category: 'files-own', severity: 'medium' },
  { provider: 'Microsoft', match: 'files.readwrite', category: 'files-own', severity: 'medium' },
  { provider: 'Microsoft', match: 'sites.read.all', category: 'files-all', severity: 'high' },
  { provider: 'Microsoft', match: 'sites.readwrite.all', category: 'files-all', severity: 'high' },
  { provider: 'Microsoft', match: 'sites.fullcontrol.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'notes.readwrite.all', category: 'files-all', severity: 'high' },
  { provider: 'Microsoft', match: 'chat.read', category: 'chat-read', severity: 'high' },
  { provider: 'Microsoft', match: 'chat.readwrite', category: 'chat-read', severity: 'high' },
  { provider: 'Microsoft', match: 'chatmessage.read', category: 'chat-read', severity: 'high' },
  { provider: 'Microsoft', match: 'channelmessage.read.all', category: 'chat-read', severity: 'high' },
  { provider: 'Microsoft', match: 'directory.readwrite.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'directory.accessasuser.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'user.readwrite.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'group.readwrite.all', category: 'directory-admin', severity: 'high' },
  { provider: 'Microsoft', match: 'rolemanagement.readwrite.directory', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'application.readwrite.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'approleassignment.readwrite.all', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'policy.readwrite.conditionalaccess', category: 'directory-admin', severity: 'critical' },
  { provider: 'Microsoft', match: 'directory.read.all', category: 'directory-read', severity: 'medium' },
  { provider: 'Microsoft', match: 'user.read.all', category: 'directory-read', severity: 'medium' },
  { provider: 'Microsoft', match: 'group.read.all', category: 'directory-read', severity: 'medium' },
  { provider: 'Microsoft', match: 'people.read.all', category: 'directory-read', severity: 'medium' },
  { provider: 'Microsoft', match: 'contacts.read', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Microsoft', match: 'contacts.readwrite', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Microsoft', match: 'calendars.read', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Microsoft', match: 'calendars.readwrite', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Microsoft', match: 'people.read', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Microsoft', match: 'user_impersonation', category: 'cloud-admin', severity: 'high' },
  { provider: 'Microsoft', match: '.default', category: 'default', severity: 'medium' },
  { provider: 'Microsoft', match: 'offline_access', category: 'offline', severity: 'low' },
  // Google
  { provider: 'Google', match: 'https://mail.google.com/', category: 'mail-full', severity: 'critical' },
  { provider: 'Google', match: 'gmail.modify', category: 'mail-write', severity: 'high' },
  { provider: 'Google', match: 'gmail.readonly', category: 'mail-read', severity: 'high' },
  { provider: 'Google', match: 'gmail.metadata', category: 'mail-read', severity: 'medium' },
  { provider: 'Google', match: 'gmail.send', category: 'mail-send', severity: 'high' },
  { provider: 'Google', match: 'gmail.compose', category: 'mail-send', severity: 'high' },
  { provider: 'Google', match: 'gmail.insert', category: 'mail-write', severity: 'medium' },
  { provider: 'Google', match: 'gmail.settings.basic', category: 'mail-settings', severity: 'high' },
  { provider: 'Google', match: 'gmail.settings.sharing', category: 'mail-settings', severity: 'high' },
  { provider: 'Google', match: 'drive', category: 'files-all', severity: 'high' },
  { provider: 'Google', match: 'drive.readonly', category: 'files-all', severity: 'high' },
  { provider: 'Google', match: 'drive.file', category: 'files-own', severity: 'low' },
  { provider: 'Google', match: 'documents', category: 'files-all', severity: 'high' },
  { provider: 'Google', match: 'spreadsheets', category: 'files-all', severity: 'high' },
  { provider: 'Google', match: 'contacts', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Google', match: 'contacts.readonly', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Google', match: 'calendar', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Google', match: 'calendar.readonly', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'Google', match: 'cloud-platform', category: 'cloud-admin', severity: 'high' },
  { provider: 'Google', match: 'admin.directory.user', category: 'directory-admin', severity: 'critical' },
  { provider: 'Google', match: 'admin.directory.group', category: 'directory-admin', severity: 'critical' },
  { provider: 'Google', match: 'admin.directory.user.readonly', category: 'directory-read', severity: 'medium' },
  { provider: 'Google', match: 'chat.messages.readonly', category: 'chat-read', severity: 'high' },
  { provider: 'Google', match: 'chat.messages', category: 'chat-read', severity: 'high' },
  // GitHub OAuth app scopes
  { provider: 'GitHub', match: 'repo', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'public_repo', category: 'code', severity: 'medium' },
  { provider: 'GitHub', match: 'delete_repo', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'workflow', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'admin:repo_hook', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'admin:public_key', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'admin:gpg_key', category: 'code', severity: 'medium' },
  { provider: 'GitHub', match: 'write:packages', category: 'code', severity: 'medium' },
  { provider: 'GitHub', match: 'delete:packages', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'codespace', category: 'code', severity: 'high' },
  { provider: 'GitHub', match: 'admin:org', category: 'directory-admin', severity: 'critical' },
  { provider: 'GitHub', match: 'write:org', category: 'directory-admin', severity: 'high' },
  { provider: 'GitHub', match: 'admin:enterprise', category: 'directory-admin', severity: 'critical' },
  { provider: 'GitHub', match: 'site_admin', category: 'directory-admin', severity: 'critical' },
  { provider: 'GitHub', match: 'user', category: 'contacts-calendar', severity: 'medium' },
  { provider: 'GitHub', match: 'gist', category: 'code', severity: 'medium' },
  // Slack
  { provider: 'Slack', match: 'channels:history', category: 'chat-read', severity: 'high' },
  { provider: 'Slack', match: 'groups:history', category: 'chat-read', severity: 'high' },
  { provider: 'Slack', match: 'im:history', category: 'chat-read', severity: 'high' },
  { provider: 'Slack', match: 'mpim:history', category: 'chat-read', severity: 'high' },
  { provider: 'Slack', match: 'search:read', category: 'chat-read', severity: 'high' },
  { provider: 'Slack', match: 'files:read', category: 'files-all', severity: 'high' },
  { provider: 'Slack', match: 'chat:write', category: 'mail-send', severity: 'low' },
  { provider: 'Slack', match: 'users:read.email', category: 'directory-read', severity: 'medium' },
  { provider: 'Slack', match: 'admin', category: 'directory-admin', severity: 'critical' },
  { provider: 'Slack', match: 'client', category: 'directory-admin', severity: 'critical' },
  // Dropbox
  { provider: 'Dropbox', match: 'files.content.read', category: 'files-all', severity: 'high' },
  { provider: 'Dropbox', match: 'files.content.write', category: 'files-all', severity: 'high' },
  { provider: 'Dropbox', match: 'sharing.write', category: 'files-all', severity: 'high' },
  { provider: 'Dropbox', match: 'team_data.member', category: 'directory-admin', severity: 'critical' },
  // Discord
  { provider: 'Discord', match: 'messages.read', category: 'chat-read', severity: 'high' },
  { provider: 'Discord', match: 'guilds.join', category: 'directory-read', severity: 'medium' },
];

/** Microsoft first-party public clients often abused in device-code and "ConsentFix" flows. */
export const FIRST_PARTY_CLIENTS: Readonly<Record<string, string>> = {
  '04b07795-8ddb-461a-bbee-02f9e1bf7b46': 'Azure CLI',
  '1950a258-227b-4e31-a9cf-717495945fc2': 'Azure PowerShell',
  'd3590ed6-52b3-4102-aeff-aad2292ab01c': 'Microsoft Office',
  '1fec8e78-bce4-4aaf-ab1b-5451cc387264': 'Microsoft Teams',
  '29d9ed98-a469-4536-ade2-f981bc1d605e': 'Microsoft Authentication Broker',
};

/** Paths of real identity-provider sign-in pages. Seeing one on another domain is a sign of a relay (AiTM) phishing kit. */
export const IDP_PATH_SIGNATURES: ReadonlyArray<{ readonly brand: string; readonly brandId: string; readonly re: RegExp }> = [
  { brand: 'Microsoft', brandId: 'microsoft', re: /^\/(?:common|organizations|consumers|[0-9a-f-]{36}|[a-z0-9-]{1,63}\.onmicrosoft\.com)\/oauth2\/(?:v2\.0\/)?(?:authorize|deviceauth|token)\b/i },
  { brand: 'Microsoft', brandId: 'microsoft', re: /^\/(?:common|organizations|consumers|[0-9a-f-]{36})\/(?:login|reprocess|saml2|wsfed|sas\/processauth)\b/i },
  { brand: 'Microsoft', brandId: 'microsoft', re: /^\/(?:kmsi|ppsecure\/post\.srf|oauth20_authorize\.srf|login\.srf)\b/i },
  { brand: 'Google', brandId: 'google', re: /^\/(?:v3\/)?signin\/(?:v2\/)?(?:identifier|challenge|oauth)\b/i },
  { brand: 'Google', brandId: 'google', re: /^\/servicelogin\b/i },
  { brand: 'Google', brandId: 'google', re: /^\/o\/oauth2\/(?:v2\/)?auth\b/i },
];
