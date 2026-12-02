// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// URL rules. These are "check" rules: the URL analyzer parses the link and
// emits them by id. Their severity, weight and wording live here as data.

import type { RuleDef } from './types.ts';

const url = (r: Omit<RuleDef, 'analyzer'>): RuleDef => ({ analyzer: 'url', ...r });

export const URL_RULES: readonly RuleDef[] = [
  // schemes
  url({ id: 'url.scheme.script', severity: 'critical', weight: 90, title: 'Link runs code instead of opening a page', detail: 'This is a {scheme}: link. Opening it runs script code in the current page.', tags: ['dangerous-scheme'], advice: ['advice.url.dont-open'] }),
  url({ id: 'url.scheme.data-html', severity: 'critical', weight: 85, title: 'Link contains a whole web page', detail: 'This data: link carries its own web page, with no real website behind it. Phishing kits use this to show fake sign-in pages that no blocklist knows.', tags: ['dangerous-scheme'], advice: ['advice.url.dont-sign-in'] }),
  url({ id: 'url.scheme.data', severity: 'high', weight: 60, title: 'Link contains embedded data', detail: 'This data: link carries its content inside the link itself instead of pointing to a website.', tags: ['dangerous-scheme'] }),
  url({ id: 'url.scheme.file', severity: 'medium', weight: 35, title: 'Link opens a file on your computer or network', detail: 'This file: link opens a local or network file instead of a web page.', tags: ['dangerous-scheme'] }),
  url({ id: 'url.scheme.file-remote', severity: 'high', weight: 60, title: 'Link opens a file on another computer', detail: 'This file: link opens a file shared from another computer ({host}). Files opened this way can run without the usual download warning.', tags: ['dangerous-scheme'] }),
  url({ id: 'url.scheme.app-handler', severity: 'high', weight: 60, title: 'Link opens a Windows or system tool', detail: 'This {scheme}: link starts a system tool or app (for example Windows Search or an installer). Attackers use such links to show or run files from their own server.', tags: ['dangerous-scheme'], refs: ['https://learn.microsoft.com/en-us/windows/win32/search/-search-3x-wds-qryidx-searchms'] }),
  url({ id: 'url.scheme.blob', severity: 'medium', weight: 30, title: 'Page generated inside the browser', detail: 'This blob: address was created by a script on another page. Phishing kits use it to build fake pages that never touch a server.', tags: ['dangerous-scheme'] }),
  url({ id: 'url.scheme.other', severity: 'low', weight: 15, title: 'Link opens an app', detail: 'This {scheme}: link opens an app on your device rather than a web page.', tags: [] }),
  url({ id: 'url.insecure-http', severity: 'low', weight: 10, title: 'Not encrypted (http)', detail: 'The page is loaded without encryption, so others on the network could read or change it.', tags: [] }),
  url({ id: 'url.password-insecure', severity: 'medium', weight: 45, title: 'Password form without encryption', detail: 'This page asks for a password over an unencrypted (http) connection.', tags: ['credential-form'], advice: ['advice.url.dont-sign-in'] }),
  url({ id: 'url.unparseable', severity: 'low', weight: 15, title: 'Could not read this link', detail: 'This does not look like a valid web address, so we could not check where it goes.', tags: [] }),
  url({ id: 'url.very-long', severity: 'low', weight: 10, title: 'Unusually long link', detail: 'The link is {length} characters long. Very long links can hide where they really go.', tags: [] }),
  url({ id: 'url.hidden-chars', severity: 'medium', weight: 35, title: 'Invisible characters in the link', detail: 'The link contains invisible or direction-changing characters, which can make it look like a different address.', tags: ['deception'] }),

  // host
  url({ id: 'url.ip-host', severity: 'medium', weight: 35, title: 'Uses a raw IP address instead of a name', detail: 'The link goes to {host}, a numeric address. Real companies use names; raw addresses are common in throwaway attack servers.', tags: ['risky-host'] }),
  url({ id: 'url.ip-private', severity: 'low', weight: 15, title: 'Points to a device on a local network', detail: 'The link goes to {host}, a local network address such as a router or printer.', tags: [] }),
  url({ id: 'url.ip-obfuscated', severity: 'high', weight: 60, title: 'Disguised numeric address', detail: 'The address is written in an unusual number format ({raw}) that browsers turn into {host}. This only makes sense as a disguise.', tags: ['risky-host', 'deception'] }),
  url({ id: 'url.userinfo', severity: 'high', weight: 65, title: 'Misleading "@" in the link', detail: 'Everything before the "@" is ignored. "{fake}" is just decoration; this link really goes to {host}.', tags: ['deception'], advice: ['advice.url.type-address'] }),
  url({ id: 'url.port', severity: 'low', weight: 10, title: 'Unusual port number', detail: 'The link uses port {port}. Normal websites rarely need one.', tags: [] }),
  url({ id: 'url.encoded-host', severity: 'medium', weight: 30, title: 'Encoded characters in the site name', detail: 'The site name is written with percent-encoding, which hides what it really says.', tags: ['deception'] }),
  url({ id: 'url.many-subdomains', severity: 'low', weight: 15, title: 'Very long chain of sub-domains', detail: 'The address has {count} levels before the real site name ({domain}), a way to push the real name out of view.', tags: [] }),
  url({ id: 'url.many-hyphens', severity: 'low', weight: 10, title: 'Many hyphens in the site name', detail: 'The site name has many hyphens, which is common in throwaway phishing domains.', tags: [] }),
  url({ id: 'url.long-host', severity: 'low', weight: 10, title: 'Very long site name', detail: 'The site name is unusually long, which can hide the real domain at the end.', tags: [] }),
  url({ id: 'url.risky-tld', severity: 'low', weight: 10, title: 'Domain ending often used for abuse', detail: 'The site uses ".{tld}", a domain ending with a lot of abuse in public reports. Many honest sites use it too.', tags: [] }),
  url({ id: 'url.tld-file-extension', severity: 'medium', weight: 30, title: 'Site name looks like a file name', detail: 'The site ends in ".{tld}", which looks like a file. "{domain}" is a website, not a file on your computer.', tags: ['deception'] }),
  url({ id: 'url.credential-words', severity: 'low', weight: 10, title: 'Sign-in words in the site name', detail: 'The site name contains words like "{word}" but does not belong to a company we recognise.', tags: [] }),

  // look-alikes and brands
  url({ id: 'url.idn', severity: 'low', weight: 10, title: 'International characters in the address', detail: 'The site name uses non-English letters: {unicode}. That is normal for many languages, but check it carefully.', tags: [] }),
  url({ id: 'url.idn.mixed-script', severity: 'high', weight: 65, title: 'Mixed alphabets in the site name', detail: 'The site name "{unicode}" mixes letters from different alphabets ({scripts}). This is a classic way to imitate a real name.', tags: ['lookalike'], advice: ['advice.url.type-address'] }),
  url({ id: 'url.idn.whole-script-confusable', severity: 'high', weight: 60, title: 'Foreign letters that look like English ones', detail: 'Every letter of "{unicode}" is a non-English letter that looks like an English one. It reads as "{skeleton}" but is a different address.', tags: ['lookalike'], advice: ['advice.url.type-address'] }),
  url({ id: 'url.idn.homograph-brand', severity: 'critical', weight: 90, title: 'Fake {brand} address made of look-alike letters', detail: '"{unicode}" looks like a {brand} address but uses look-alike letters from another alphabet. It is not {brand}.', tags: ['lookalike', 'brand'], advice: ['advice.url.dont-sign-in', 'advice.url.type-address'] }),
  url({ id: 'url.lookalike-domain', severity: 'high', weight: 65, title: 'Look-alike of {brand}', detail: '"{domain}" is spelled almost like {brand}\'s real address ({official}). This is a common phishing trick ({kindText}).', tags: ['lookalike', 'brand'], advice: ['advice.url.dont-sign-in', 'advice.url.type-address'] }),
  url({ id: 'url.brand-in-domain', severity: 'high', weight: 60, title: '{brand} name on a site that is not {brand}', detail: 'The site "{domain}" uses the name {brand} but is not one of {brand}\'s official sites.', tags: ['brand'], advice: ['advice.url.dont-sign-in'] }),
  url({ id: 'url.brand-tld-swap', severity: 'high', weight: 60, title: '{brand} name with a different ending', detail: '"{domain}" has {brand}\'s name with a different ending. {brand} does not use this address.', tags: ['brand', 'lookalike'], advice: ['advice.url.type-address'] }),
  url({ id: 'url.brand-domain-in-subdomain', severity: 'high', weight: 70, title: 'Real {brand} address used as a disguise', detail: 'The link starts with "{official}" but the real site is "{domain}". Only the end of the site name counts.', tags: ['brand', 'deception'], advice: ['advice.url.dont-sign-in', 'advice.url.type-address'] }),
  url({ id: 'url.brand-in-subdomain', severity: 'high', weight: 60, title: '{brand} name in front of another site', detail: 'The address puts "{brand}" in front of the real site, {domain}, which is not {brand}.', tags: ['brand'], advice: ['advice.url.dont-sign-in'] }),
  url({ id: 'url.brand-in-path', severity: 'low', weight: 15, title: 'Mentions {brand} in the page address', detail: 'The page address mentions {brand}, but the site ({domain}) is not {brand}\'s.', tags: ['brand-mention'] }),
  url({ id: 'url.brand-on-platform', severity: 'medium', weight: 40, title: '{brand} name on a site anyone can create', detail: 'This page on {platform} uses the name {brand}. Anyone can make a page there; {brand} does not run it.', tags: ['brand'], advice: ['advice.url.ugc'] }),
  url({ id: 'url.brand-impersonation', severity: 'high', weight: 70, title: 'Pretends to be {brand}', detail: 'This page asks for a password and presents itself as {brand}, but it is on {domain}, which is not one of {brand}\'s sites.', tags: ['brand', 'credential-form'], advice: ['advice.url.dont-sign-in', 'advice.url.type-address'] }),
  url({ id: 'url.idp-path-impersonation', severity: 'high', weight: 70, title: '{brand} sign-in address on the wrong site', detail: 'The page address copies the path of {brand}\'s real sign-in page, but the site is {domain}. Phishing kits that relay your sign-in (and your 2-step code) to the real site look exactly like this.', tags: ['brand', 'aitm'], advice: ['advice.url.dont-sign-in'] }),

  // hosting and redirection
  url({ id: 'url.shortener', severity: 'low', weight: 15, title: 'Shortened link', detail: 'This is a {host} short link. It hides the real destination until you open it.', tags: ['redirect'] }),
  url({ id: 'url.open-redirect', severity: 'medium', weight: 35, title: 'Passes through {name} to another site', detail: 'The link starts at {name} but forwards you to {target}. Attackers use trusted redirects to hide the real destination.', tags: ['redirect'] }),
  url({ id: 'url.embedded-url', severity: 'low', weight: 15, title: 'Contains another web address', detail: 'The link carries another address ({target}) inside it and may forward you there.', tags: ['redirect'] }),
  url({ id: 'url.translate-proxy', severity: 'medium', weight: 30, title: 'Real site hidden behind Google Translate', detail: 'This link shows {target} through Google\'s translation proxy, which hides the real site name.', tags: ['redirect', 'deception'] }),
  url({ id: 'url.ugc-platform', severity: 'low', weight: 15, title: 'Hosted on {platform}', detail: 'This page is on {platform}, where anyone can publish. The platform\'s good name says nothing about who made this page.', tags: ['ugc'], advice: ['advice.url.ugc'] }),
  url({ id: 'url.ai-share-page', severity: 'low', weight: 20, title: 'Shared AI chat page', detail: 'This is {platform}. Anyone can create one, and attackers use them to give harmful instructions on a trusted-looking site.', tags: ['ugc'], advice: ['advice.url.ugc'], refs: ['https://pushsecurity.com/blog/llmshare-malvertising-campaign'] }),
  url({ id: 'url.tunnel', severity: 'medium', weight: 30, title: 'Temporary tunnel address', detail: 'This address ({platform}) forwards to someone\'s own computer and can disappear at any time.', tags: ['ugc', 'risky-host'] }),
  url({ id: 'url.ipfs', severity: 'medium', weight: 30, title: 'Hosted on IPFS', detail: 'This page is served from {platform}. Content there cannot easily be taken down, which phishing kits like.', tags: ['ugc', 'risky-host'] }),
  url({ id: 'url.password-on-ugc', severity: 'high', weight: 65, title: 'Sign-in form on a page anyone can create', detail: 'This page on {platform} asks for a password. Real companies do not collect passwords on free hosting or form pages.', tags: ['credential-form'], advice: ['advice.url.dont-sign-in'] }),

  // path and query
  url({ id: 'url.executable-path', severity: 'medium', weight: 30, title: 'Link downloads a program', detail: 'The link points straight at a .{ext} file, which can run on your device.', tags: ['download'] }),
  url({ id: 'url.email-in-url', severity: 'low', weight: 15, title: 'Your email address is in the link', detail: 'The link carries an email address. Phishing pages use this to pre-fill your address so the fake sign-in feels familiar.', tags: [] }), // medium when the fragment is only the address
];
