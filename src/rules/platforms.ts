// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Hosting platforms, link shorteners, redirectors and other host lists used by
// the URL, page, command and download analyzers. A platform being listed here
// is context ("anyone can publish here"), never proof that a page is bad.

/** A platform where anyone can publish pages or files under the platform's trusted domain. */
export interface Platform {
  readonly id: string;
  readonly name: string;
  /** Host suffixes: a host matches when it equals the suffix or ends with "." + suffix. */
  readonly hosts: readonly string[];
  /** When set, only these path prefixes are user content (lower case, starting with "/"). */
  readonly paths?: readonly string[];
  readonly kind: 'ai-share' | 'site-builder' | 'docs-forms' | 'code-hosting' | 'cloud-storage' | 'file-sharing' | 'ipfs' | 'tunnel' | 'paste' | 'link-in-bio' | 'blog';
  /** Hosts under `hosts` that belong to the platform itself (its own sign-in pages), not to users. */
  readonly exceptHosts?: readonly string[];
}

export const PLATFORMS: readonly Platform[] = [
  // AI chat share pages and published artifacts (LLMShare-style lures)
  { id: 'chatgpt-share', name: 'a shared ChatGPT conversation', hosts: ['chatgpt.com', 'chat.openai.com'], paths: ['/share/', '/s/', '/g/'], kind: 'ai-share' },
  { id: 'claude-share', name: 'a shared Claude conversation or artifact', hosts: ['claude.ai'], paths: ['/share/', '/public/artifacts/'], kind: 'ai-share' },
  { id: 'claude-site', name: 'a published Claude artifact', hosts: ['claude.site'], kind: 'ai-share' },
  { id: 'gemini-share', name: 'a shared Gemini conversation', hosts: ['gemini.google.com'], paths: ['/share/', '/gem/'], kind: 'ai-share' },
  { id: 'gemini-share-short', name: 'a shared Gemini conversation', hosts: ['g.co'], paths: ['/gemini/share/'], kind: 'ai-share' },
  { id: 'copilot-share', name: 'a shared Copilot conversation', hosts: ['copilot.microsoft.com'], paths: ['/shares/'], kind: 'ai-share' },
  { id: 'grok-share', name: 'a shared Grok conversation', hosts: ['grok.com'], paths: ['/share/'], kind: 'ai-share' },
  { id: 'perplexity-share', name: 'a shared Perplexity page', hosts: ['perplexity.ai'], paths: ['/search/', '/page/'], kind: 'ai-share' },
  { id: 'poe-share', name: 'a shared Poe conversation', hosts: ['poe.com'], paths: ['/s/'], kind: 'ai-share' },

  // Docs, forms and site builders on trusted domains
  { id: 'notion-site', name: 'Notion (notion.site)', hosts: ['notion.site'], kind: 'site-builder' },
  { id: 'google-docs', name: 'Google Docs, Forms or Slides', hosts: ['docs.google.com'], paths: ['/forms/', '/presentation/', '/document/', '/drawings/', '/spreadsheets/'], kind: 'docs-forms' },
  { id: 'google-forms-short', name: 'Google Forms', hosts: ['forms.gle'], kind: 'docs-forms' },
  { id: 'google-sites', name: 'Google Sites', hosts: ['sites.google.com'], kind: 'site-builder' },
  { id: 'google-apps-script', name: 'Google Apps Script', hosts: ['script.google.com', 'script.googleusercontent.com'], kind: 'site-builder' },
  { id: 'google-drive', name: 'Google Drive', hosts: ['drive.google.com', 'drive.usercontent.google.com'], kind: 'file-sharing' },
  { id: 'google-cloud-storage', name: 'Google Cloud Storage', hosts: ['storage.googleapis.com', 'storage.cloud.google.com'], kind: 'cloud-storage' },
  { id: 'firebase', name: 'Firebase Hosting', hosts: ['web.app', 'firebaseapp.com', 'firebasestorage.googleapis.com'], kind: 'site-builder' },
  { id: 'microsoft-forms', name: 'Microsoft Forms', hosts: ['forms.office.com', 'forms.microsoft.com'], kind: 'docs-forms' },
  { id: 'sharepoint', name: 'SharePoint / OneDrive', hosts: ['sharepoint.com', 'onedrive.live.com', '1drv.ms'], kind: 'file-sharing', exceptHosts: ['www.sharepoint.com'] },
  { id: 'jotform', name: 'Jotform', hosts: ['jotform.com', 'jotform.me', 'form.jotform.com'], exceptHosts: ['www.jotform.com'], kind: 'docs-forms' },
  { id: 'typeform', name: 'Typeform', hosts: ['typeform.com'], exceptHosts: ['www.typeform.com', 'admin.typeform.com'], kind: 'docs-forms' },
  { id: 'gitbook', name: 'GitBook', hosts: ['gitbook.io'], kind: 'site-builder' },
  { id: 'wix', name: 'Wix', hosts: ['wixsite.com', 'wixstudio.io'], kind: 'site-builder' },
  { id: 'weebly', name: 'Weebly', hosts: ['weebly.com', 'weeblysite.com'], exceptHosts: ['www.weebly.com'], kind: 'site-builder' },
  { id: 'webflow', name: 'Webflow', hosts: ['webflow.io'], kind: 'site-builder' },
  { id: 'framer', name: 'Framer', hosts: ['framer.app', 'framer.website', 'framer.ai'], kind: 'site-builder' },
  { id: 'godaddy-sites', name: 'GoDaddy Sites', hosts: ['godaddysites.com'], kind: 'site-builder' },
  { id: 'square-site', name: 'Square Online', hosts: ['square.site'], kind: 'site-builder' },
  { id: 'carrd', name: 'Carrd', hosts: ['carrd.co'], kind: 'site-builder' },
  { id: 'canva-site', name: 'Canva websites', hosts: ['my.canva.site', 'canva.site'], kind: 'site-builder' },
  { id: 'strikingly', name: 'Strikingly', hosts: ['mystrikingly.com', 'strikingly.com'], exceptHosts: ['www.strikingly.com'], kind: 'site-builder' },
  { id: 'blogger', name: 'Blogger', hosts: ['blogspot.com'], kind: 'blog' },
  { id: 'wordpress-com', name: 'WordPress.com', hosts: ['wordpress.com'], exceptHosts: ['wordpress.com', 'www.wordpress.com'], kind: 'blog' },
  { id: 'telegraph', name: 'Telegraph (telegra.ph)', hosts: ['telegra.ph', 'te.legra.ph'], kind: 'blog' },
  { id: 'myshopify', name: 'a Shopify store', hosts: ['myshopify.com'], kind: 'site-builder' },
  // 0.1.15: AI app builders. Proofpoint (Aug 2025) saw tens of thousands of phishing pages a month on lovable.app;
  // Trend Micro (Sep 2025) found fake CAPTCHA pages there and on CodeSandbox previews.
  { id: 'lovable', name: 'Lovable (lovable.app)', hosts: ['lovable.app'], kind: 'site-builder' },
  { id: 'codesandbox', name: 'a CodeSandbox preview', hosts: ['csb.app'], kind: 'site-builder' },

  // Developer hosting
  { id: 'github-pages', name: 'GitHub Pages', hosts: ['github.io'], kind: 'code-hosting' },
  { id: 'github-raw', name: 'GitHub raw files', hosts: ['raw.githubusercontent.com', 'gist.githubusercontent.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'user-images.githubusercontent.com'], kind: 'code-hosting' },
  { id: 'github-gist', name: 'GitHub Gist', hosts: ['gist.github.com'], kind: 'code-hosting' },
  { id: 'github-codespaces', name: 'a GitHub Codespaces preview', hosts: ['app.github.dev'], kind: 'tunnel' },
  { id: 'gitlab-pages', name: 'GitLab Pages', hosts: ['gitlab.io'], kind: 'code-hosting' },
  { id: 'cloudflare-pages', name: 'Cloudflare Pages', hosts: ['pages.dev'], kind: 'site-builder' },
  { id: 'cloudflare-workers', name: 'Cloudflare Workers', hosts: ['workers.dev'], kind: 'site-builder' },
  { id: 'cloudflare-r2', name: 'Cloudflare R2 storage', hosts: ['r2.dev'], kind: 'cloud-storage' },
  { id: 'vercel', name: 'Vercel', hosts: ['vercel.app'], kind: 'site-builder' },
  { id: 'netlify', name: 'Netlify', hosts: ['netlify.app'], kind: 'site-builder' },
  { id: 'glitch', name: 'Glitch', hosts: ['glitch.me'], kind: 'site-builder' },
  { id: 'replit', name: 'Replit', hosts: ['replit.app', 'repl.co', 'replit.dev'], kind: 'site-builder' },
  { id: 'render', name: 'Render', hosts: ['onrender.com'], kind: 'site-builder' },
  { id: 'heroku', name: 'Heroku', hosts: ['herokuapp.com'], kind: 'site-builder' },
  { id: 'fly', name: 'Fly.io', hosts: ['fly.dev'], kind: 'site-builder' },
  { id: 'railway', name: 'Railway', hosts: ['up.railway.app'], kind: 'site-builder' },
  { id: 'deno-deploy', name: 'Deno Deploy', hosts: ['deno.dev'], kind: 'site-builder' },
  { id: 'surge', name: 'Surge', hosts: ['surge.sh'], kind: 'site-builder' },
  { id: 'free-hosting', name: 'a free web host', hosts: ['000webhostapp.com', 'infinityfreeapp.com', 'epizy.com', 'rf.gd'], kind: 'site-builder' },
  { id: 'azure-web', name: 'Azure web hosting', hosts: ['azurewebsites.net', 'azurestaticapps.net', 'web.core.windows.net', 'azureedge.net', 'azurefd.net'], kind: 'site-builder' },
  { id: 'azure-blob', name: 'Azure Blob Storage', hosts: ['blob.core.windows.net'], kind: 'cloud-storage' },
  { id: 'aws', name: 'Amazon Web Services hosting', hosts: ['amazonaws.com', 'cloudfront.net', 'amplifyapp.com'], kind: 'cloud-storage' },
  { id: 'digitalocean', name: 'DigitalOcean App Platform or Spaces', hosts: ['ondigitalocean.app', 'digitaloceanspaces.com'], kind: 'cloud-storage' },

  // IPFS gateways (content addressed, hard to take down)
  { id: 'ipfs', name: 'an IPFS gateway', hosts: ['ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'gateway.pinata.cloud', 'mypinata.cloud', 'w3s.link', 'nftstorage.link', 'infura-ipfs.io', 'fleek.co', '4everland.io', 'ipfs.fleek.co'], kind: 'ipfs' },

  // Tunnels to someone's own computer
  { id: 'tunnel', name: 'a tunnelling service', hosts: ['ngrok.io', 'ngrok-free.app', 'ngrok.app', 'ngrok-free.dev', 'trycloudflare.com', 'loca.lt', 'serveo.net', 'lhr.life', 'localhost.run', 'pinggy.link', 'devtunnels.ms'], kind: 'tunnel' },

  // File sharing and paste sites
  { id: 'dropbox-share', name: 'Dropbox', hosts: ['dropbox.com'], paths: ['/s/', '/scl/', '/sh/', '/t/'], kind: 'file-sharing' },
  { id: 'dropbox-content', name: 'Dropbox', hosts: ['dropboxusercontent.com'], kind: 'file-sharing' },
  { id: 'box', name: 'Box', hosts: ['app.box.com', 'box.com'], paths: ['/s/'], kind: 'file-sharing' },
  { id: 'mega', name: 'MEGA', hosts: ['mega.nz', 'mega.io'], kind: 'file-sharing' },
  { id: 'mediafire', name: 'MediaFire', hosts: ['mediafire.com'], kind: 'file-sharing' },
  { id: 'wetransfer', name: 'WeTransfer', hosts: ['wetransfer.com', 'we.tl'], kind: 'file-sharing' },
  { id: 'discord-cdn', name: 'a Discord attachment', hosts: ['cdn.discordapp.com', 'media.discordapp.net'], kind: 'file-sharing' },
  { id: 'anon-files', name: 'an anonymous file host', hosts: ['transfer.sh', 'gofile.io', 'pixeldrain.com', 'file.io', 'catbox.moe', 'sendspace.com', '4shared.com', 'filebin.net', 'temp.sh', 'bashupload.com', 'oshi.at', 'uguu.se', 'tmpfiles.org'], kind: 'file-sharing' },
  { id: 'paste', name: 'a paste site', hosts: ['pastebin.com', 'paste.ee', 'rentry.co', 'rentry.org', 'hastebin.com', 'controlc.com', 'justpaste.it', 'termbin.com', '0x0.st', 'ix.io', 'sprunge.us', 'paste.rs', 'dpaste.com', 'dpaste.org', 'pastes.io'], kind: 'paste' },
  { id: 'sourceforge', name: 'SourceForge', hosts: ['sourceforge.net', 'sourceforge.io'], kind: 'code-hosting' },

  // Link-in-bio pages
  { id: 'link-in-bio', name: 'a link-in-bio page', hosts: ['linktr.ee', 'bio.link', 'beacons.ai', 'lnk.bio', 'linkin.bio'], kind: 'link-in-bio' },
];

/** URL shorteners that hide the real destination. Brand-run shorteners (aka.ms, a.co, youtu.be) are not listed. */
export const SHORTENERS: readonly string[] = [
  'bit.ly', 'bitly.com', 'tinyurl.com', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 't.ly', 'rb.gy', 's.id',
  'shorturl.at', 'tiny.cc', 'bit.do', 'v.gd', 'qrco.de', 'shorte.st', 'adf.ly', 'bl.ink', 'short.io', 'soo.gd', 'x.gd',
  'urlz.fr', 'l.ead.me', 'tiny.one', 'shrtco.de', 'clck.ru', 'surl.li', 'u.to', 'qr.me-qr.com', 'qr-codes.io', 'lnkd.in', 't.co',
];

/** Known open redirectors: host, path prefix and the query parameter that holds the destination. */
export const REDIRECTORS: ReadonlyArray<{ readonly host: string; readonly path: string; readonly params: readonly string[]; readonly name: string; readonly wrapper?: boolean }> = [
  { host: 'google.com', path: '/url', params: ['q', 'url'], name: 'Google' },
  { host: 'www.google.com', path: '/url', params: ['q', 'url'], name: 'Google' },
  { host: 'l.facebook.com', path: '/l.php', params: ['u'], name: 'Facebook' },
  { host: 'lm.facebook.com', path: '/l.php', params: ['u'], name: 'Facebook' },
  { host: 'l.instagram.com', path: '/', params: ['u'], name: 'Instagram' },
  { host: 'l.messenger.com', path: '/l.php', params: ['u'], name: 'Messenger' },
  { host: 'l.wl.co', path: '/l', params: ['u'], name: 'WhatsApp' },
  { host: 'out.reddit.com', path: '/', params: ['url'], name: 'Reddit' },
  { host: 'www.youtube.com', path: '/redirect', params: ['q'], name: 'YouTube' },
  { host: 'youtube.com', path: '/redirect', params: ['q'], name: 'YouTube' },
  { host: 'www.linkedin.com', path: '/redir/redirect', params: ['url'], name: 'LinkedIn' },
  { host: 'away.vk.com', path: '/away.php', params: ['to'], name: 'VK' },
  { host: 'vk.com', path: '/away.php', params: ['to'], name: 'VK' },
  { host: 'steamcommunity.com', path: '/linkfilter/', params: ['url', 'u'], name: 'Steam' },
  { host: 'slack-redir.net', path: '/link', params: ['url'], name: 'Slack' },
  { host: 'duckduckgo.com', path: '/l/', params: ['uddg'], name: 'DuckDuckGo' },
  { host: 't.umblr.com', path: '/redirect', params: ['z'], name: 'Tumblr' },
  { host: 'www.bing.com', path: '/ck/a', params: ['u'], name: 'Bing' },
  { host: 'safelinks.protection.outlook.com', path: '/', params: ['url'], name: 'Microsoft Safe Links', wrapper: true },
  { host: 'urldefense.proofpoint.com', path: '/v2/url', params: ['u'], name: 'Proofpoint URL Defense', wrapper: true },
];

/**
 * Top-level domains with a high share of abuse in public reports. Light weight
 * only: plenty of good sites use them.
 */
export const RISKY_TLDS: readonly string[] = [
  'top', 'xyz', 'click', 'link', 'cyou', 'icu', 'buzz', 'cfd', 'sbs', 'rest', 'bond', 'monster', 'quest', 'gq', 'ml',
  'cf', 'tk', 'ga', 'work', 'fit', 'support', 'lol', 'cam', 'mom', 'beauty', 'hair', 'autos', 'boats', 'yachts',
  'homes', 'motorcycles', 'pw', 'su', 'win', 'bid', 'loan', 'racing', 'review', 'party', 'trade', 'date', 'download',
  'stream', 'accountant', 'science', 'faith', 'cricket', 'men', 'gdn', 'kim', 'country', 'ru.com', 'sa.com',
];

/** TLDs that look like file extensions and confuse people ("invoice.zip"). */
export const FILE_EXTENSION_TLDS: readonly string[] = ['zip', 'mov'];

/**
 * Hosts of webmail, chat and social apps. Arriving at a sign-in or consent page from one of these means someone sent
 * you the link. Hosts starting with `mail.`, `webmail.` or `owa.` also count (company webmail).
 */
export const MESSAGE_HOSTS: readonly string[] = [
  'mail.google.com', 'outlook.live.com', 'outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft',
  'mail.yahoo.com', 'mail.proton.me', 'mail.aol.com', 'mail.zoho.com', 'web.whatsapp.com', 'web.telegram.org',
  'teams.microsoft.com', 'teams.live.com', 'teams.cloud.microsoft', 'app.slack.com', 'discord.com', 'messenger.com',
  'www.messenger.com', 'www.facebook.com', 'facebook.com', 'm.facebook.com', 'www.instagram.com', 'instagram.com',
  'x.com', 'twitter.com', 't.co', 'www.linkedin.com', 'linkedin.com', 'l.facebook.com', 'l.instagram.com', 'icloud.com',
  'mail.gmx.com', 'mail.gmx.net', 'navigator.web.de', 'e.mail.ru', 'mail.yandex.ru', 'app.element.io',
];

/** Hosts that only appear as referrers when you clicked an ad. */
export const AD_CLICK_HOSTS: readonly string[] = [
  'googleadservices.com', 'doubleclick.net', 'googlesyndication.com', 'adservice.google.com', 'g.doubleclick.net',
  'bat.bing.com', 'ads.yahoo.com', 'taboola.com', 'outbrain.com', 'adclick.g.doubleclick.net', 'clickserve.dartsearch.net',
];

/** Query parameters added to links when you click an ad. */
export const AD_CLICK_PARAMS: readonly string[] = ['gclid', 'gbraid', 'wbraid', 'dclid', 'msclkid', 'ttclid', 'twclid', 'yclid', 'li_fat_id', 'epik', 'adurl'];

/** Paths on search engines that are ad clicks (`google.com/aclk`, `bing.com/aclick`). */
export const AD_CLICK_PATHS: ReadonlyArray<{ readonly host: string; readonly path: string }> = [
  { host: 'google.com', path: '/aclk' },
  { host: 'bing.com', path: '/aclick' },
  { host: 'duckduckgo.com', path: '/y.js' },
];

/** Free email providers: real companies do not send official notices from these. */
export const FREE_EMAIL_DOMAINS: readonly string[] = [
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'ymail.com', 'aol.com',
  'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net', 'mail.com', 'zoho.com', 'yandex.com',
  'yandex.ru', 'mail.ru', 'qq.com', '163.com', 'rediffmail.com', 'tutanota.com',
];
