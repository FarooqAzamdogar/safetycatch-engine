// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Brands that phishing pages imitate, with the registrable domains they
// officially use. Only domains we are confident are official are listed.
// When in doubt we left a domain out (see the UNVERIFIED list at the end):
// a missing official domain causes a false warning, a wrong one hides a phish.

/** A brand that is commonly impersonated. */
export interface Brand {
  readonly id: string;
  readonly name: string;
  /** Official registrable domains (ICANN eTLD+1), lower case. */
  readonly domains: readonly string[];
  /** Brand-owned top-level domains (".google"), every host under them is official. */
  readonly brandTlds?: readonly string[];
  /** The brand uses its name on many country domains (google.de, amazon.co.jp): a ccTLD variant is not reported as a swap. */
  readonly ccTldVariants?: boolean;
  /** Hosts on shared platforms that the brand itself runs (for example `microsoft.github.io`). */
  readonly officialTenants?: readonly string[];
  /**
   * Distinctive names (5+ letters) matched anywhere inside host labels and page titles,
   * for example "paypal" in "paypal-secure-login".
   */
  readonly keywords: readonly string[];
  /** Short or ordinary words matched only as whole tokens ("ups", "chase", "apple"). */
  readonly tokens?: readonly string[];
  /**
   * Product names companies also use for their own hosts (outlook.example.com,
   * office.example.com). Only flagged in a host when combined with words such as "login" or "verify".
   */
  readonly weakKeywords?: readonly string[];
  /**
   * Keywords that are also ordinary words or product types ("messenger", "appstore").
   * In a host name they count only next to a sign-in word, like `weakKeywords`.
   */
  readonly genericKeywords?: readonly string[];
  /** Keywords that must start a word in a host label: "icloud" in "icloud-login", not in "hicloud" or "huaweicloud". */
  readonly boundaryKeywords?: readonly string[];
  /** Ordinary words that contain a keyword ("revolution" for "revolut"); a keyword inside one of them is not a brand mention. */
  readonly notWithin?: readonly string[];
  /** Real labels that look like typos of this brand but are something else. */
  readonly notTyposquats?: readonly string[];
  readonly category: 'tech' | 'email' | 'social' | 'shopping' | 'payments' | 'bank' | 'crypto' | 'delivery' | 'gaming' | 'media' | 'gov';
  /** ISO region code for regional brands; absent for global ones. */
  readonly region?: string;
}

/**
 * Google Search country domains, from Google's own list
 * (https://www.google.com/supported_domains, read 2026-12-02).
 */
const GOOGLE_SEARCH_DOMAINS: readonly string[] = [
  'google.ad', 'google.ae', 'google.com.af', 'google.com.ag', 'google.al', 'google.am', 'google.co.ao', 'google.com.ar', 'google.as', 'google.at',
  'google.com.au', 'google.az', 'google.ba', 'google.com.bd', 'google.be', 'google.bf', 'google.bg', 'google.com.bh', 'google.bi', 'google.bj',
  'google.com.bn', 'google.com.bo', 'google.com.br', 'google.bs', 'google.bt', 'google.co.bw', 'google.by', 'google.com.bz', 'google.ca', 'google.cd',
  'google.cf', 'google.cg', 'google.ch', 'google.ci', 'google.co.ck', 'google.cl', 'google.cm', 'google.cn', 'google.com.co', 'google.co.cr',
  'google.com.cu', 'google.cv', 'google.com.cy', 'google.cz', 'google.de', 'google.dj', 'google.dk', 'google.dm', 'google.com.do', 'google.dz',
  'google.com.ec', 'google.ee', 'google.com.eg', 'google.es', 'google.com.et', 'google.fi', 'google.com.fj', 'google.fm', 'google.fr', 'google.ga',
  'google.ge', 'google.gg', 'google.com.gh', 'google.com.gi', 'google.gl', 'google.gm', 'google.gr', 'google.com.gt', 'google.gy', 'google.com.hk',
  'google.hn', 'google.hr', 'google.ht', 'google.hu', 'google.co.id', 'google.ie', 'google.co.il', 'google.im', 'google.co.in', 'google.iq',
  'google.is', 'google.it', 'google.je', 'google.com.jm', 'google.jo', 'google.co.jp', 'google.co.ke', 'google.com.kh', 'google.ki', 'google.kg',
  'google.co.kr', 'google.com.kw', 'google.kz', 'google.la', 'google.com.lb', 'google.li', 'google.lk', 'google.co.ls', 'google.lt', 'google.lu',
  'google.lv', 'google.com.ly', 'google.co.ma', 'google.md', 'google.me', 'google.mg', 'google.mk', 'google.ml', 'google.com.mm', 'google.mn',
  'google.com.mt', 'google.mu', 'google.mv', 'google.mw', 'google.com.mx', 'google.com.my', 'google.co.mz', 'google.com.na', 'google.com.ng',
  'google.com.ni', 'google.ne', 'google.nl', 'google.no', 'google.com.np', 'google.nr', 'google.nu', 'google.co.nz', 'google.com.om', 'google.com.pa',
  'google.com.pe', 'google.com.pg', 'google.com.ph', 'google.com.pk', 'google.pl', 'google.pn', 'google.com.pr', 'google.ps', 'google.pt',
  'google.com.py', 'google.com.qa', 'google.ro', 'google.ru', 'google.rw', 'google.com.sa', 'google.com.sb', 'google.sc', 'google.se',
  'google.com.sg', 'google.sh', 'google.si', 'google.sk', 'google.com.sl', 'google.sn', 'google.so', 'google.sm', 'google.sr', 'google.st',
  'google.com.sv', 'google.td', 'google.tg', 'google.co.th', 'google.com.tj', 'google.tl', 'google.tm', 'google.tn', 'google.to', 'google.com.tr',
  'google.tt', 'google.com.tw', 'google.co.tz', 'google.com.ua', 'google.co.ug', 'google.co.uk', 'google.com.uy', 'google.co.uz', 'google.com.vc',
  'google.co.ve', 'google.co.vi', 'google.com.vn', 'google.vu', 'google.ws', 'google.rs', 'google.co.za', 'google.co.zm', 'google.co.zw',
  'google.cat',
];

/**
 * Microsoft 365 and Azure domains named in Microsoft's endpoint lists for the
 * worldwide, US Government (GCC High, DoD) and China (21Vianet) clouds
 * (https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges and the
 * endpoints.office.com web service, read 2026-12-02). Domains that host customer
 * content under their own names (windows.net, azureedge.net, powerapps.com) are left out.
 */
const MICROSOFT_CLOUD_DOMAINS: readonly string[] = [
  'onmicrosoft.com', 'azure.net', 'microsoftonline-p.net', 'msftauthimages.net', 'msocdn.com', 'lync.com', 'onenote.com', 'svc.ms',
  'office365.us', 'microsoft.us', 'microsoftonline.us', 'sharepoint-mil.us', 'office365-net.us', 'azure.us',
  'azure.cn', 'microsoftonline.cn', 'sharepoint.cn', 'office365.cn', 'outlook.cn', 'onmschina.cn',
];

export const BRANDS: readonly Brand[] = [
  // ------------------------------------------------------------ global tech and email
  {
    id: 'microsoft',
    name: 'Microsoft',
    domains: [
      'microsoft.com', 'live.com', 'outlook.com', 'hotmail.com', 'office.com', 'office365.com', 'microsoftonline.com',
      'microsoft365.com', 'sharepoint.com', 'onedrive.com', '1drv.ms', 'aka.ms', 'azure.com', 'bing.com', 'msn.com',
      'skype.com', 'xbox.com', 'windows.com', 'windowsupdate.com', 'msauth.net', 'msftauth.net', 'visualstudio.com',
      'microsoftstore.com', 'cloud.microsoft', 'office.net', 'live.net', 'microsoftonline-p.com', 'microsoftazuread-sso.com', 'microsoftpersonalcontent.com', 'sharepointonline.com', 'microsoftstream.com', 'microsoftedgeinsider.com', 'hotmail.co.uk', 'hotmail.fr', 'hotmail.de', 'hotmail.it', 'hotmail.es',
      ...MICROSOFT_CLOUD_DOMAINS,
    ],
    brandTlds: ['microsoft', 'xbox', 'bing', 'office', 'windows', 'azure', 'skype'],
    officialTenants: ['microsoft.github.io'],
    keywords: ['microsoft', 'office365', 'microsoft365', 'onedrive', 'sharepoint', 'hotmail', 'windowslive'],
    tokens: ['msft', 'xbox', 'azure'],
    weakKeywords: ['outlook', 'office', 'teams', 'owa', 'skype'],
    category: 'tech',
  },
  {
    id: 'google',
    name: 'Google',
    domains: [
      'google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'youtu.be', 'goo.gl', 'g.co', 'googleapis.com',
      'gstatic.com', 'googleusercontent.com', 'googlevideo.com', 'googlesource.com', 'googlecode.com', 'googledrive.com', 'googlegroups.com', 'googletagservices.com', 'youtubekids.com', 'ytimg.com', 'blogger.com', 'android.com', 'withgoogle.com',
      'googleblog.com', 'google-analytics.com', 'googletagmanager.com', 'googlesyndication.com', 'googleadservices.com',
      'doubleclick.net', 'youtube-nocookie.com', 'chromium.org', 'chrome.com', 'gvt1.com', 'ggpht.com',
      ...GOOGLE_SEARCH_DOMAINS,
      // Served by Google's own name servers (ns1-ns4.google.com), public DNS read 2026-12-03.
      'google.org',
    ],
    brandTlds: ['google', 'youtube', 'gmail', 'android', 'chrome', 'goog'],
    ccTldVariants: true,
    officialTenants: ['google.github.io'],
    keywords: ['google', 'gmail', 'youtube', 'googledrive', 'googledocs'],
    // "enigmail", "checkingmail": a word ending in g before "mail".
    boundaryKeywords: ['gmail'],
    category: 'tech',
  },
  {
    id: 'apple',
    name: 'Apple',
    domains: ['apple.com', 'icloud.com', 'me.com', 'mac.com', 'apple.co', 'cdn-apple.com', 'mzstatic.com', 'apple-cloudkit.com', 'icloud-content.com', 'itunes.com'],
    brandTlds: ['apple'],
    ccTldVariants: true,
    officialTenants: ['apple.github.io'],
    keywords: ['icloud', 'appleid', 'applepay', 'itunes', 'appstore'],
    genericKeywords: ['appstore'],
    boundaryKeywords: ['icloud'],
    tokens: ['apple', 'iphone', 'macbook'],
    notTyposquats: ['cloud'],
    category: 'tech',
  },
  {
    id: 'amazon',
    name: 'Amazon',
    domains: [
      'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.ca', 'amazon.co.jp',
      'amazon.in', 'amazon.com.br', 'amazon.com.mx', 'amazon.com.au', 'amazon.nl', 'amazon.se', 'amazon.pl',
      'amazon.com.tr', 'amazon.ae', 'amazon.sa', 'amazon.sg', 'amazon.eg', 'amazon.com.be', 'a.co', 'amzn.to',
      'amzn.com', 'primevideo.com', 'audible.com', 'media-amazon.com', 'ssl-images-amazon.com',
      'amazontrust.com', 'awsstatic.com', 'amazonaws.com', 'amazon-adsystem.com', 'amazon.jobs', 'aboutamazon.com', 'amazonvideo.com', 'amazoncognito.com', 'awsapps.com', 'amazon.science',
      // Registrant "Amazon Technologies, Inc." in the registrar's public RDAP record (MarkMonitor, read 2026-12-03).
      'images-amazon.com', 'a2z.com',
    ],
    brandTlds: ['amazon', 'aws'],
    ccTldVariants: true,
    keywords: ['amazon', 'primevideo', 'amazonprime', 'awsapps'],
    notWithin: ['amazonas', 'amazonia'],
    tokens: ['amzn', 'aws'],
    category: 'shopping',
  },
  {
    id: 'paypal',
    name: 'PayPal',
    domains: ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-community.com'],
    ccTldVariants: true,
    keywords: ['paypal'],
    category: 'payments',
  },
  {
    id: 'netflix',
    name: 'Netflix',
    domains: ['netflix.com', 'nflxext.com', 'nflximg.net', 'nflxvideo.net', 'netflixtechblog.com'],
    keywords: ['netflix'],
    category: 'media',
  },
  {
    id: 'meta',
    name: 'Facebook',
    domains: ['facebook.com', 'fb.com', 'fb.me', 'fbcdn.net', 'messenger.com', 'meta.com', 'facebook.net', 'facebookmail.com'],
    officialTenants: ['facebook.github.io'],
    keywords: ['facebook', 'messenger', 'metabusiness', 'facebookmail'],
    genericKeywords: ['messenger'],
    tokens: ['meta', 'fb'],
    notTyposquats: ['facebank'],
    category: 'social',
  },
  {
    id: 'instagram',
    name: 'Instagram',
    domains: ['instagram.com', 'cdninstagram.com', 'instagr.am'],
    keywords: ['instagram'],
    tokens: ['insta'],
    category: 'social',
  },
  {
    id: 'whatsapp',
    name: 'WhatsApp',
    domains: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
    keywords: ['whatsapp'],
    category: 'social',
  },
  {
    id: 'telegram',
    name: 'Telegram',
    domains: ['telegram.org', 't.me', 'telegram.me', 'telesco.pe'],
    keywords: ['telegram'],
    category: 'social',
  },
  {
    id: 'x',
    name: 'X (Twitter)',
    domains: ['x.com', 'twitter.com', 't.co', 'twimg.com'],
    keywords: ['twitter'],
    category: 'social',
  },
  {
    id: 'linkedin',
    name: 'LinkedIn',
    domains: ['linkedin.com', 'lnkd.in', 'licdn.com'],
    keywords: ['linkedin'],
    category: 'social',
  },
  {
    id: 'dropbox',
    name: 'Dropbox',
    domains: ['dropbox.com', 'dropboxstatic.com', 'db.tt', 'dropboxusercontent.com', 'dropboxapi.com'],
    keywords: ['dropbox'],
    category: 'tech',
  },
  {
    id: 'docusign',
    name: 'DocuSign',
    domains: ['docusign.com', 'docusign.net'],
    keywords: ['docusign'],
    category: 'tech',
  },
  {
    id: 'adobe',
    name: 'Adobe',
    domains: ['adobe.com', 'adobelogin.com', 'adobe.io', 'typekit.net', 'acrobat.com', 'adobecc.com', 'adobesign.com'],
    keywords: ['adobe', 'acrobat'],
    category: 'tech',
  },
  {
    id: 'github',
    name: 'GitHub',
    domains: ['github.com', 'githubassets.com', 'githubusercontent.com', 'github.dev', 'githubstatus.com', 'githubcopilot.com', 'github.blog', 'github.community'],
    keywords: ['github'],
    category: 'tech',
  },
  {
    id: 'openai',
    name: 'OpenAI / ChatGPT',
    domains: ['openai.com', 'chatgpt.com', 'oaistatic.com'],
    keywords: ['chatgpt', 'openai'],
    notWithin: ['openair'],
    category: 'tech',
  },
  {
    id: 'anthropic',
    name: 'Anthropic / Claude',
    domains: ['anthropic.com', 'claude.ai', 'claude.com'],
    keywords: ['anthropic', 'claudeai'],
    category: 'tech',
  },
  {
    id: 'zoom',
    name: 'Zoom',
    domains: ['zoom.us', 'zoom.com', 'zoomgov.com'],
    keywords: [], tokens: ['zoom'],
    category: 'tech',
  },
  {
    id: 'yahoo',
    name: 'Yahoo',
    domains: ['yahoo.com', 'yimg.com', 'yahoo.co.jp'],
    ccTldVariants: true,
    tokens: ['yahoo', 'ymail'],
    keywords: ['yahoomail'],
    category: 'email',
  },
  {
    id: 'spotify',
    name: 'Spotify',
    domains: ['spotify.com', 'scdn.co', 'spotifycdn.com', 'spoti.fi'],
    keywords: ['spotify'],
    category: 'media',
  },

  // ------------------------------------------------------------ crypto
  {
    id: 'binance',
    name: 'Binance',
    domains: ['binance.com', 'binance.us', 'bnbstatic.com', 'binance.org', 'binance.vision'],
    keywords: ['binance'],
    notTyposquats: ['finance'],
    category: 'crypto',
  },
  {
    id: 'coinbase',
    name: 'Coinbase',
    domains: ['coinbase.com'],
    keywords: ['coinbase'],
    category: 'crypto',
  },
  {
    id: 'metamask',
    name: 'MetaMask',
    domains: ['metamask.io'],
    officialTenants: ['metamask.app.link'],
    keywords: ['metamask'],
    category: 'crypto',
  },
  {
    id: 'ledger',
    name: 'Ledger',
    domains: ['ledger.com'],
    keywords: ['ledgerlive', 'ledgerwallet'],
    tokens: ['ledger'],
    category: 'crypto',
  },
  {
    id: 'trustwallet',
    name: 'Trust Wallet',
    domains: ['trustwallet.com'],
    keywords: ['trustwallet'],
    category: 'crypto',
  },

  // ------------------------------------------------------------ delivery
  {
    id: 'dhl',
    name: 'DHL',
    // Deutsche Post names from dhl.de/phishing and deutschepost.de's warning page, read 2026-12-03.
    domains: ['dhl.com', 'dhl.de', 'deutschepost.de', 'deutschepost.com', 'dpdhl.com'],
    officialTenants: ['paket.de'],
    ccTldVariants: true,
    keywords: ['deutschepost'], tokens: ['dhl'],
    category: 'delivery',
  },
  {
    id: 'fedex',
    name: 'FedEx',
    domains: ['fedex.com'],
    keywords: [], tokens: ['fedex'],
    category: 'delivery',
  },
  {
    id: 'ups',
    name: 'UPS',
    domains: ['ups.com'],
    keywords: [], tokens: ['ups'],
    category: 'delivery',
  },
  {
    id: 'usps',
    name: 'USPS',
    domains: ['usps.com'],
    keywords: [], tokens: ['usps'],
    category: 'delivery',
    region: 'us',
  },
  {
    id: 'royalmail',
    name: 'Royal Mail',
    domains: ['royalmail.com'],
    keywords: ['royalmail'],
    category: 'delivery',
    region: 'gb',
  },

  // ------------------------------------------------------------ gaming
  {
    id: 'steam',
    name: 'Steam',
    domains: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com', 's.team', 'steamgames.com'],
    keywords: ['steampowered', 'steamcommunity'],
    tokens: ['steam'],
    category: 'gaming',
  },
  {
    id: 'roblox',
    name: 'Roblox',
    domains: ['roblox.com', 'rbxcdn.com'],
    keywords: ['roblox'],
    category: 'gaming',
  },
  {
    id: 'discord',
    name: 'Discord',
    domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media', 'discordstatus.com'],
    keywords: ['discord'],
    category: 'social',
  },
  {
    id: 'epicgames',
    name: 'Epic Games',
    domains: ['epicgames.com', 'unrealengine.com', 'fortnite.com'],
    keywords: ['epicgames', 'fortnite'],
    category: 'gaming',
  },

  // ------------------------------------------------------------ US and UK banks
  { id: 'chase', name: 'Chase', domains: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'], tokens: ['chase'], keywords: ['jpmorgan'], category: 'bank', region: 'us' },
  { id: 'bankofamerica', name: 'Bank of America', domains: ['bankofamerica.com', 'bofa.com'], keywords: ['bankofamerica'], tokens: ['bofa'], category: 'bank', region: 'us' },
  { id: 'wellsfargo', name: 'Wells Fargo', domains: ['wellsfargo.com', 'wf.com'], keywords: ['wellsfargo'], category: 'bank', region: 'us' },
  { id: 'citi', name: 'Citi', domains: ['citi.com', 'citibank.com', 'citigroup.com', 'citibankonline.com' /* registrant "CitiBank, N.A.", registrar RDAP (CSC), read 2026-12-03 */], keywords: ['citibank'], tokens: ['citi'], category: 'bank', region: 'us' },
  { id: 'capitalone', name: 'Capital One', domains: ['capitalone.com', 'capitaloneshopping.com' /* registrant "Capital One Services, LLC", registrar RDAP, read 2026-12-03 */], keywords: ['capitalone'], category: 'bank', region: 'us' },
  { id: 'amex', name: 'American Express', domains: ['americanexpress.com', 'aexp.com'], keywords: ['americanexpress'], tokens: ['amex'], category: 'bank' },
  { id: 'barclays', name: 'Barclays', domains: ['barclays.co.uk', 'barclays.com', 'barclaycard.co.uk'], brandTlds: ['barclays', 'barclaycard'], keywords: ['barclays', 'barclaycard'], category: 'bank', region: 'gb' },
  { id: 'hsbc', name: 'HSBC', domains: ['hsbc.co.uk', 'hsbc.com', 'hsbc.com.hk'], brandTlds: ['hsbc'], ccTldVariants: true, keywords: [], tokens: ['hsbc'], category: 'bank' },
  { id: 'lloyds', name: 'Lloyds Bank', domains: ['lloydsbank.com', 'lloydsbank.co.uk', 'lloydsbankinggroup.com'], keywords: ['lloydsbank'], tokens: ['lloyds'], category: 'bank', region: 'gb' },
  { id: 'natwest', name: 'NatWest', domains: ['natwest.com'], keywords: ['natwest'], category: 'bank', region: 'gb' },
  { id: 'santander', name: 'Santander', domains: ['santander.co.uk', 'santander.com', 'santander.com.br', 'santander.es', 'santanderbank.com' /* linked as Santander US from https://www.santander.com/en/about-us/where-we-are, read 2026-12-03 */], ccTldVariants: true, keywords: ['santander'], category: 'bank' },
  { id: 'halifax', name: 'Halifax', domains: ['halifax.co.uk'], keywords: ['halifax'], category: 'bank', region: 'gb' },
  { id: 'monzo', name: 'Monzo', domains: ['monzo.com', 'monzo.me'], keywords: [], tokens: ['monzo'], category: 'bank', region: 'gb' },
  { id: 'revolut', name: 'Revolut', domains: ['revolut.com', 'revolut.me'], keywords: ['revolut'], notWithin: ['revolution'], category: 'bank' },

  // ------------------------------------------------------------ Europe (regional), added in 0.1.10
  // Domains read on 2026-12-03 from each company's own site (its phishing-help page where it has one,
  // otherwise the site that the domain serves or redirects to). Generic words that are also a company's
  // domain ("post", "poste", "rabo", "itsme", "paket") are listed as `officialTenants`: the host is official,
  // but the word is not used for look-alike checks. Left out on purpose, see ROADMAP: Sparkasse and
  // Volksbank (hundreds of local domains, no central list), Postbank, Telekom and UniCredit (names shared
  // with other real companies), MB WAY (domain not confirmed).
  { id: 'postnl', name: 'PostNL', domains: ['postnl.nl', 'postnl.be', 'postnl.com'], keywords: ['postnl'], category: 'delivery', region: 'nl' },
  { id: 'rabobank', name: 'Rabobank', domains: ['rabobank.nl', 'rabobank.com' /* linked from rabobank.nl as banking.rabobank.com */], officialTenants: ['rabo.nl'], ccTldVariants: true, keywords: ['rabobank'], category: 'bank', region: 'nl' },
  { id: 'ing', name: 'ING', domains: ['ing.nl', 'ing.be', 'ing.de', 'ing.com', 'ing-diba.de'], ccTldVariants: true, keywords: ['ingdiba'], tokens: ['ing'], category: 'bank' },
  { id: 'abnamro', name: 'ABN AMRO', domains: ['abnamro.nl', 'abnamro.com'], keywords: ['abnamro'], category: 'bank', region: 'nl' },
  { id: 'belastingdienst', name: 'Belastingdienst', domains: ['belastingdienst.nl'], keywords: ['belastingdienst'], category: 'gov', region: 'nl' },
  { id: 'digid', name: 'DigiD', domains: ['digid.nl'], keywords: [], tokens: ['digid'], category: 'gov', region: 'nl' },
  { id: 'cjib', name: 'CJIB', domains: ['cjib.nl'], keywords: [], tokens: ['cjib'], category: 'gov', region: 'nl' },
  { id: 'kpn', name: 'KPN', domains: ['kpn.com', 'kpn.nl'], keywords: [], tokens: ['kpn'], category: 'tech', region: 'nl' },
  { id: 'bpost', name: 'bpost', domains: ['bpost.be', 'bpost.cloud'], keywords: [], tokens: ['bpost'], category: 'delivery', region: 'be' },
  { id: 'kbc', name: 'KBC', domains: ['kbc.be', 'kbc.com', 'kbcmail.be', 'mail-kbc.be', 'kbcam.be'], keywords: [], category: 'bank', region: 'be' },
  { id: 'belfius', name: 'Belfius', domains: ['belfius.be'], keywords: ['belfius'], category: 'bank', region: 'be' },
  { id: 'itsme', name: 'itsme', domains: ['itsme-id.com'], officialTenants: ['itsme.be'], keywords: [], tokens: ['itsme'], category: 'gov', region: 'be' },
  { id: 'deutschebank', name: 'Deutsche Bank', domains: ['deutsche-bank.de', 'db.com', 'deutschebank.co.in' /* redirects to the bank's .bank.in site, which links db.com */], keywords: ['deutschebank', 'deutsche-bank'], notTyposquats: ['deutschebahn'], category: 'bank', region: 'de' },
  { id: 'commerzbank', name: 'Commerzbank', domains: ['commerzbank.de', 'commerzbank.com'], keywords: ['commerzbank'], category: 'bank', region: 'de' },
  { id: 'swisspost', name: 'Swiss Post', domains: ['swisspost.ch', 'swisspost.com'], officialTenants: ['post.ch', 'poste.ch', 'posta.ch'], keywords: ['swisspost'], notTyposquats: ['swimspot'], category: 'delivery', region: 'ch' },
  { id: 'posteitaliane', name: 'Poste Italiane', domains: ['posteitaliane.it', 'postepay.it'], officialTenants: ['poste.it'], keywords: ['posteitaliane', 'postepay'], category: 'bank', region: 'it' },
  { id: 'intesasanpaolo', name: 'Intesa Sanpaolo', domains: ['intesasanpaolo.com'], keywords: ['intesasanpaolo'], category: 'bank', region: 'it' },
  { id: 'bper', name: 'BPER', domains: ['bper.it'], keywords: [], tokens: ['bper'], category: 'bank', region: 'it' },
  { id: 'inps', name: 'INPS', domains: ['inps.it'], keywords: [], tokens: ['inps'], notTyposquats: ['1nps'], category: 'gov', region: 'it' },
  { id: 'agenziaentrate', name: 'Agenzia delle Entrate', domains: ['agenziaentrate.gov.it', 'agenziaentrateriscossione.gov.it'], keywords: ['agenziaentrate', 'agenziadelleentrate'], category: 'gov', region: 'it' },
  { id: 'ctt', name: 'CTT', domains: ['ctt.pt'], keywords: [], tokens: ['ctt'], category: 'delivery', region: 'pt' },
  { id: 'cgd', name: 'Caixa Geral de Depósitos', domains: ['cgd.pt'], keywords: ['caixadirecta'], tokens: ['cgd'], category: 'bank', region: 'pt' },
  { id: 'millenniumbcp', name: 'Millennium bcp', domains: ['millenniumbcp.pt'], keywords: ['millenniumbcp'], category: 'bank', region: 'pt' },
  { id: 'novobanco', name: 'Novo Banco', domains: ['novobanco.pt'], keywords: ['novobanco'], category: 'bank', region: 'pt' },
  { id: 'caixa', name: 'Caixa Econômica Federal', domains: ['caixa.gov.br'], keywords: [], tokens: ['caixa'], category: 'bank', region: 'br' },

  // ------------------------------------------------------------ South Asia
  { id: 'phonepe', name: 'PhonePe', domains: ['phonepe.com'], keywords: ['phonepe'], category: 'payments', region: 'in' },
  { id: 'paytm', name: 'Paytm', domains: ['paytm.com', 'paytm.in', 'paytmbank.com'], tokens: ['paytm'], keywords: ['paytmbank'], category: 'payments', region: 'in' },
  { id: 'npci', name: 'NPCI / BHIM UPI', domains: ['npci.org.in', 'bhimupi.org.in'], keywords: [], tokens: ['npci', 'bhim'], category: 'payments', region: 'in' },
  { id: 'sbi', name: 'State Bank of India', domains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com', 'sbicard.com'], brandTlds: ['sbi'], keywords: ['onlinesbi', 'yonosbi'], tokens: ['sbi', 'yono'], category: 'bank', region: 'in' },
  { id: 'hdfc', name: 'HDFC Bank', domains: ['hdfcbank.com', 'hdfc.com'], keywords: ['hdfcbank'], tokens: ['hdfc'], category: 'bank', region: 'in' },
  { id: 'icici', name: 'ICICI Bank', domains: ['icicibank.com'], keywords: ['icicibank'], tokens: ['icici'], category: 'bank', region: 'in' },
  { id: 'incometaxindia', name: 'Income Tax Department (India)', domains: ['incometax.gov.in', 'incometaxindia.gov.in'], keywords: ['incometax'], category: 'gov', region: 'in' },
  { id: 'jazzcash', name: 'JazzCash', domains: ['jazzcash.com.pk'], keywords: ['jazzcash'], category: 'payments', region: 'pk' },
  { id: 'easypaisa', name: 'Easypaisa', domains: ['easypaisa.com.pk'], keywords: ['easypaisa'], category: 'payments', region: 'pk' },
  { id: 'bkash', name: 'bKash', domains: ['bkash.com'], keywords: ['bkash'], category: 'payments', region: 'bd' },

  // ------------------------------------------------------------ Africa
  { id: 'mpesa', name: 'M-Pesa (Safaricom)', domains: ['safaricom.co.ke'], keywords: ['safaricom'], tokens: ['mpesa'], category: 'payments', region: 'ke' },

  // ------------------------------------------------------------ Latin America
  { id: 'nubank', name: 'Nubank', domains: ['nubank.com.br', 'nu.com.mx'], keywords: ['nubank'], category: 'bank', region: 'br' },
  {
    id: 'mercadopago',
    name: 'Mercado Pago / Mercado Libre',
    domains: ['mercadopago.com', 'mercadopago.com.br', 'mercadopago.com.ar', 'mercadopago.com.mx', 'mercadolibre.com', 'mercadolibre.com.ar', 'mercadolibre.com.mx', 'mercadolivre.com.br'],
    keywords: ['mercadopago', 'mercadolibre', 'mercadolivre'],
    category: 'payments',
    region: 'latam',
  },
  { id: 'correios', name: 'Correios', domains: ['correios.com.br'], keywords: ['correios'], category: 'delivery', region: 'br' },
  { id: 'itau', name: 'Itaú', domains: ['itau.com.br'], keywords: [], tokens: ['itau'], category: 'bank', region: 'br' },
  { id: 'bradesco', name: 'Bradesco', domains: ['bradesco.com.br'], keywords: ['bradesco'], category: 'bank', region: 'br' },
  { id: 'bancodobrasil', name: 'Banco do Brasil', domains: ['bb.com.br'], keywords: ['bancodobrasil'], category: 'bank', region: 'br' },

  // ------------------------------------------------------------ Southeast Asia
  { id: 'grab', name: 'Grab', domains: ['grab.com'], keywords: [], tokens: ['grab'], category: 'payments', region: 'sea' },
  {
    id: 'shopee',
    name: 'Shopee',
    domains: ['shopee.com', 'shopee.co.id', 'shopee.com.my', 'shopee.sg', 'shopee.ph', 'shopee.vn', 'shopee.co.th', 'shopee.tw', 'shopee.com.br'],
    ccTldVariants: true,
    keywords: ['shopee'],
    category: 'shopping',
    region: 'sea',
  },
  { id: 'gojek', name: 'Gojek', domains: ['gojek.com'], keywords: ['gojek'], category: 'payments', region: 'id' },
  { id: 'gcash', name: 'GCash', domains: ['gcash.com'], keywords: ['gcash'], boundaryKeywords: ['gcash'], category: 'payments', region: 'ph' },
];

/**
 * Domains that are probably official but that we could not confirm. They are
 * deliberately NOT treated as official. Kept here so reviewers can promote
 * them with a source.
 */
export const UNVERIFIED_BRAND_DOMAINS: Readonly<Record<string, readonly string[]>> = {
  // Registrant hidden in RDAP on 2026-12-03 and no vendor list found: left out until there is a source.
  adobe: ['adobedtm.com', 'behance.net'],
  sbi: ['sbi.bank.in'],
  hdfc: ['hdfc.bank.in'],
  icici: ['icici.bank.in'],
  mpesa: ['vodacom.co.tz', 'mpesa.vm.co.mz'],
  dana: ['dana.id'],
  ovo: ['ovo.id'],
  easypaisa: ['telenorbank.pk'],
};

/**
 * Words that, next to a brand name in a host name, suggest a sign-in or payment
 * lure ("paypal-login", "secure-appleid-verify").
 */
export const ACTION_WORDS: readonly string[] = [
  'login', 'log-in', 'logon', 'signin', 'sign-in', 'verify', 'verification', 'validate', 'secure', 'security', 'account',
  'accounts', 'update', 'confirm', 'support', 'help', 'helpdesk', 'billing', 'payment', 'pay', 'invoice', 'wallet',
  'recover', 'recovery', 'restore', 'unlock', 'locked', 'auth', 'authenticate', 'password', 'reset', 'service',
  'services', 'customer', 'refund', 'claim', 'bonus', 'gift', 'airdrop', 'giveaway', 'reward', 'connect', 'sync',
  'kyc', 'alert', 'notice', 'online', 'webmail', 'mail', 'portal', 'id', 'access', 'session', 'apps', 'office',
  'delivery', 'parcel', 'track', 'tracking', 'redelivery', 'fee', 'toll', 'tax', 'cancel', 'suspended', 'limited',
];
