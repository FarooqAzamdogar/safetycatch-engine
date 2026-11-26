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
  /** Real labels that look like typos of this brand but are something else. */
  readonly notTyposquats?: readonly string[];
  readonly category: 'tech' | 'email' | 'social' | 'shopping' | 'payments' | 'bank' | 'crypto' | 'delivery' | 'gaming' | 'media' | 'gov';
  /** ISO region code for regional brands; absent for global ones. */
  readonly region?: string;
}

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
    ],
    brandTlds: ['google', 'youtube', 'gmail', 'android', 'chrome', 'goog'],
    ccTldVariants: true,
    officialTenants: ['google.github.io'],
    keywords: ['google', 'gmail', 'youtube', 'googledrive', 'googledocs'],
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
    ],
    brandTlds: ['amazon', 'aws'],
    ccTldVariants: true,
    keywords: ['amazon', 'primevideo', 'amazonprime', 'awsapps'],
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
    domains: ['dhl.com', 'dhl.de'],
    ccTldVariants: true,
    keywords: [], tokens: ['dhl'],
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
  { id: 'citi', name: 'Citi', domains: ['citi.com', 'citibank.com', 'citigroup.com'], keywords: ['citibank'], tokens: ['citi'], category: 'bank', region: 'us' },
  { id: 'capitalone', name: 'Capital One', domains: ['capitalone.com'], keywords: ['capitalone'], category: 'bank', region: 'us' },
  { id: 'amex', name: 'American Express', domains: ['americanexpress.com', 'aexp.com'], keywords: ['americanexpress'], tokens: ['amex'], category: 'bank' },
  { id: 'barclays', name: 'Barclays', domains: ['barclays.co.uk', 'barclays.com', 'barclaycard.co.uk'], brandTlds: ['barclays', 'barclaycard'], keywords: ['barclays', 'barclaycard'], category: 'bank', region: 'gb' },
  { id: 'hsbc', name: 'HSBC', domains: ['hsbc.co.uk', 'hsbc.com', 'hsbc.com.hk'], brandTlds: ['hsbc'], ccTldVariants: true, keywords: [], tokens: ['hsbc'], category: 'bank' },
  { id: 'lloyds', name: 'Lloyds Bank', domains: ['lloydsbank.com', 'lloydsbank.co.uk', 'lloydsbankinggroup.com'], keywords: ['lloydsbank'], tokens: ['lloyds'], category: 'bank', region: 'gb' },
  { id: 'natwest', name: 'NatWest', domains: ['natwest.com'], keywords: ['natwest'], category: 'bank', region: 'gb' },
  { id: 'santander', name: 'Santander', domains: ['santander.co.uk', 'santander.com', 'santander.com.br', 'santander.es'], ccTldVariants: true, keywords: ['santander'], category: 'bank' },
  { id: 'halifax', name: 'Halifax', domains: ['halifax.co.uk'], keywords: ['halifax'], category: 'bank', region: 'gb' },
  { id: 'monzo', name: 'Monzo', domains: ['monzo.com', 'monzo.me'], keywords: [], tokens: ['monzo'], category: 'bank', region: 'gb' },
  { id: 'revolut', name: 'Revolut', domains: ['revolut.com', 'revolut.me'], keywords: ['revolut'], category: 'bank' },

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
  { id: 'gcash', name: 'GCash', domains: ['gcash.com'], keywords: ['gcash'], category: 'payments', region: 'ph' },
];

/**
 * Domains that are probably official but that we could not confirm. They are
 * deliberately NOT treated as official. Kept here so reviewers can promote
 * them with a source.
 */
export const UNVERIFIED_BRAND_DOMAINS: Readonly<Record<string, readonly string[]>> = {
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
