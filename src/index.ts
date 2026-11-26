// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * safetycatch-engine: the shared on-device detection engine of the SafetyCatch
 * suite. Every analyzer is synchronous, side-effect free, never throws, never
 * makes network calls and runs unchanged in browsers, MV3 service workers,
 * PWAs and Node.js.
 *
 * @packageDocumentation
 */

export type {
  AnalyzerName,
  AuthContext,
  DownloadContext,
  Finding,
  MessageChannel,
  MessageContext,
  PageContext,
  RiskLevel,
  SecretsVerdict,
  UrlContext,
  Verdict,
} from './types.ts';

export { ENGINE_VERSION } from './version.ts';

// Analyzers ---------------------------------------------------------------

/**
 * Check a link (before it is opened, or for the page currently shown).
 * Pass page context to enable brand-impersonation checks (password field plus a
 * brand name in the title on a site that brand does not own).
 *
 * @example
 * const v = analyzeUrl('https://paypa1-secure.example/login');
 * if (v.level === 'high' || v.level === 'critical') warn(v.findings[0]?.title);
 */
export { analyzeUrl } from './analyzers/url.ts';

/**
 * Check text before it is pasted into a terminal, PowerShell, the Windows Run
 * box or File Explorer (ClickFix, FileFix, InstallFix). Encoded payloads are
 * decoded and checked too.
 *
 * @example
 * analyzeCommand(clipboardText).level; // 'critical' for a disguised download-and-run
 */
export { analyzeCommand } from './analyzers/command.ts';

/**
 * Check the visible text of a page for "press Win+R, Ctrl+V, Enter to verify you
 * are human"-style instructions in 11 languages. Pass `{ url }` so instructions
 * on shared AI chats and other user-content sites are weighted up.
 */
export { analyzePageText } from './analyzers/page.ts';

/**
 * Check a sign-in URL for device-code phishing and OAuth consent phishing
 * (risky scopes, admin consent, throwaway redirect targets). Pass the referrer
 * when known.
 */
export { analyzeAuthFlow } from './analyzers/auth.ts';

/** Classify and explain a decoded QR payload (links, Wi-Fi, UPI/EMV/Pix payments, crypto, device-linking codes...). */
export { analyzeQrPayload } from './analyzers/qr.ts';

/**
 * Find secrets and personal data in text before it is pasted (for example into
 * an AI chat). Returns a verdict plus `redacted` text with `[REDACTED:<type>]` markers.
 */
export { scanSecrets } from './analyzers/secrets.ts';

/** Check a download: risky file types, disguised names, software from the wrong site, ad-click origin. */
export { analyzeDownload } from './analyzers/download.ts';

/** Check an SMS, chat or email message for scam patterns and check every link in it. */
export { analyzeMessage } from './analyzers/message.ts';

// Localisation --------------------------------------------------------------

/**
 * Translate a verdict's finding titles, details and advice. Supported:
 * en, es, fr, pt, ar, hi, ur, id (non-English are machine translations awaiting
 * native review). Missing strings fall back to English.
 */
export { localize, levelLabel, resolveLocale, SUPPORTED_LOCALES, translate } from './i18n/index.ts';

// Helpers -------------------------------------------------------------------

export {
  combineWeights,
  compareLevels,
  isAtLeast,
  isRiskLevel,
  LEVEL_THRESHOLDS,
  levelFromScore,
  levelRank,
  maxLevel,
  RISK_LEVELS,
} from './core/levels.ts';
export { registrableDomain } from './core/domain.ts';
export { decodePowerShellEncoded } from './core/encoding.ts';
export { punycodeDecode, toUnicodeHost } from './core/punycode.ts';
export { isMixedScript, skeleton } from './core/confusables.ts';
export { extractUrls, type ExtractUrlsOptions, type FoundUrl } from './core/urls.ts';
export { MAX_INPUT_CHARS } from './core/text.ts';
export { listRules, type RuleInfo } from './rules/catalog.ts';
export type { ScanSecretsOptions } from './analyzers/secrets.ts';

// Data tables and pre-filters (0.1.1) ------------------------------------------

/** Which sign-in flow a URL starts (device code, OAuth consent, admin consent), without scoring. */
export { matchAuthEndpoint, type AuthEndpointMatch } from './analyzers/auth.ts';
/** The user-content platform a host and path belong to, if any (shared AI chats, site builders, file hosts...). */
export { platformOf } from './core/brand-match.ts';
/** Frozen copies of the engine's tables, for cheap pre-filters in consumers. */
export {
  AD_CLICK_HOSTS,
  BRANDS,
  DEVICE_CODE_ENDPOINTS,
  FIRST_PARTY_CLIENTS,
  FREE_EMAIL_DOMAINS,
  KNOWN_INSTALLERS,
  MESSAGE_HOSTS,
  OAUTH_ENDPOINTS,
  PLATFORMS,
  REDIRECTORS,
  RISKY_TLDS,
  SCOPE_RISKS,
  SHORTENERS,
} from './rules/tables.ts';
export type { Brand } from './rules/brands.ts';
export type { Platform } from './rules/platforms.ts';
export type { DeviceCodeEndpoint, OAuthEndpoint, ScopeRisk } from './rules/auth.ts';
