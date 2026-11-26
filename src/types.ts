// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Public types of actionguard-engine. These are part of the stable API that
 * the browser extension, phone PWA, desktop clipboard guard and agent CLI
 * import. Additive changes only; anything else is a major version bump.
 */

/**
 * Severity scale shared by the whole ActionGuard suite, from least to most
 * severe. `safe` means "no warning signs found", never "guaranteed safe".
 */
export type RiskLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';

/** Names of the analyzers. Each verdict says which analyzer produced it. */
export type AnalyzerName =
  | 'url'
  | 'command'
  | 'page'
  | 'auth'
  | 'qr'
  | 'secrets'
  | 'download'
  | 'message';

/** One reason behind a verdict. */
export interface Finding {
  /** Stable rule id, for example `cmd.ps.encoded`. Safe to use in allowlists and telemetry-free stats. */
  ruleId: string;
  /** How serious this single finding is on its own. */
  severity: RiskLevel;
  /** Short plain-language headline (English unless the verdict was passed through {@link localize}). */
  title: string;
  /** One or two sentences: what we saw and why it is risky. */
  detail: string;
  /** Message-catalog key used by {@link localize}. Equal to `ruleId` for built-in rules. */
  messageKey?: string;
  /**
   * The matching text, sanitised for display: invisible and bidi-control characters are shown as
   * `<U+XXXX>` and the value is shortened. Never contains a full secret.
   */
  evidence?: string;
  /** `[start, end)` UTF-16 offsets into the analysed input (after truncation), when known. */
  span?: [number, number];
  /**
   * Values interpolated into `title`/`detail` (for example `{ brand: 'PayPal' }`).
   * Kept so {@link localize} can re-render the message in another language.
   * Addition to the original API sketch; optional and safe to ignore.
   */
  params?: Record<string, string>;
}

/** The result of one analysis. */
export interface Verdict {
  analyzer: AnalyzerName;
  /** Overall level. Never lower than the most severe finding. */
  level: RiskLevel;
  /** 0-100 combined risk score. See README "Scoring". */
  score: number;
  /** Findings sorted from most to least severe. */
  findings: Finding[];
  /** What the person should do next, most important first (at most 4 items). */
  advice: string[];
  /** True when the input was longer than the analyzer limit and only the first part was checked. */
  truncated?: boolean;
  /**
   * Analyzer-specific details (parsed host, QR payload type, OAuth scopes...).
   * `meta.incomplete === true` means the analysis failed part-way: show a neutral
   * "could not check" state, never "safe".
   */
  meta?: Record<string, unknown>;
}

/** Optional page context for {@link analyzeUrl}. */
export interface UrlContext {
  /** `document.title` of the page at this URL. */
  pageTitle?: string | undefined;
  /** Visible page text (it is capped internally). */
  pageText?: string | undefined;
  /** True when the page shows a password input. */
  hasPasswordField?: boolean | undefined;
  /** The page that linked here, if known. */
  referrer?: string | undefined;
}

/** Context for {@link analyzePageText}. */
export interface PageContext {
  /** URL of the page the text came from. */
  url?: string | undefined;
}

/** Context for {@link analyzeAuthFlow}. */
export interface AuthContext {
  /** The page that sent the person to this sign-in URL, if known. */
  referrer?: string | undefined;
  /**
   * Where the URL was found, when it did not come from a web page (0.1.1):
   * `'message'` (SMS, chat or email) or `'qr'` (a scanned QR code). A device-code
   * link from either source was made by someone else and is rated high.
   */
  via?: 'message' | 'qr' | undefined;
}

/** Context for {@link analyzeDownload}. */
export interface DownloadContext {
  /** Final URL the file is downloaded from (may be `data:` or `blob:`). */
  url: string;
  /** Referrer of the download request, if known. */
  referrer?: string | undefined;
  /** URL of the page where the download was started, if known. */
  pageUrl?: string | undefined;
}

/** Where a message came from. */
export type MessageChannel = 'sms' | 'whatsapp' | 'telegram' | 'email' | 'social' | 'other';

/** Context for {@link analyzeMessage}. */
export interface MessageContext {
  /** Sender as shown to the person: phone number, email address, or display name. */
  sender?: string | undefined;
  channel?: MessageChannel | undefined;
}

/** Result of {@link scanSecrets}: a verdict plus the input with secrets replaced by `[REDACTED:<type>]`. */
export type SecretsVerdict = Verdict & { redacted: string };
