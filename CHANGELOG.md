# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Switched from npm to pnpm 11 (`packageManager: pnpm@11.29.0`, `pnpm-lock.yaml`). pnpm keeps one shared copy of each package on disk and hard-links it into every project, which cut the suite's dependency footprint on a development PC. pnpm 11 is used because it is plain JavaScript; pnpm 12 ships an unsigned native executable. Dependency install scripts are not allowed to run (`pnpm-workspace.yaml`). Package scripts chain with `node --run`.
- CI uses `pnpm/action-setup` and current pinned versions of `actions/checkout` and `actions/setup-node`.

## [0.1.1] - 2026-11-26

Fix round for the 21 issues reported by the seven tools that use the engine (suite `docs/ENGINE-FEEDBACK.md`). The public API is unchanged; everything new is additive.

### Changed (performance)

- Cold start (issues 1, 7, 12): phrase patterns are compiled lazily on first use and no longer use Unicode-property classes (`\p{L}` cost about 7 ms per regex in V8); script tables replace `\p{Script=…}` lookups; `notAfter` rules no longer rebuild regexes on every call. The package entry point is now a single bundled ES module (`dist/actionguard-engine.js`) and the CLI is bundled too. Fresh Node process, dist build: import 370 ms → 40–60 ms, first `analyzeMessage` 700 ms → about 50 ms, first `analyzePageText` 410 ms → about 25 ms, import plus first call of all analyzers 2.3 s → about 0.25 s.

### Added

- `qr.dangerous-link`: `javascript:`, `vbscript:`, `data:`, `file:`, `search-ms:` and other handler payloads in QR codes are high or critical (issue 2).
- `analyzeMessage` runs `analyzeAuthFlow` on every link (device-code links in messages are high) and classifies app links (`tg://login`, `sgnl://linkdevice`, `upi:`, `wc:` …) like QR payloads, listed in `meta.appLinks` (issues 3, 4). `extractUrls(text, limit, { appLinks: true })` returns them with `kind: 'app'`.
- `AuthContext.via: 'message' | 'qr'` and rule `auth.device-code.from-qr`.
- Command rules `cmd.sensitive-file`, `cmd.credential-dump`, `cmd.combo.credential-exfil` (credential files, keys, wallets or browser profiles sent to the network are critical; issue 10) and `cmd.combo.hidden-encoded` (hidden window plus encoded command is high even when the payload looks harmless; short `-EncodedCommand` values are now decoded; issue 17).
- Page rules `page.download-run`, `page.bypass-warning`, `page.combo.download-lure` (issue 13). Download-and-run steps are context only (low), also on user-content platforms such as GitHub Pages, Google Sites, Vercel or shared AI chats. The combo is high only with a real lure signal: a warning bypass ("Run anyway", "More info" on the SmartScreen box, turning off antivirus, Defender or SmartScreen), fake-fix framing ("to fix this error", "your browser/player is out of date", "update required"), or ClickFix key steps (opening Run, Terminal or File Explorer plus a paste step). "Never turn off your antivirus" and "If your browser is out of date, …" do not count. `page.ugc-host` and `page.download-run` weigh 10.
- `secret.bearer-token` for opaque `Authorization: Bearer/Token/Basic` values (issue 9).
- `scanSecrets(text, { redactMinSeverity })` (issue 15).
- Brand findings carry `params.official`; verdicts carry `meta.brand = { id, name, officialDomains }` (issue 14).
- Exported frozen tables `PLATFORMS`, `SHORTENERS`, `REDIRECTORS`, `RISKY_TLDS`, `MESSAGE_HOSTS`, `AD_CLICK_HOSTS`, `FREE_EMAIL_DOMAINS`, `BRANDS`, `DEVICE_CODE_ENDPOINTS`, `OAUTH_ENDPOINTS`, `SCOPE_RISKS`, `FIRST_PARTY_CLIENTS`, `KNOWN_INSTALLERS`, and helpers `platformOf`, `matchAuthEndpoint` (issue 18).
- QR advice keys `advice.qr.dont-open`, `advice.qr.caution` (translated) (issue 6).
- Cold-start test (fresh Node process) and regression tests for every issue.

### Fixed

- Official multi-domain brands no longer trigger brand findings (`githubcopilot.com`, `github.blog`, `amazoncognito.com`, `awsapps.com`, `sharepointonline.com`, `hotmail.<cc>`, …) (issue 8).
- Plain http plus an unusual port can no longer reach high: URL verdicts without a high finding are capped at medium, and `url.insecure-http` is not counted again next to `url.password-insecure` (issue 16).
- `cmd.fake-verification-text` is low on its own; with any command it still triggers the critical ClickFix combo (issue 19).
- `analyzeCommand` caps verdicts resting only on `url.*` findings at medium and marks bare links with `meta.bareLink` (issue 20).
- Finding params are clean values (`amount: '0.01'`, `payee: 'Tea Stall'`, `ext: 'exe'`, `kind: 'lookalike-chars'`), trimmed and without glued punctuation. Optional fragments with their own spacing live in template-only params ending in `Text` (`amountText: ' (amount 20 INR)'`, `cityText: ' in SAO PAULO'`, `referrerText`, `domainText`, `kindText`, `securityText`, …), so text renders as "Tea Stall (amount 20 INR)" and "LOJA EXEMPLO in SAO PAULO" in every locale, with no empty brackets when a value is missing (issue 5).
- QR verdicts for non-links no longer advise about "this link" (issue 6).
- Redacting a quoted value keeps the quotes, so redacted JSON stays valid (issue 9).
- `translate()` keeps unfilled `{placeholders}` visible; `localize()` keeps the complete English text when a translation would need a missing value (issue 21).
- Turkish dotted capital İ now matches lower-case patterns.
- README documents what `extractUrls` returns (issue 11).

## [0.1.0] - 2026-11-26

### Added

- Public API: `analyzeUrl`, `analyzeCommand`, `analyzePageText`, `analyzeAuthFlow`, `analyzeQrPayload`, `scanSecrets`, `analyzeDownload`, `analyzeMessage`, `localize`, `ENGINE_VERSION`, plus helpers (`registrableDomain`, `decodePowerShellEncoded`, `maxLevel`, `listRules`, …).
- Declarative rule set (CC-BY-4.0) covering ClickFix/FileFix commands, multilingual paste-and-run page instructions, device-code and OAuth consent phishing, URL look-alikes and trusted-platform lures, QR payloads (device linking, UPI, EMVCo/Pix, crypto, WalletConnect, OTP), secrets and personal data, risky downloads and scam messages.
- Noisy-OR scoring with combo rules that absorb their components; documented level thresholds.
- Message catalogs: English plus machine-translated es, fr, pt, ar, hi, ur, id.
- `actionguard` CLI with JSON output, localisation and exit codes.
- ESM build with type declarations and single-file browser bundles (ESM and IIFE).
- Test suite with per-rule positive/negative cases, labelled attack and false-positive corpus, fuzzing, ReDoS bait and timing tests; `npm run bench`.
