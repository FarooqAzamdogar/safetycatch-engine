# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-26

### Added

- Public API: `analyzeUrl`, `analyzeCommand`, `analyzePageText`, `analyzeAuthFlow`, `analyzeQrPayload`, `scanSecrets`, `analyzeDownload`, `analyzeMessage`, `localize`, `ENGINE_VERSION`, plus helpers (`registrableDomain`, `decodePowerShellEncoded`, `maxLevel`, `listRules`, …).
- Declarative rule set (CC-BY-4.0) covering ClickFix/FileFix commands, multilingual paste-and-run page instructions, device-code and OAuth consent phishing, URL look-alikes and trusted-platform lures, QR payloads (device linking, UPI, EMVCo/Pix, crypto, WalletConnect, OTP), secrets and personal data, risky downloads and scam messages.
- Noisy-OR scoring with combo rules that absorb their components; documented level thresholds.
- Message catalogs: English plus machine-translated es, fr, pt, ar, hi, ur, id.
- `actionguard` CLI with JSON output, localisation and exit codes.
- ESM build with type declarations and single-file browser bundles (ESM and IIFE).
- Test suite with per-rule positive/negative cases, labelled attack and false-positive corpus, fuzzing, ReDoS bait and timing tests; `npm run bench`.
