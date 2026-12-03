# Roadmap

## 0.2 — harden what exists

- Independent evaluation: build a held-out corpus from public ClickFix/FileFix samples (Push, Microsoft, ESET write-ups), PhishTank/Phishing.Database URLs and ScamWeb (CC-BY-4.0) messages; report precision/recall separately from the in-house corpus.
- Python download-and-`exec` (`exec(urlopen(...))`): done in 0.1.15. Open: Node and Perl (`node -e "fetch(...).then(eval)"`).
- From the 0.1.15 research review, not yet done: brand typos inside hyphenated names and sub-domains (`amazn-verify`, `micorsoft-login`; Kintis et al., CCS 2017), measured on Tranco and the PhreshPhish train split before any claim; a link-free "account scare + urgency + click here" combination, tuned on the IMC25 dev half (the 28-point gap: urgency 10 + account threat 20 stays low); wrong-number openers ("is this Anna?") as a low feeder for the investment-scam combo; folding digits and symbols back to letters (`p4ypa1`) before matching. Candidate datasets whose licence must be confirmed first: Smishtank, SpamDam, the Super SMS Dataset.
- The held-out installer command that 0.1.15 started flagging (one of 50): needs a fourth installer set to study without spending the third.
- More decoders for `analyzeCommand`: base32, hex, gzip/deflate inside Base64, `-join`/`.Replace()` chains, variables assembled across lines.
- Generate the confusables table from Unicode `confusables.txt` (Unicode License) instead of the hand-picked subset.
- Native-speaker review of all non-English patterns and translations; add zh, ja, ko, vi, th, bn, sw page/message phrases.
- Expand the brand list with region owners (banks, wallets, telcos, government portals) using verified official domains; promote entries from `UNVERIFIED_BRAND_DOMAINS` only with a source.

## 0.3 — signals the consumers can supply

- Accept optional DOM/OS signals in contexts: "page wrote to the clipboard", "clipboard text came from a browser without HTML" (the signal ClipGuard uses), "foreground window is the Run dialog/terminal", "iframe overlays a sign-in form" (browser-in-the-browser).
- Redirect-chain input for `analyzeUrl` (list of hops observed by the extension) so wrappers and shorteners can be judged end-to-end without network access in the engine.
- An optional, opt-in reputation adapter interface (hash-prefix lists, local Bloom filters) kept outside the core package.

## 0.4 — agents

- Agent-oriented helpers: MCP tool-description and skill-file scanning for paste-and-run instructions and secret exfiltration prompts; a JSON-lines CLI mode for agent hooks.
- Rule export to JSON for non-JS consumers (Kotlin/Swift ports, Sigma-style sharing).

## Prior-art check (2026-11-26, quick GitHub search)

Found, all narrower than this engine:

- **clickfixed** (Rust, MIT-style): deterministic ClickFix command scoring with decoding of Base64/UTF-16/gzip/base32/hex and alerting to syslog/Jira/Slack/Wazuh — closest to `analyzeCommand`. Idea taken: more decoders (above).
- **ClipGuard** (Windows, MIT): flags browser-originated, text-only clipboard content when pasting into Run/cmd/PowerShell/Terminal. Idea taken: clipboard-format and foreground-window signals (0.3).
- **ClickFix Shield** (Rust), **PasteGuard** (uses a remote API), **ClickGrab** (offline URL-feed scanner), **win-def-clickfix** (predicts Defender verdicts), **ClickFix Mitigator** (browser extension): single-surface tools.
- QR tools (**QRTrust** PWA with PhishTank lookups, **Protect-Quishing**, **SecureQR**, various student projects): check the decoded URL only; none classify device-link codes, UPI/EMV payments, WalletConnect or OTP exports.
- No open-source library was found that combines command, device-code/OAuth-consent and QR-payload analysis in one embeddable on-device engine.

Sources: github.com/uday-kasturi/clickfixed, github.com/CertainlyP/ClipGuard, github.com/JosiahGolden/ClickFix_shield, github.com/Ryankapa/PasteGuard, github.com/MHaggis/ClickGrab, github.com/backdoorskid/win-def-clickfix, github.com/j0rd1s3rr4n0/ClickFixMitigator, github.com/kevinl95/qrtrust, github.com/KPMB1/Protect-Quishing, github.com/aish00625/SecureQR. Only README-level information was reviewed; activity and accuracy were not verified. A fuller sweep (F-Droid, GitLab, Codeberg) is still pending.

## Known gaps

See README "Limitations" and the `known` entries in `test/corpus.ts`.

## From the benchmarks (see BENCHMARKS.md)

Done in 0.1.3 to 0.1.5 (2026-12-03): PhreshPhish and CredData by script; stricter password and connection-string rules; official Google, Microsoft, Amazon, Citi, Capital One and Santander domains with sources; e-mail address and link inside a link; `secret.generic-key`; held-out ClickFix payloads (931, split by template), 2026 phishing links and legitimate e-mail links; two sets of legitimate install commands and 69 known installers; three command rules from missed ClickFix templates; web-archive links.

Open:

- **Legitimate installers:** done in 0.1.14 (`cmd.unlisted-installer`, medium): unseen honest installers rated high fell from 47 to 13 of 50 on a third, held-out set, with no ClickFix Observer payload lowered. Open: the 13 that stay high (bare addresses such as `pkgx.sh`, GitHub raw files, install word only in a folder); a fourth installer set before the next claim; the apps' own signal that the text came from a web page that wrote to the clipboard (0.3), which would let a medium installer from a "verify you are human" page be raised again.
- **ClickFix templates never flagged:** 11 of 44 in the unread half. Take a new slice (ClickFix Observer after 2026-12-02) as the next held-out set before reading these.
- `secret.generic-key` on the CredData test half adds 7 points of recall, not the 45 of the dev half: look at Token (48%), API (36%), Password (37%) and UUID (9%) there, tuning on the dev half only.
- Domains still without a source: `adobedtm.com`, `behance.net` (see `UNVERIFIED_BRAND_DOMAINS`).
- **Message rules catch about three real scam texts in ten** on IMC25 (0.1.13: 31.6%; see BENCHMARKS.md). Open, in order of use: (0) real honest Indian, French and Spanish bank and service SMS to measure the 0.1.12 and 0.1.13 rules on (56 hand-written ones stand in), and a way to tell a genuine "if this was not you, call <bank number>" card alert from the scam that copies it (in all languages); `msg.delivery-fee` also warns on an honest "could not be delivered, collect it at the post office" notice; (1) honest transactional SMS (bank, parcel, code notices) in Dutch, German and Italian: none is public, 45 hand-written ones stand in; a donated or self-collected set would settle it; (2) `msg.pay-other-name` was made low in 0.1.11 and medium only with an excuse (`msg.combo.pay-redirect`): honest false alarms on MOZ test 1.80% → 1.13%, but scam warnings 81% → 55%; check how the apps show low findings, and look for further second signals (a new sender, a first message) that would win back the lost scams; (3) a dataset that keeps the real links, to measure `msg.brand-link-mismatch` (IMC25 hides them); (4) the 5 honest web addresses the 0.1.10 brands flag on the test half, to be examined when that half is next retired; (5) Sparkasse and Volksbank need a list of local bank domains before they can be added; Postbank, Telekom, UniCredit and MB WAY are also not in the brand list; (6) Arabic (0 of 26 on the test half) and Hindi need more data than IMC25 holds; (7) one-time-code requests in Dutch, German and Italian, left out because "never share this code" warnings need a tested negation guard per language. Still unmeasured: withdrawal fee, safe account, bank coaching, task scams and app files from 0.1.6, and the Roman Urdu set on Zenodo (1,000 messages with honest ones, origin unclear).
- Whole-conversation check: a first version is in 0.1.7 (`msg.combo.long-con`), English-first. Open: romance stages without investment talk, chat-export formats (strip WhatsApp timestamps and names so that one speaker's lines can be told from the other's), more languages, and real chats to measure it.
- Support-scam pages (0.1.7) are unmeasured: collect page texts from public scam-page archives and honest security-vendor support pages.
- Perturbation suite for SMS (homoglyphs, invisible characters) and multilingual scam sets for per-language results.
- The legitimate e-mail links are from 2002–2003; a current source of newsletter and sign-in links is still missing.
