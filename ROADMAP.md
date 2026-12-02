# Roadmap

## 0.2 — harden what exists

- Independent evaluation: build a held-out corpus from public ClickFix/FileFix samples (Push, Microsoft, ESET write-ups), PhishTank/Phishing.Database URLs and ScamWeb (CC-BY-4.0) messages; report precision/recall separately from the in-house corpus.
- Python/Node/Perl download-and-`exec` one-liners (`exec(urlopen(...))`, `node -e "fetch(...).then(eval)"`) — a known miss in the corpus.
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

Done in 0.1.3 (2026-12-03): PhreshPhish and CredData run by script; stricter `secret.password-assignment` and `secret.connection-string`; `url.executable-path` and unknown-brand-domain false alarms; official Google and Microsoft domains with sources; translations of the 0.1.2 message rule.

Open:

- New link rules for an e-mail address inside a link (fragment, query, end of path) and a full link inside the path. PhreshPhish train split: fragment 0 benign / 763 phishing, query 0 / 510, path 13 / 55, link in path 0 / 11. Needs a benign source with newsletter, unsubscribe and sign-in links first (`login_hint=` and similar are normal), then a fresh held-out run.
- Entropy-based detection of unformatted keys and tokens (CredData "Key" 4%, "Token" 16%, "Secret" 18% found).
- More official domains, one source each: `images-amazon.com` and other Amazon and Adobe infrastructure, `google.org`, `santanderbank.com`, `citibankonline.com`, `capitaloneshopping.com`.
- Collect a held-out ClickFix slice after 2026-02 (ClickGrab, URLhaus) and a labelled set of legitimate paste-to-install one-liners; six held-out payloads are too few.
- Perturbation suite for SMS (homoglyphs, invisible characters) and multilingual scam sets for per-language results.
- The next published accuracy numbers need data no rule has been checked against: the present test sets have now been run twice.
