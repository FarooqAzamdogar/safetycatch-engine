# Threat model: safetycatch-engine

## What the engine protects

People (and their AI agents) at the moment they are about to take a risky action: paste a command, enter a device code, approve an OAuth consent, scan a QR code, type a password, open a download, act on a message, or paste secrets into an AI chat. The engine's job is to recognise the action pattern and explain the risk in plain language. It is one layer; reputation lists, browser and OS protections, and identity-provider policies are others.

## Assets

- The user's accounts and sessions (Microsoft, Google, banks, messaging apps, crypto wallets).
- The user's device (infostealers delivered by paste-and-run, fake installers, sideloaded apps).
- Secrets the user handles (API keys, passwords, card numbers, seed phrases).
- The user's trust in the warnings (false alarms erode it; a false "safe" is worse).
- The content being analysed, which is private and must never leave the device.

## Attackers and what they control

| Attacker | Controls | Examples |
|---|---|---|
| Phishing / ClickFix page operator | Page text, clipboard contents, URL, title, redirects, hosting (often trusted platforms) | Fake CAPTCHA with Win+R steps, FileFix path disguise, LLM share-page lures, AiTM relay kits |
| Scam message sender | Message text, links, sender display name/address | Toll and parcel smishing, "Hi Mum", OTP theft, consent-phishing emails |
| Malicious QR author | Payload bytes | WhatsApp/Signal device-link codes, UPI "refund" codes, WalletConnect drainers |
| Malvertiser / fake download site | File name, download URL, ad referrer | ChromeSetup.exe from a look-alike site, `invoice.pdf.exe`, RLO names |
| An adversary who reads this source | Knowledge of every rule | Writes payloads that avoid the patterns |

All inputs are treated as hostile: they may be huge, malformed, contain invisible or bidi characters, lone surrogates, or text crafted to make regular expressions backtrack.

## Trust boundaries

1. **Input → engine.** Everything passed to an analyzer is untrusted. Inputs are coerced to strings, capped at 100,000 characters (`truncated` is reported) and never evaluated.
2. **Engine → UI.** Evidence and interpolated values come from the attacker. They are sanitised (`<U+XXXX>` markers for invisible and bidi characters, control characters dropped, length-limited); RTL translations isolate them with FSI/PDI so a domain cannot reorder the warning. Consumers must still render with `textContent`, never `innerHTML`.
3. **Engine → network.** There is none. No fetches, DNS lookups or telemetry; all data is bundled.

## Security properties

- Analyzers never throw; internal errors yield `meta.incomplete: true` and level `low` (never `safe`).
- No `eval`, `new Function` or dynamic code. Decoded payloads are analysed as text only.
- Regular expressions are written to be linear (bounded gaps, no nested unbounded quantifiers), linted in tests, and timed against backtracking bait on 100 KB inputs.
- Recursion (decoded payloads, embedded URLs, links in messages) is depth-limited.
- Secrets are masked in evidence; `redacted` output never contains a detected secret.

## In scope

Paste-and-run commands, ClickFix-style page instructions, device-code and OAuth consent flows, URL look-alikes and trusted-platform lures, QR payloads, downloads, scam messages, secrets in pastes, robustness against hostile input, localisation of warnings.

## Out of scope (handled elsewhere or not at all)

- Reputation and blocklists, live page fetching, redirect resolution, sandboxing or executing payloads.
- DOM-level signals (clipboard writes, hidden elements, iframes, browser-in-the-browser windows, pixel streaming) — the extension must collect these.
- Malware on an already infected device, kernel or OS compromise, and attacks on the consumer apps themselves.
- Voice and video deepfakes, images and attachments (OCR of screenshots is a consumer concern).
- Determined evasion by an attacker who tailors payloads to these public rules; the rules raise the cost of attacks, they do not make them impossible.

## Residual risks

- **False negatives:** novel obfuscation, unlisted brands, new LOLBins, languages without patterns.
- **False positives:** security articles, IT tutorials and developer commands; mitigated by component/combo scoring, the official-installer allowlist and the educational cap, and measured by the false-positive corpus.
- **Stale data:** brand domains and platform lists change; they are versioned with the engine.
