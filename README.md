# safetycatch-engine

The shared, on-device detection engine of the **SafetyCatch** suite. It checks the *step an attack needs you to take* — pasting a command, typing a device code, approving an OAuth consent, scanning a "link device" QR code, signing in on a look-alike or trusted-platform page, opening a disguised download, answering a scam text — and explains each warning in plain language.

It is a pure TypeScript library with one small runtime dependency. The same build runs unchanged in browser content scripts, Manifest V3 service workers, PWAs and Node.js. A small CLI (`safetycatch`) is included.

- **Who it is for:** the SafetyCatch browser extension, phone PWA, desktop clipboard guard and AI-agent CLI, and anyone building protective tools for ordinary people.
- **Status:** 0.1.15, not yet published to npm. API is stable within 0.x (additive changes only).
- **Measured accuracy:** on public data, held out and run once after the rules were frozen, warnings are rarely wrong (false-positive rates 0.1-0.5%) but most attacks are not warned about (for example 24% of smishing texts, 8% of phishing links from the link alone, 28% of the credentials labelled in CredData source files, where two loose rules also brought precision down to 41%). 0.1.3 fixed false alarms found by that run (on a second run of the same data: PhreshPhish false alarms 0.26% → 0.11% with 7% of phishing links flagged; CredData precision 41% → 72% with 25% found). 0.1.4 was first checked on data no rule had seen: 93% of 931 fresh ClickFix commands are flagged (66% of the 76 distinct templates), 19% of 17,801 phishing links reported in 2026, 0.04% of links from legitimate e-mail, but also 19 of 60 legitimate install commands. Its new key and token rule raises CredData recall on the test half from 34% to 41%. Full results, method and limits: [BENCHMARKS.md](BENCHMARKS.md). Speed and size on a low-end-class laptop: [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Install

The suite consumes the engine from a sibling folder:

```bash
cd safetycatch-engine
pnpm install --frozen-lockfile
pnpm run build          # emits dist/ (ESM + .d.ts) and the browser bundles
```

Then, in a consumer project's `package.json`:

```json
{ "dependencies": { "safetycatch-engine": "link:../safetycatch-engine" } }
```

```ts
import { analyzeUrl, analyzeCommand, localize } from 'safetycatch-engine';
```

Single-file browser bundles (no build step needed in the consumer):

| Import path | File | Format |
|---|---|---|
| `safetycatch-engine` | `dist/safetycatch-engine.js` + `dist/index.d.ts` | single readable ES module (since 0.1.1; since 0.1.2 `dist/` holds only the bundles and the `.d.ts` type declarations) |
| `safetycatch-engine/browser` | `dist/safetycatch-engine.browser.js` | single ES module, minified (0.1.2) |
| `safetycatch-engine/browser-iife` | `dist/safetycatch-engine.browser.iife.js` | classic script, global `SafetyCatchEngine` (for MV3 content scripts), minified (0.1.2) |

Requirements: Node.js ≥ 22.18 for the CLI and tests; any browser with ES2022 and RegExp look-behind / Unicode property escapes (Chrome 64+, Firefox 78+, Safari 16.4+).

## Quick start

```ts
import { analyzeCommand, analyzeUrl, analyzeQrPayload, localize } from 'safetycatch-engine';

const v = analyzeCommand(clipboardText);
if (v.level === 'high' || v.level === 'critical') {
  showWarning(v.findings[0]?.title, v.advice);      // plain-language text
}

analyzeUrl('https://paypa1.com/signin').level;        // 'high'  (look-alike of PayPal)
analyzeQrPayload('tg://login?token=…').level;          // 'critical' (links a device to your account)
localize(v, 'es').advice[0];                          // 'No pegues ni ejecutes este comando.'
```

Every analyzer is **synchronous, never throws, never makes network calls**, caps its input at 100,000 characters (`verdict.truncated` is set when it cut) and returns a `Verdict`.

**Start-up cost (0.1.2).** Importing the package takes about 35–45 ms in Node and the first call of any analyzer about 3–22 ms (later calls under 1 ms at the 95th percentile on typical input; see [docs/PERFORMANCE.md](docs/PERFORMANCE.md)). Phrase patterns are compiled lazily, once, the first time their analyzer runs; no Unicode-property regular expressions are built at import. (0.1.0 needed about 0.4 s to import and up to 0.7 s for the first `analyzeMessage`/`analyzePageText` call.)

## API reference

```ts
type RiskLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';

interface Finding {
  ruleId: string;          // stable id, e.g. 'cmd.ps.encoded'
  severity: RiskLevel;     // severity of this finding alone
  title: string;           // plain-language headline
  detail: string;          // what we saw and why it matters
  messageKey?: string;     // catalog key (= ruleId for built-in rules)
  evidence?: string;       // sanitised excerpt (invisible/bidi chars shown as <U+XXXX>); never a full secret
  span?: [number, number]; // [start, end) offsets into the analysed input, when known
  params?: Record<string, string>; // clean values for title/detail (amount: '0.01'); keys ending in "Text" are template-only fragments with their own spacing (amountText: ' (amount 0.01 BTC)')
}

interface Verdict {
  analyzer: 'url' | 'command' | 'page' | 'auth' | 'qr' | 'secrets' | 'download' | 'message';
  level: RiskLevel;        // never below the most severe finding
  score: number;           // 0-100
  findings: Finding[];     // most severe first, at most 50
  advice: string[];        // what to do next, at most 4 lines
  truncated?: boolean;
  meta?: Record<string, unknown>; // analyzer details; meta.incomplete === true means "could not check"
}
```

| Function | What it checks | Notable `meta` |
|---|---|---|
| `analyzeUrl(url, ctx?: { pageTitle?, pageText?, hasPasswordField?, referrer? })` | Dangerous schemes (`javascript:`, `data:text/html`, `file:`, `search-ms:`…), IP and disguised numeric hosts, `user@host` trick, punycode homographs (mixed scripts, whole-script confusables, brand look-alikes), typosquats and brand names in sub-domains, paths and free-hosting tenants (70 brands with their official domains), risky TLDs (light), shorteners, open redirectors (Google, Facebook, Bing, Safe Links/Proofpoint unwrapped…), Google Translate proxies, **trusted-platform lures** (shared ChatGPT/Claude/Gemini/Copilot chats, Notion, Google Docs/Forms/Sites, Pages/Workers/Vercel/Netlify/GitHub Pages, IPFS, tunnels, Azure Blob…), copied identity-provider sign-in paths (AiTM kits). With `hasPasswordField`: brand impersonation by title/text, password forms on user-content hosts or plain http. | `host`, `domain`, `hostUnicode`, `officialBrand`, `platform`, `unwrapped` |
| `analyzeCommand(text)` | Paste-and-run payloads (ClickFix, FileFix, InstallFix): PowerShell (`-EncodedCommand` decoded and re-analysed, hidden windows, `iex`, web requests, WebClient, Base64, XOR, char codes, backtick/format/env obfuscation, reflection loading, Defender/AMSI tampering), Windows LOLBins (`mshta`, `rundll32`, `regsvr32 /i:`, `certutil -urlcache`, `bitsadmin`, remote `msiexec`, `conhost --headless`, `finger`, `forfiles`, script hosts, WebDAV/UNC paths, DNS payloads), macOS/Linux (`curl … \| sh`, `bash -c "$(curl …)"`, `base64 -d \| sh`, reading credential files, SSH/cloud keys, wallets or browser profiles and sending them to the network (0.1.1), `osascript` password prompts, quarantine removal, Gatekeeper, keychain, `/dev/tcp`, reverse shells, destructive commands), fake "I am not a robot" text, whitespace/blank-line padding, fake file-path comments, invisible characters, blockchain (EtherHiding) fetches, paste-site downloads. Official installer one-liners (rustup, Homebrew, nvm, Bun, uv, Claude Code…) are reported as **low**; other projects' install scripts with a plain install address (`https://get.<project>…`, `…/install.sh`) and nothing else suspicious as **medium** (0.1.14). | `urls`, `decodedPayloads`, `knownInstaller`, `unlistedInstaller` |
| `analyzePageText(text, ctx?: { url? })` | ClickFix-style instructions: Win+R / Run box, Win+X / Terminal (Admin), Ctrl+V, Enter, macOS Terminal / Cmd+Space, File Explorer address bar, "verify you are human", fake errors, copy buttons, ConsentFix "copy the address bar", and (0.1.1) "download and run this file" instructions and "Run anyway / turn off your antivirus" warning bypasses — in en, es, fr, de, pt, it, ru, tr, id, ar, hi. Commands shown on the page are run through `analyzeCommand`. Shared AI chats and other user-content hosts (via `ctx.url`) are reported as context (low); together with paste-and-run steps they make it high. Download-and-run steps alone stay low; with a warning bypass, a fake fix or update ("your browser is out of date", "update required") or ClickFix key steps they are high (`page.combo.download-lure`). Pages that read like research articles are capped at medium. | `embeddedCommand`, `platform` |
| `analyzeAuthFlow(url, ctx?: { referrer? })` | **Device-code flows** (Microsoft `microsoft.com/devicelogin`, `aka.ms/devicelogin`, `login.microsoftonline.com/…/deviceauth`, `login.live.com/oauth20_remoteconnect.srf`, GitHub, Google, AWS SSO, Okta, Auth0): medium alone, high when pre-filled or reached from webmail/chat or an unrelated site. **OAuth consent** (Microsoft, Google, GitHub, Slack, Dropbox, Discord): ~100-entry risky-scope table (Mail.ReadWrite, Mail.Send, Files.ReadWrite.All, Directory.ReadWrite.All, `https://mail.google.com/`, full Drive, `repo`, `admin:org`, `workflow`…), `offline_access` combos, admin consent, `prompt=consent`, implicit tokens, redirect URIs on throwaway hosts, Azure CLI/Office first-party clients ("ConsentFix"). | `flow`, `provider`, `scopes`, `clientId`, `redirectUri` |
| `analyzeQrPayload(payload)` | Web links (URL + auth checks), Wi-Fi (open/WEP/enterprise), UPI (`upi://pay`, "refund"/"cashback" notes, mandates), EMVCo merchant QR incl. Pix with CRC check, crypto URIs (bitcoin, ethereum `approve`, Solana Pay transaction requests), WalletConnect, `otpauth://` and authenticator exports, **device-linking codes** (WhatsApp Web, Signal, Telegram, Discord, Steam) = critical, `tel:`/`sms:`/`mailto:`, app-store, `intent://`, `itms-services://`, APK and `.mobileconfig` downloads, plain text (checked as a message). Since 0.1.1, `javascript:`, `data:`, `file:` and `search-ms:` payloads are rated high or critical (`qr.dangerous-link`) and device-code links reached from a QR code are high. | `type`, `wifi`, `upi`, `emv`, `crypto`, `url` |
| `scanSecrets(text)` → `Verdict & { redacted }` | Private keys, AWS, GitHub, GitLab, OpenAI, Anthropic, Google, Stripe, Slack, SendGrid, npm, PyPI, Hugging Face, Discord, Telegram, Azure storage keys, JWTs, connection strings, `password=`-style assignments (placeholders ignored), wallet seed phrases (heuristic), payment cards (Luhn + network prefix), IBAN (mod-97), US SSN, Aadhaar (Verhoeff), Pakistani CNIC, emails and phone numbers (low). `redacted` replaces each with `[REDACTED:<type>]`. | `counts`, `redactions` |
| `analyzeDownload(fileName, ctx: { url, referrer?, pageUrl? })` | Risky types (scripts/shortcuts high; programs, disk images, APKs medium/high; macro documents; archives low), double extensions, right-to-left override, look-alike extensions, ~55 popular programs from a non-official site, anonymous file hosts and Discord CDN, ad-click referrers (`gclid`, `googleadservices.com`…), invoice-style lure names, cracks/keygens/cheats, password-in-name archives, HTML smuggling (`blob:`/`data:`), plain-http programs. | `extension`, `category`, `software`, `platform` |
| `analyzeMessage(text, ctx?: { sender?, channel? })` | Urgency, account scares, parcel/toll/tax/prize stories, one-time-code requests (negation-aware), gift cards, crypto, wire transfers, "Hi Mum, new number", money requests, job and investment scams, authority threats ("digital arrest"), remote-access apps, credential requests, move-to-WhatsApp/Telegram, hidden characters, mixed-alphabet words, sender address vs claimed brand. Every link is run through `analyzeUrl` and `analyzeAuthFlow` (a device-code link in a message is high); app links such as `tg://login` or `sgnl://linkdevice` are classified like QR payloads (0.1.1, listed in `meta.appLinks`). English plus es, pt, fr, id, hi, ar (partial). | `links`, `claimedBrands`, `channel` |
| `localize(verdict, locale)` | Returns a copy with titles, details and advice translated where available (en, es, fr, pt, ar, hi, ur, id), English otherwise. Right-to-left locales wrap interpolated values in Unicode isolates. | `locale`, `untranslated` |
| `ENGINE_VERSION` | Engine version string (`0.1.0`). | |

Helpers (also exported): `registrableDomain`, `decodePowerShellEncoded`, `punycodeDecode`, `toUnicodeHost`, `skeleton`, `isMixedScript`, `extractUrls`, `maxLevel`, `levelRank`, `compareLevels`, `isAtLeast`, `isRiskLevel`, `levelFromScore`, `combineWeights`, `RISK_LEVELS`, `LEVEL_THRESHOLDS`, `MAX_INPUT_CHARS`, `listRules`, `levelLabel`, `translate`, `resolveLocale`, `SUPPORTED_LOCALES`.

- **`extractUrls(text, limit?, options?)`** returns an array of objects `{ url, raw, index, kind? }` in order of appearance (at most `limit`, default 10): `url` is the link with a scheme added when it was written without one (`www.example.com` → `http://www.example.com`), `raw` is the text as written and `index` its UTF-16 offset. Bare domains count only when their suffix is a real public suffix and not a file extension. With `{ appLinks: true }` it also returns app links such as `tg://login?token=…`, `sgnl://linkdevice?…`, `upi://pay?…` and `wc:…`, and every result then carries `kind: 'web' | 'app'` (without the option the result shape is the same as in 0.1.0).
- **`scanSecrets(text, { redactMinSeverity })`** (0.1.1): only findings at or above this severity are replaced in `redacted` (default `'low'`, i.e. everything; `'medium'` leaves email addresses and phone numbers visible). Quotes around a redacted value are kept, so redacted JSON stays valid.
- **`analyzeAuthFlow(url, { via: 'message' | 'qr' })`** (0.1.1): tell the analyzer the link came from a message or a QR code; a device-code link from either is rated high. `analyzeMessage` and `analyzeQrPayload` do this for you.
- **Data tables and pre-filters** (0.1.1, frozen): `PLATFORMS`, `SHORTENERS`, `REDIRECTORS`, `RISKY_TLDS`, `MESSAGE_HOSTS`, `AD_CLICK_HOSTS`, `FREE_EMAIL_DOMAINS`, `BRANDS`, `DEVICE_CODE_ENDPOINTS`, `OAUTH_ENDPOINTS`, `SCOPE_RISKS`, `FIRST_PARTY_CLIENTS`, `KNOWN_INSTALLERS`, plus `platformOf(host, path)` and `matchAuthEndpoint(url)` → `{ flow, provider } | undefined`.
- **Brand findings** (0.1.1) carry `params.official` (the brand's main official domain, for example `paypal.com`), and the verdict carries `meta.brand = { id, name, officialDomains }`, so a warning can show the real address.

**"Could not check" state.** If an analyzer fails internally it returns `level: 'low'`, finding `engine.error` and `meta.incomplete: true`. Show a neutral "could not check" message for that, never "safe".

## Scoring

Each rule has a severity and a weight (0-100) that must fall inside its severity band: safe 0-9, low 10-29, medium 30-54, high 55-79, critical 80-100.

1. Findings are combined with a "noisy OR": `score = 100 × (1 − Π(1 − wᵢ/100))`, counting each rule once (its highest weight).
2. **Combo rules** fire when findings with certain tags co-occur (for example `download` + `execute`, or a fake-verification `lure` + anything that runs code). A combo *absorbs* the findings it explains: they stay visible but their weight is replaced by the combo's, so one attack is not double counted.
3. The level is the score band (`safe` < 10 ≤ `low` < 30 ≤ `medium` < 55 ≤ `high` < 80 ≤ `critical`), and never lower than the most severe finding.
4. A few contexts cap the level: pages that read like security articles are capped at medium; a URL verdict with no high finding is capped at medium (weak signals such as plain http plus an unusual port cannot add up to high); a command verdict whose only serious findings come from the URL checks (for example a copied look-alike link, `meta.bareLink`) is capped at medium.

## Rules

Rules are declarative data in `src/rules/` (CC-BY-4.0): an id, analyzer, severity, weight, plain-language title and detail, tags, and either regex `patterns` (with language and review flags), a combo `when` condition, or nothing (a "check" rule emitted by analyzer code after parsing). `listRules()` returns all of them. See [docs/RULES.md](docs/RULES.md) for the format and how to add and test a rule. Every rule has at least one positive and one negative test.

## Tests and benchmark

```bash
pnpm run check            # typecheck (incl. a no-Node/no-DOM purity check of src/) + tests + build
pnpm test                 # ~1,200 tests: per-rule cases, corpus, golden outputs, analyzers, i18n, CLI, fuzzing, ReDoS bait
pnpm run golden:update    # record deliberate behaviour changes in test/golden/verdicts.json (review the diff)
pnpm run prefilters:update # regenerate src/rules/prefilters.generated.ts after changing a rule pattern
pnpm run knip             # unused files, exports and dependencies
pnpm run perf             # timing budgets: per-check speed and cold start in a fresh process (idle machine)
pnpm run bench:perf       # cost report for docs/PERFORMANCE.md (cold start, p95, regex bait, bundle sizes, memory)
pnpm run bench:fetch      # download the public benchmark data (bench/datasets.json) into bench/.data/
pnpm run bench:phreshphish -- fetch && pnpm run bench:phreshphish   # PhreshPhish test URLs (about 22 MiB)
pnpm run bench:creddata -- fetch && pnpm run bench:creddata         # CredData labelled files (needs git, about 134 MB)
pnpm run bench:public     # detection on public data, dev split (add -- --split test only for a release)
pnpm run bench            # self-written corpus (regression set only, not an accuracy claim)
```

**Golden outputs.** Every analyzer runs on about 1,500 inputs (corpus, every rule case, extra realistic inputs, scaled regex bait, fuzz strings) and its level, score and rule ids must match `test/golden/verdicts.json`; the file stores input hashes, never attack strings. Performance work must keep it unchanged.

**Accuracy.** Public-data results are in [BENCHMARKS.md](BENCHMARKS.md). The self-written corpus (`test/corpus.ts`, ~235 samples including a false-positive corpus) is kept as a regression set; its numbers measure agreement with the rule author and are not an accuracy claim. Attack samples are assembled at runtime from split fragments, and downloaded benchmark data is stored encoded, so the repository does not trip antivirus scanners.

Timing tests are kept out of `pnpm test` on purpose: wall-clock budgets are unreliable while other test files run in parallel on a busy machine.

## CLI

```bash
npx safetycatch url "https://paypa1.com/login"
echo "<clipboard text>" | npx safetycatch cmd --json
npx safetycatch auth "https://microsoft.com/devicelogin" --referrer "https://mail.example/"
npx safetycatch download "invoice.pdf.exe" --url "https://files.example/x"
npx safetycatch message "Your parcel is on hold…" --channel sms --locale es
```

Checks: `url | cmd | page | auth | qr | secrets | download | message`. Input is the argument or standard input. `--json` prints the verdict; `--locale` translates. Exit codes: 0 safe/low, 1 medium, 2 high/critical, 64 usage error, 70 internal error.

## Privacy and network use

- **Network use: none.** The engine and CLI never make network requests, never resolve DNS, never follow redirects and never send telemetry. All lists (brands, platforms, the Public Suffix List) are bundled.
- Analysis happens in memory; nothing is logged or stored. Evidence strings are sanitised and secrets are masked (`ghp_… (40 characters)`, `card ending 1111`).

## Limitations

- **Heuristics, not a blocklist.** The engine has no reputation feeds, so a brand-new phishing domain with a neutral name and no page context gets little or no warning from `analyzeUrl` alone.
- **Brand list is curated and finite** (70 brands). Unlisted brands are not protected against look-alikes; a missing official domain can cause a false warning. Look-alike checks for ordinary-word brands (Apple, Chase, Steam…) are deliberately conservative.
- **Confusables table is a subset** of Unicode's (Cyrillic, Greek, Armenian, Latin look-alikes); exotic homographs can slip through.
- **Command analysis is static.** It decodes Base64/-EncodedCommand and common obfuscation (backticks, carets, empty quotes, string splits, char codes) but not compression, encryption, variables built across lines, or payloads fetched later. Python/Node one-liners that download and `exec` are not covered yet.
- **Page text only.** `analyzePageText` sees text, not the DOM: it cannot see clipboard writes, hidden elements, browser-in-the-browser pop-ups or pixel-streaming kits; the extension must supply those signals.
- **Articles about attacks** (like this README) can trigger a medium warning; text that looks like research is capped at medium rather than ignored.
- **Languages:** page and message phrases outside English are machine-written and flagged "needs native review"; translations of UI strings are machine translations and partial (English fallback).
- **Secrets:** pattern-based. Generic high-entropy secrets without a known prefix or `key=` assignment are not detected; seed-phrase detection is a heuristic without the BIP-39 word list.
- **OAuth:** the permissions an app was pre-configured with (`.default`, Microsoft v1 `resource=`) are not visible in the link.
- **Low recall from a single string.** On public data most phishing links (92-93% of PhiUSIIL and of PhreshPhish phishing URLs) and most scam texts (76% of smishing) are not warned about, because the engine sees one string without reputation, page content or sender history; see [BENCHMARKS.md](BENCHMARKS.md). Pair it with blocklists and page signals.

## Dependencies

| Package | Version | License | Why |
|---|---|---|---|
| [tldts](https://github.com/remusao/tldts) (+ tldts-core) | 7.6.0 (exact) | MIT; bundles Public Suffix List data (MPL-2.0) | Registrable-domain lookup with the PSL, including private suffixes (github.io, pages.dev) to identify platform tenants. Pure JS, no network, actively maintained (release 2026-11-25). |

Dev only: `typescript` 7.0.2, `esbuild` 0.28.2, `@types/node` 24.19.4. Punycode, Base64, UTF-8/16 decoding, edit distance, CRC-16 and IBAN/Luhn/Verhoeff checks are implemented in the engine to avoid further dependencies. `pnpm audit --prod`: 0 vulnerabilities (2026-11-26).

## License

Code: Apache-2.0 (see [LICENSE](LICENSE)). Rules and data in `src/rules/`: CC-BY-4.0. Third-party notices: [NOTICE](NOTICE). Copyright 2026 The SafetyCatch Authors.

See also: [docs/RULES.md](docs/RULES.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ROADMAP.md](ROADMAP.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md).
