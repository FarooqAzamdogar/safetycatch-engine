# Benchmarks on public data

Results of `safetycatch-engine` **0.1.2** on public, permissively licensed datasets, measured 2026-11-26. This replaces the earlier headline ("99.2% precision, 98.4% recall" on ~235 samples we wrote ourselves), which measured agreement with the rule author, not detection in the wild. That corpus (`test/corpus.ts`, `pnpm run bench`) is now only a regression set.

**Read this first.** SafetyCatch is a rule engine that looks at one string at a time (a link, a pasted command, a text message) with no reputation feeds, no page content and no network. On link-only phishing detection it is weak by design; it is strongest on the "paste and run" step and on high-precision warnings. All numbers below come from the test split, run once after the rules were frozen.

## Protocol

1. **Data** (`bench/datasets.json`, fetched by `pnpm run bench:fetch` into the git-ignored `bench/.data/`, SHA-256 pinned, stored gzip + Base64 and decoded only in memory; URLs are analysed as strings and never opened).
2. **Split** every dataset into dev and test before any tuning: by SHA-256 of the registrable domain (URLs), of the normalised text (messages, near-duplicates removed), of the command, tldr page or ATT&CK technique (commands), and **by date** for ClickGrab (2025 reports = dev, 2026 = test, test payloads whose normalised form occurs in dev removed).
3. **Tune on dev only.** Dev results showed three general gaps in the SMS rules; fixed in 0.1.2 with per-rule tests and a deliberate golden-output update (see CHANGELOG): prize lures that ask you to call or text to claim, "card de-activated / account will block" scares, and account scares that ask you to phone a number (new `msg.callback-number` signal and `msg.combo.threat-callback`). Dev smishing recall rose from 11.8% to 28.0% and UCI spam recall from 5.1% to 11.7% with no new false alarms (2 of 2,434 and 2 of 2,268 ham before and after).
4. **Freeze**, then run the test split **once**: rules frozen at commit `d58f59a3137e7f0848cbd22fbd91f8f833d083cb` (the 0.1.2 work; `src/` SHA-256 `2b04492a53391ee601026f33e84b1dbf3903132365e09b43699878b7ae17e0a3`, recompute with `node bench/freeze-hash.ts`). No rule was changed after the test run. The next published result must use a new held-out slice (for example ClickGrab reports after 2026-02).
5. **Report** per dataset, never pooled: confusion counts; precision, recall and false-positive rate with Wilson 95% intervals; F1; the detection rate (TPR) when the 0–100 score threshold keeps the false-positive rate at or below 1% and 0.1%; precision recomputed for 5%, 1% and 0.1% prevalence; slices; cost per check. "Flagged" means level **medium or above**, the level at which SafetyCatch apps warn.

Raw numbers: `bench/results/test-0.1.2.json` and `bench/results/dev-0.1.2.json` (aggregates only, no sample text). Reproduce with `pnpm run bench:fetch && pnpm run bench:public -- --split test`.

## Test split (run once, rules frozen)

| Dataset | Pos. | Neg. | TP | FP | FN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 | TPR at FPR ≤ 1% | TPR at FPR ≤ 0.1% |
|---|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|
| PhiUSIIL URLs (phishing vs legitimate) | 45,229 | 67,062 | 3,520 | 83 | 41,709 | 97.7% (97.2–98.1) | 7.8% (7.5–8.0) | 0.12% (0.10–0.15) | 0.144 | 85.4% (score ≥ 1) | 5.3% (score ≥ 36) |
| Tranco top-100k home pages (benign only) | 0 | 50,052 | – | 258 | – | – | – | 0.52% (0.46–0.58) | – | – | – |
| UCI SMS Spam Collection (spam vs ham) | 307 | 2,249 | 42 | 3 | 265 | 93.3% (82.1–97.7) | 13.7% (10.3–18.0) | 0.13% (0.05–0.39) | 0.239 | 19.9% | 3.6% |
| Mishra & Soni SMS (smishing vs ham) | 237 | 2,399 | 57 | 3 | 180 | 95.0% (86.3–98.3) | 24.1% (19.1–29.9) | 0.13% (0.04–0.37) | 0.384 | 40.1% | 9.3% |
| Mishra & Soni SMS (marketing spam only) | 222 | 0 | 4 | – | 218 | – | 1.8% (0.7–4.5) | – | – | – | – |
| ClickGrab ClickFix clipboard payloads vs NL2Bash + tldr | 6 | 21,102 | 5 | 54 | 1 | 8.5% (3.7–18.4) | 83.3% (43.6–97.0) | 0.26% (0.20–0.33) | 0.154 | 83.3% | 16.7% |
| Atomic Red Team commands vs NL2Bash + tldr | 781 | 21,102 | 107 | 54 | 674 | 66.5% (58.9–73.3) | 13.7% (11.5–16.3) | 0.26% (0.20–0.33) | 0.227 | 18.1% | 3.5% |
| NL2Bash commands (benign only) | 0 | 5,216 | – | 10 | – | – | – | 0.19% (0.10–0.35) | – | – | – |
| tldr-pages examples (benign only) | 0 | 15,886 | – | 44 | – | – | – | 0.28% (0.21–0.37) | – | – | – |

Precision at realistic prevalence (same operating point, `TPR·π / (TPR·π + FPR·(1−π))`):

| Dataset | 5% | 1% | 0.1% |
|---|---:|---:|---:|
| PhiUSIIL URLs | 76.8% | 38.8% | 5.9% |
| UCI SMS spam | 84.4% | 50.9% | 9.3% |
| Mishra & Soni smishing | 91.0% | 66.0% | 16.1% |
| ClickGrab ClickFix payloads | 94.5% | 76.7% | 24.6% |
| Atomic Red Team commands | 73.8% | 35.1% | 5.1% |

Atomic Red Team recall by executor: PowerShell 19.1% (15.1–23.9, n = 303), cmd 9.1% (6.1–13.4, n = 241), bash 15.8% (9.3–25.6, n = 76), sh 9.3% (5.7–14.8, n = 161).

**Cost** on an Intel i5-8365U laptop (Node 24.14, other workloads running): mean / p95 per check 234 / 401 µs for URLs, 95–125 / 187–357 µs for SMS, 72–82 / 111–142 µs for commands; 231,850 checks in about 60 s on one core; the heap grew 58 MiB including the loaded datasets. No network access is made by the engine.

### Dev split (used for tuning; for comparison only)

| Dataset | Precision | Recall | FPR | TPR at FPR ≤ 1% / 0.1% |
|---|---|---|---|---|
| PhiUSIIL URLs | 98.8% (98.5–99.1) | 10.4% (10.1–10.7) | 0.09% | 82.2% / 38.7% |
| Tranco home pages | – | – | 0.50% | – |
| UCI SMS spam | 94.9% (83.1–98.6) | 11.7% (8.6–15.7) | 0.09% | 15.8% / 11.7% |
| Mishra & Soni smishing | 96.7% (88.8–99.1) | 28.0% (22.3–34.4) | 0.08% | 39.8% / 28.0% |
| ClickGrab payloads (n = 17) | 18.5% (11.6–28.3) | 88.2% (65.7–96.7) | 0.31% | 88.2% / 29.4% |
| Atomic Red Team | 75.6% (70.2–80.4) | 19.3% (17.1–21.8) | 0.31% | 25.1% / 2.0% |

Test is slightly below dev everywhere, as expected after tuning on dev.

## What the numbers say

- **Warnings are rarely wrong; most attacks are not warned about.** At the warning level, false-positive rates are 0.1–0.5% and precision on balanced data 93–98%, but recall is low: 8% of PhiUSIIL phishing links, 24% of smishing texts, 14% of Atomic Red Team commands.
- **Link-only phishing detection is weak without reputation.** Most PhiUSIIL phishing URLs carry only weak signals (plain `http`, a free hosting platform, a risky TLD). Counting any finding at all (score ≥ 1) would catch 85% at ≤ 1% FPR, but that FPR is measured on PhiUSIIL's legitimate URLs, which are mostly `https` home pages: this is a shortcut of the dataset (see the PhiUSIIL caveat below), not evidence that a score ≥ 1 rule would work on real browsing. The extension should treat weak URL findings as context and rely on reputation feeds and page signals for most phishing.
- **Tranco false alarms (0.52%)** come mostly from brand infrastructure domains missing from the curated official list (for example `azure.net`, `onmicrosoft.com`, `office365.us`, `images-amazon.com`, `google.org`), Google country domains on ccTLDs the engine treats as vanity endings (`google.com.tw`, `google.com.co`) and ordinary words (`zoom.earth`). Adding official domains needs a source per domain; it is on the roadmap.
- **SMS:** the older UK premium-rate and marketing spam in both sets is mostly out of scope (SafetyCatch warns on scams, not marketing); smishing recall is the relevant figure. Messages that only say "urgent" or "unusual activity" without a link, number or payment request stay below the warning level by design.
- **Commands:** ClickFix payloads are where the rules are aimed, and 5 of 6 held-out 2026 payloads were flagged (and 15 of 17 of the 2025 dev payloads), but six is far too few for a confident figure: the 95% interval is 44–97%. Precision against the benign command sets is low (8.5%) only because there are 6 positives against 21,102 negatives; at a realistic 1% ClickFix share of pastes it would be about 77%. Atomic Red Team mixes attack commands with lab and discovery steps (`whoami`, `reg query`) that a paste guard should not block, so its recall is a lower bound on coverage, not a target. The benign sets are documentation-style examples, so their false-positive rates (0.19–0.28%) are optimistic; most false alarms are documented credential-dump, persistence and destructive commands, which are risky to paste from an unknown page.

## Published comparators (not directly comparable)

| Domain | System and data | Published result | Why not comparable |
|---|---|---|---|
| URLs | PhreshPhish baselines on real browsing data (arXiv 2507.10854): linear, FFN, fine-tuned GTE (BERT-family), Gemini 2.5 Pro | Average precision 0.92–0.98 at a 24% phishing rate; 0.10–0.61 at 0.05%; precision at 90% recall below 9% at 0.05% | Different data (PhreshPhish not run here, see below); models read URL **and** page HTML; AP vs a fixed operating point |
| URLs | URL-string models on CIC-Trap4Phish (built partly from PhiUSIIL) (arXiv 2602.09015): BERT-Tiny, DeBERTa-v3, ModernBERT | F1 0.986–0.993 | Trained on a split of related data; overlapping sources inflate scores |
| SMS | Commercial SMS filters, Super SMS dataset (arXiv 2609.01171) | 52–94% accuracy on a balanced set; about 40–46% on homoglyph or invisible-character spam | Different, non-public data; accuracy on balanced data |
| Commands | Microsoft AMSI PowerShell model (arXiv 1905.09538) | about 90% TPR at < 0.1% FPR | Private data, full scripts rather than pasted one-liners |
| Secrets | CredData table, 2022 (Samsung/CredData) | F1: CredSweeper 0.86, gitleaks 0.33, truffleHog3 0.24, detect-secrets 0.21 | Not run here (see below) |

## Datasets and caveats

| Dataset | Licence | Size used | Caveat |
|---|---|---|---|
| [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (Prasad & Chandra, 2024) | CC BY 4.0 | 235,795 URLs (URL column only) | Labels inverted (1 = legitimate); legitimate URLs are mostly `https` home pages, phishing often `http` with paths, so scheme and path rules look better than they are |
| [Tranco](https://tranco-list.eu/) list 947P2, top 100,000 | no licence stated for the list; fetched, not redistributed | 100,000 domains | Home pages only; easy negatives |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | 5,574 messages (deduplicated) | About 2011; spam from a UK forum, ham mostly from Singapore students |
| [Mishra & Soni SMS phishing](https://data.mendeley.com/datasets/f45bkkt8pr/1) | CC BY 4.0 | 5,971 messages | English only; shares material with UCI |
| [NL2Bash](https://github.com/TellinaTool/nl2bash) `data/bash` | MIT | 9,305 commands | Documentation style |
| [tldr-pages](https://github.com/tldr-pages/tldr) v2.3, English | CC BY 4.0 | about 32,000 examples | Documentation style; placeholders filled with their names |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) index | MIT | about 1,840 commands (manual tests skipped) | Default arguments filled in; many lab steps |
| [ClickGrab](https://github.com/MHaggis/ClickGrab) nightly reports (9 dated samples) | code Apache-2.0; lure data from abuse.ch URLhaus; fetched, not redistributed | 17 dev + 6 test unique payloads | Pattern-extracted fields cleaned by structure only (20–4,000 characters, not truncated, no HTML, no JavaScript, not a bare URL), independent of SafetyCatch's rules; still small |

Per-language results: all message sets are English only, so no per-language figures are given; the command sets are sliced by executor instead.

**Not run yet (next steps):** PhreshPhish (its URLs sit in about 48 GB of Parquet together with page HTML; reading only the `url` column needs a Parquet reader; the benchmark id lists are available), CredData for secrets (its script clones about 300 repositories), multilingual and perturbed (homoglyph, invisible-character) SMS sets, a labelled set of legitimate paste-to-install one-liners, and prompt-injection sets.
