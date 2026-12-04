# Benchmarks on public data

Results of `safetycatch-engine` on public, permissively licensed datasets. The main tables are the **0.1.2** run of 2026-11-26 (PhreshPhish and CredData added on 2026-12-02 with the same frozen rules), which is the only run on data the rules had never been checked against. The **0.1.4** and **0.1.3** numbers are in the next two sections; 0.1.4 also has results on data that no rule had been checked against. This replaces the earlier headline ("99.2% precision, 98.4% recall" on ~235 samples we wrote ourselves), which measured agreement with the rule author, not detection in the wild. That corpus (`test/corpus.ts`, `pnpm run bench`) is now only a regression set.

**Read this first.** SafetyCatch is a rule engine that looks at one string at a time (a link, a pasted command, a text message) with no reputation feeds, no page content and no network. On link-only phishing detection it is weak by design; it is strongest on the "paste and run" step and on high-precision warnings. The 0.1.2 numbers come from the test split, run once after the rules were frozen.

## 0.1.17 (2026-12-04): link-free account scares, brand typos, wrong-number openers

Three rules (CHANGELOG): an account scare plus "click the link / verify here / verify immediately:" in seven languages; a misspelt brand joined to an action word in a link (`amazn-verify`, `micorsoft-login`); "is this Anna?" openers feeding the investment-scam combination. Written from the IMC25 dev half and published examples. Then checked on the dev splits (IMC25 dev 3,958 → 4,304 flagged; PhreshPhish train 18,303 → 18,376 phishing, false alarms 319 → 319 of 276,729) and frozen. The test and held-out splits were run once.

| | 0.1.16 | 0.1.17 |
|---|---:|---:|
| IMC25 reported scam texts flagged, test half (12,307) | 3,886 | **4,206** |
| PhiUSIIL phishing URLs caught, test half (45,229) | 3,610 | 3,665 |
| PhiUSIIL honest URLs flagged, test half (67,062) | 49 | 49 |
| PhreshPhish phishing URLs caught, official test split (76,800) | 5,748 | **5,894** |
| PhreshPhish honest URLs flagged, official test split (91,260) | 101 | 101 |
| OpenPhish 2026 phishing links caught, held out (17,801) | 3,345 | 3,354 |
| Honest links and messages flagged, every other set | unchanged | unchanged |

- **Scam texts:** IMC25 has its links removed, so "verify immediately:" ends the message. In real use a link follows; when that link already looks wrong, the older account-plus-link combination fires anyway. The new combination matters when the link looks harmless, is shortened, or is missing. The +320 on the test half is therefore an upper bound on the real-world gain.
- **PhreshPhish baseline:** the 0.1.16 column was run on the same day with the 0.1.16 link analyzer (the only file that affects URLs), so the two columns differ only by the typo check.
- **Wrong-number openers:** no measurable effect; the datasets have almost none.

Raw numbers: `bench/results/test-0.1.17.json`, `holdout-0.1.17.json`, `phreshphish-0.1.17.json`.

## 0.1.16 (2026-12-04): card number and PIN in eight languages

One new rule (`msg.card-pin-request`), two Hindi/Urdu account-threat fixes and a negation guard on `msg.credential-request` (CHANGELOG). Checked on the dev split, frozen, then test and held-out run once: **every count is the same as 0.1.15** on all three splits, false alarms included. The public datasets have no message in these words, so this release is backed only by the engine's own positive and negative examples (10 and 10, in eight languages).

## 0.1.15 (2026-12-04): gaps from a research review

New rules for gaps found by checking recent papers, threat reports and public data against the code (CHANGELOG lists them): IPFS content ids on any gateway, AI app builders, Google AMP and scheme-less redirect targets, QR codes that hide their destination, "reply Y to activate the link" texts, fake DMV fines, recruiter openers with a daily pay figure, wrapped pipe-to-shell, download-then-run, home-folder and drive wipes, DNS exfiltration, renamed Windows tools and nameless Invoke-Expression. The rules were written from published examples, checked on the dev split, then frozen; test and held-out splits were run once.

| | 0.1.14 | 0.1.15 |
|---|---:|---:|
| PhiUSIIL phishing URLs caught, test half (45,229) | 3,526 | 3,610 |
| PhiUSIIL honest URLs flagged, test half (67,062) | 49 | 49 |
| OpenPhish 2026 phishing links caught, held out (17,801) | 3,341 | 3,345 |
| Honest links (SpamAssassin ham + Tranco) flagged, held out (57,094) | 196 | 196 |
| IMC25 reported scam texts flagged, test half (12,307) | 3,884 | 3,886 |
| Atomic Red Team at high or above, test half (781) | 67 | 68 |
| ClickFix Command Catalog at high or above, held out (52) | 38 | 39 |
| NL2Bash + tldr honest commands flagged, test half (21,102) | 53 | 53 |
| **Third installer set at high or above, held out (50 honest)** | **13** | **14** |

- **The cost:** one more honest command in the held-out installer set is now flagged (47 to 48 of 50) and stopped at high (13 to 14). It was not read, so the set stays held out; the new download-then-run and wrapped pipe-to-shell patterns are the likely cause. No other honest set changed at medium or above.
- **IPFS:** on the dev half, the content-id check alone added 634 phishing URLs and no false alarm. The test half gained only 84: the split keeps whole domains together, and IPFS phishing in PhiUSIIL sits on a few gateways, most of which fell into the dev half.
- **Scam texts:** the new message rules target 2025 campaigns (reply-to-activate, DMV fines, recruiter openers) that these datasets, collected earlier, hardly contain (+2 on IMC25). Their evidence is the published examples and the positive and negative cases in `test/rule-cases.ts`, not these numbers.
- **Commands:** most of the new command rules are for an AI agent's mistakes or a prompt injection (wiping the home folder, DNS exfiltration), which no public benchmark here measures.

Raw numbers: `bench/results/holdout-0.1.15.json`, `test-0.1.15.json`.

## 0.1.14 (2026-12-04): honest installers the engine does not know

0.1.5 showed that 78% of honest install commands from projects missing from the installer list were flagged, and adding their hosts to the list only fixed those hosts. 0.1.14 judges the shape instead. A download-and-run command whose address names an install script (`/install.sh`, `get.<project>`, `sh.<project>`), on one plain domain that is not shared hosting, with nothing else suspicious, gets the medium finding `cmd.unlisted-installer` ("downloads and runs an install script from <host>") instead of the attack findings.

The rule was tuned on the first two installer sets with the installer list removed, and on the dev half of the ClickFix Observer templates. A **third set of 50 honest installers** (`bench/legit-installers-3.json`, 35 Unix and 15 Windows, none in the earlier sets or the list, each command found word for word on its official page) was collected while the rule was being written and run once after the freeze, together with the other held-out sets.

| Rated high or above (the paste guard replaces the clipboard, the agent guard blocks) | 0.1.13 | 0.1.14 |
|---|---:|---:|
| **Third installer set, 50 honest commands (held out)** | **47 (94%)** | **13 (26%)** |
| ClickFix Observer, unread half of the templates, 399 attacks (held out) | 353 (88.5%) | 353 (88.5%) |
| ClickFix Command Catalog, 52 attack techniques (held out) | 39 | 38 |
| ClickGrab after 2026-02, 3 attacks (held out) | 2 | 2 |
| Atomic Red Team, test half, 781 | 67 | 67 |
| NL2Bash + tldr, test half, 21,102 honest | 35 | 34 |

- **Medium or above ("flagged") did not change on any dataset.** The installers are still flagged (47 of 50): they are now a question with an honest description instead of an attack warning. This is the behaviour 0.1.5 asked for. The benchmark table now has a "high or above" section for command sets, because "flagged" cannot show this change.
- **One attack technique in the Command Catalog went from high to medium.** It is still flagged. It was not read, so the Catalog stays held out.
- **Why not more:** the 13 that stay high are bare addresses (`curl https://<project>.sh | sh`), scripts on shared hosting such as GitHub raw files, and addresses whose install word is only in a folder name. On the dev half, about 500 of 532 ClickFix payloads are `irm '<domain>/<16 hex digits>'|iex`, the same shape as an honest `irm https://<project>/install.ps1 | iex` except for the address, so the address has to carry the evidence.
- **The limit:** an attacker who names a script `install.sh` on a domain of their own gets the medium finding too. A list cannot keep up with honest projects, and a shape can be copied; medium with "run it only if you copied it from the project's own site" is the compromise. Signals the apps have and the engine does not (the text came from a web page that wrote to the clipboard) are on the roadmap (0.3).
- OpenPhish on the held-out split: 3,341 of 17,801 caught and 196 false alarms in 57,094 honest links (0.1.5: 3,330 and 193). The link rules were not changed in 0.1.14; the difference comes from 0.1.6–0.1.13, which were not run on this split.

Raw numbers: `bench/results/holdout-0.1.14.json`, `test-0.1.14.json`.

## 0.1.13 (2026-12-03): French and Spanish

French and Spanish were the next-largest IMC25 groups and had no honest data at all. 0.1.13 adds the Spanish and French parts of MASSIVE and 32 hand-written honest service messages (written before the rules), then adds patterns for the largest missed families seen in the dev half. Test half run once (`bench/results/test-0.1.13.json`).

| | Dev half | Test half (95% interval) |
|---|---:|---:|
| IMC25 French, warned, 0.1.12 → 0.1.13 | 20.1% → 33.0% of 437 | 22.5% → 35.9% (31.6–40.5) of 448 |
| IMC25 Spanish | 25.1% → 30.1% of 1,624 | 23.3% → 27.6% (25.5–29.8) of 1,650 |
| IMC25 English (reward-point variants) | 33.3% → 34.3% | 33.1% → 34.0% |
| IMC25 all languages | 30.5% → 32.3% | 29.9% → 31.6% of 12,307 |
| MASSIVE everyday sentences, six languages, warned | 0 of 8,851 | 0 of 8,744 |
| Hand-written honest French and Spanish service messages | 3 of 32 before and after | dev only |

- Most Spanish misses that remain are bank-security texts whose link IMC25 removed ("... verifique inmediatamente:" and nothing after). The new Spanish patterns are low on their own and need the link to warn, so on IMC25 they count only where the link survived; on real messages they would apply more often. That is a guess, not a measurement.
- "Si no la reconoces, llama al 900 ..." is the last line of almost every genuine Spanish card alert, so 0.1.13 does not treat "if you do not recognise it" as a threat unless the message asks you to verify or click. The older patterns "si no has sido tú" and French "si ce n'est pas vous" still do, and with a phone number they still warn on genuine alerts (2 of the 32 hand-written messages).
- Not measured: false alarms on real French and Spanish SMS. No public set with honest French or Spanish SMS was found.

## 0.1.12 (2026-12-03): Indian bank, electricity and reward-point scams

The largest groups of English IMC25 dev texts that nothing warned on were Indian: "your SBI/YONO account is blocked, update PAN/KYC" (about 470), "electricity will be disconnected tonight, call the officer" (about 170) and "reward points worth Rs …, redeem in cash" (about 140). Many of them are missed only because IMC25 hides the phone number or link that the existing combos need, so the new rules look at the words alone. Tuned on the dev half; the test half was run once (`bench/results/test-0.1.12.json`).

| Data | Dev half | Test half (95% interval) |
|---|---:|---:|
| IMC25 English, warned, 0.1.11 → 0.1.12 | 26.8% → 33.3% of 7,701 | 26.8% → 33.1% (32.1–34.2) of 7,739 |
| IMC25 all languages | 26.5% → 30.5% of 12,261 | 25.9% → 29.9% of 12,307 (28.0% without the rows only the link rule flags) |
| Mishra & Soni smishing | no change | 59 → 61 of 237 |
| Honest messages in all public sets | no change | no change |
| 24 hand-written honest Indian service messages | 4 → 1 warned | dev only |

- The dev and test halves agree closely (+6.5 and +6.3 points on English), so these are not rules fitted to a handful of dev rows.
- **Not measured: false alarms on real Indian bank and utility SMS.** None of the public honest sets holds such messages (none mentions KYC or reward points), and the one Indian set with an honest class is generated from templates. The 24 hand-written messages, which include an honest KYC account freeze, planned power cuts and reward reminders "worth Rs", are a list of cases, not a rate. They also exposed three older false alarms that are fixed in 0.1.12: FASTag toll notices, UIDAI's "your Aadhaar was used for authentication" and honest reward-point reminders.

## 0.1.11 (2026-12-03): fewer false alarms from "pay this other number"

`msg.pay-other-name` is now low on its own and becomes medium only with an excuse for the change (`msg.combo.pay-redirect`). Tuned on the MOZ-Smishing dev half; the test halves were run once (`bench/results/test-0.1.11.json`). Every dataset other than MOZ-Smishing gave the same counts as 0.1.10.

| MOZ-Smishing, warned at medium or above | Dev half | Test half (95% interval) |
|---|---:|---:|
| Honest messages, 0.1.10 | 12 of 909 (1.32%) | 16 of 887 (1.80%, 1.11–2.91) |
| Honest messages, 0.1.11 | 5 of 909 (0.55%) | 10 of 887 (1.13%, 0.61–2.06) |
| Scam messages, 0.1.10 | 234 of 283 (82.7%) | 217 of 267 (81.3%, 76.2–85.5) |
| Scam messages, 0.1.11 | 173 of 283 (61.1%) | 148 of 267 (55.4%, 49.4–61.3) |

The test half confirms the direction of the dev half but with a worse trade: 6 fewer false alarms for 69 fewer scam warnings at medium (the dev half was 7 for 61). At a 1% share of scams among all messages, precision moves only from about 31% to about 33%. The messages that dropped still get a low-level note. One of the 5 remaining dev false alarms is a forwarded scam labelled honest. Whether medium or low is the better default depends on how a consumer shows low findings; the rule can be raised back if the low note proves too quiet.

## 0.1.10 (2026-12-03): first false-alarm numbers for the new languages

0.1.9 could not say how often its Dutch, German, Italian and Portuguese patterns fire on honest messages. 0.1.10 adds what could be found: one real Portuguese SMS set with an honest class (MOZ-Smishing, Mozambique), a stand-in of everyday sentences in all four languages (MASSIVE), and 60 hand-written honest service messages. No public set of honest SMS in Dutch, German or Italian was found. Rules were changed on the dev halves; the test halves were run once (`bench/results/test-0.1.10.json`).

| Data | Dev half | Test half (95% interval) |
|---|---:|---:|
| MOZ-Smishing, scam messages warned, 0.1.9 rules | 6 of 283 (2.1%) | not run |
| MOZ-Smishing, scam messages warned, 0.1.10 | 234 of 283 (82.7%) | 217 of 267 (81.3%, 76.2–85.5) |
| MOZ-Smishing, honest messages warned, 0.1.9 rules | 1 of 909 (0.11%) | not run |
| MOZ-Smishing, honest messages warned, 0.1.10 | 12 of 909 (1.32%) | 16 of 887 (1.80%, 1.11–2.91) |
| MASSIVE everyday sentences, Dutch / German / Italian / Portuguese, warned | 0 of 5,898 | 0 of 5,838 (0.00–0.07%) |
| Hand-written honest service messages (60), warned | 3 with 0.1.9 rules, 1 with 0.1.10 | dev only |
| Rahmi & Wibisono, Indonesian fraud SMS warned | 42.1% → 51.3% | 44.8% → 48.6% of 183 |
| IMC25, Dutch | 45.7% → 49.7% | 44.3% → 49.8% of 800 |
| IMC25, all languages | 26.1% → 26.5% | 25.5% → 25.9% of 12,307 (24.0% without the 233 rows only the link rule flags) |
| Honest web addresses warned (PhiUSIIL legitimate + Tranco) | 194 → 194 of 117,650 | 237 → 242 of 117,114 |

How to read it:

- **Ordinary sentences: no false alarm** in 11,736 across the four languages. MASSIVE sentences are requests to a voice assistant, not SMS, and hold no parcel, bank or code notices, so this shows only that the patterns do not fire on everyday wording.
- **MOZ-Smishing changed the picture for Portuguese.** With the 0.1.9 rules the honest half was nearly clean (0.11%) but only 2% of the scam half was warned on: it is one family, "send the money to this other number, it comes in the name of X", which had no rule. `msg.pay-other-name` brings that to 81% on the test half, and the false alarms to 1.8%. The honest messages it flags are payment instructions between people in the same words; a rule on words cannot separate them.
- **Genuine bank fraud alerts are flagged.** "Purchase approved, if you do not recognise it call ..." is how both a bank and a scammer write. The engine warns on both.
- **Brands:** the 25 added companies caught 44 more phishing addresses on the PhiUSIIL test half and added 5 false alarms on honest addresses (2 in PhiUSIIL, 3 in Tranco). The dev-half ones were a real Rabobank and a real Deutsche Bank domain (now listed) and three unrelated names one or two letters away from a brand (now excluded).
- The three hand-written messages that the 0.1.9 rules flagged show the kind of mistake to expect in German and Italian: a failed-delivery notice without any fee, and a pension-payment notice. Two were fixed; 45 hand-written messages are not a measurement.

## 0.1.9 (2026-12-03): Dutch, German, Italian; the link judged with the words

0.1.8 showed that Dutch, German, Italian, Portuguese and Arabic had almost no message rules. 0.1.9 adds them, written from the dev half of IMC25 only, and adds `msg.brand-link-mismatch` (the message speaks as a known company, the link goes elsewhere). The test half was run once after the rules were frozen (`bench/results/test-0.1.9.json`).

| Data (scam messages) | 0.1.8, dev half | 0.1.9, dev half | 0.1.8, test half | 0.1.9, test half (95% interval) |
|---|---:|---:|---:|---:|
| IMC25, Dutch | 0 of 782 | 45.7% | 2 of 800 | 44.3% of 800 (40.8–47.7) |
| IMC25, Italian | 0 of 272 | 32.4% | 1 of 265 | 30.6% of 265 (25.3–36.4) |
| IMC25, Portuguese | 3 of 127 | 40.2% | 3 of 121 | 23.1% of 121 (16.5–31.4) |
| IMC25, German | 2 of 311 | 26.0% | 2 of 284 | 20.4% of 284 (16.1–25.5) |
| IMC25, Arabic | 3 of 29 | 5 of 29 | 0 of 26 | 0 of 26 |
| IMC25, Indonesian | 4.9% | 9.3% | 8.1% | 12.8% of 172 |
| IMC25, English | 25.4% | 26.8% | 25.4% | 26.7% of 7,739 (25.8–27.7) |
| IMC25, Spanish | 22.4% | 24.9% | 20.5% | 23.2% of 1,650 (21.2–25.3) |
| IMC25, French | 18.8% | 19.9% | 18.5% | 22.3% of 448 (18.7–26.4) |
| IMC25, Hindi; Urdu | 11.7%; 11 of 34 | same | 10.7%; 13 of 37 | same |
| IMC25, all languages | 20.0% | 26.1% | 19.8% | 25.5% of 12,307 (24.7–26.2) |
| IMC25, all languages, without the rows only the new link rule flags | 20.0% | 24.7% | 19.8% | 24.0% (2,952 of 12,307) |
| Rahmi & Wibisono, fraud | 30.3% | 42.1% | 30.1% | 44.8% of 183 (37.8–52.0) |

False alarms on honest messages (test half) are unchanged from 0.1.8: UCI SMS 0.13% (3 of 2,249), Mishra & Soni 0.13% (3 of 2,399), Indonesian normal SMS 0.35% (1 of 283), Indonesian promotions 1 of 129. No URL or command result changed.

How to read it:

- **Dutch went from nothing to 44%**, Italian to 31%, German to 20%. These held from the dev half to the test half. Dutch scam texts are few templates sent many times (bank card "expires", bailiff, "Hi Mum"), which is why a small set of patterns goes far.
- **Portuguese and Arabic did not hold.** Portuguese fell from 40% (dev) to 23% (test); Arabic is 0 of 26 on the test half again. Both have few rows; the patterns were fitted to them.
- **No false-alarm number exists for the new languages.** The honest message sets are English and Indonesian. Until an honest Dutch, German, Italian or Portuguese SMS set is added, the precision of these patterns is known only from hand-written ordinary sentences in the unit tests.
- **`msg.brand-link-mismatch` cannot be checked on IMC25.** The dataset hides every link; the loader puts back a neutral link that is never a company's own site. So the rule fires on every row that speaks as a known company and has a link, also on the genuine messages in the set (a real password-reset or parcel text whose real link was the company's own). 181 test rows are flagged by this rule alone; without them the rate is 24.0%, not 25.5%. On honest messages with links the rule is not measured at all.
- **About three of four real scam texts still pass the message rules.** Largest remaining groups on the dev half: plain notices with a link from companies not in the brand list (PostNL, Rabobank, ING, Poste Italiane, Sparkasse), rows where the dataset's masking removed the link or the key words, and languages without rules (2.2% for "other languages").

## 0.1.8 (2026-12-03): real reported scam messages in many languages

Until 0.1.8 the message rules had only been measured on two English SMS sets. Two more public sets were added: **IMC25 smishing** (33,869 SMS that people reported as scams, more than 30 languages, no honest class) and **Rahmi & Wibisono** (1,143 Indonesian SMS with honest, fraud and promotion labels). Each is split in two by hash. The 0.1.7 rules were measured on the dev half, new patterns were written from the dev half only, and the test half was run once afterwards (`bench/results/test-0.1.8.json`).

| Data (scam messages) | 0.1.7, dev half | 0.1.8, dev half | 0.1.8, test half (95% interval) |
|---|---:|---:|---:|
| IMC25, English | 19.3% | 25.4% | 25.4% of 7,739 (24.5–26.4) |
| IMC25, Spanish | 3.9% | 22.4% | 20.5% of 1,650 (18.7–22.6) |
| IMC25, French | 4.1% | 18.8% | 18.5% of 448 (15.2–22.4) |
| IMC25, Urdu and Roman Urdu | 0 of 34 | 11 of 34 | 13 of 37 (35.1%, 21.8–51.2) |
| IMC25, Hindi | 10.4% | 11.7% | 10.7% of 84 |
| IMC25, Indonesian | 0.6% | 4.9% | 8.1% of 172 |
| IMC25, Arabic | 3 of 29 | 3 of 29 | 0 of 26 |
| IMC25, Dutch, German, Italian, Portuguese | under 3% | under 3% | under 3% |
| IMC25, all languages | | | 19.8% of 12,307 (19.1–20.5) |
| Rahmi & Wibisono, fraud | 10.5% | 30.3% | 30.1% of 183 (23.9–37.1) |

False alarms on honest messages (test half): UCI SMS 0.13% (3 of 2,249), Mishra & Soni 0.13% (3 of 2,399), Indonesian normal SMS 0.35% (1 of 283), Indonesian promotions 1 of 129.

How to read it:

- **The message rules alone miss about four of five real scam texts.** They stay precise (about one false alarm in 500 to 800 honest messages), but they are not a filter that can be trusted to catch a scam.
- **IMC25 hides the links.** Every link and phone number was replaced by a placeholder; the loader puts a neutral one back. In a real message the link itself is judged too (look-alike names, odd endings, shorteners), and in many rows the placeholder tool removed the link altogether. The real-world rate with links is therefore probably higher; it was not measured.
- **Not every row is a scam.** The set holds what people reported: marketing, genuine bank alerts and a notice from a regulator are in it. The authors label 1,710 rows as spam.
- **Small samples:** Urdu (37), Arabic (26), Hindi (84). The Urdu interval runs from 22% to 51%.
- The dev-half gains held on the test half, so the new patterns are not fitted to single messages.

## 0.1.5 (2026-12-03): installers and missed ClickFix templates

### Legitimate install commands: the list does not generalise

A second set of 50 honest paste-to-install commands (`bench/legit-installers-2.json`, each checked against its project's install page) was collected after 0.1.4 and run once with the 0.1.4 rules.

| Set | Rules | Flagged |
|---|---|---:|
| First set, 60 commands (used for tuning) | 0.1.4 | 19 (31.7%) |
| First set | 0.1.5 | 8 (13.3%) |
| **Second set, 50 commands, held out** | **0.1.4** | **39 (78.0%)** |
| Second set, after its hosts were added to the list | 0.1.5 | 1 (2.0%) |

- **78% is the honest figure for an installer the engine has not seen.** `curl … | sh` and `irm … | iex` from an honest project read exactly like a ClickFix payload; only the address tells them apart, and the engine knows an address only if it is on its list. The first set looked better (32%) because it holds the most famous installers, which were already listed.
- The 0.1.5 figures (8 of 60, 1 of 50) are after tuning on those same commands. They show that the list works for what is on it, nothing more. The list now has 69 projects.
- For a paste guard this means: a question before running an unknown `… | sh` is the correct behaviour, and the wording should say "this downloads and runs a script from <host>" rather than "attack". A third installer set is needed before the next claim.

### ClickFix Observer, split by template

The 931 payloads of 0.1.4 were split in two by template (addresses, numbers and ids blanked, then hashed). The misses in one half were read and used for the new command rules; the other half was not read.

| Half | Payloads | 0.1.4 | 0.1.5 | Templates with every payload flagged |
|---|---:|---:|---:|---|
| Used for tuning | 532 | – | 526 (98.9%) | – |
| **Unread** | 399 | 353 (88.5%) | **356 (89.2%, 85.8–91.9)** | 30 → 33 of 44 (11 with none flagged) |

- The new rules carry over only a little: three more payloads and three more templates in the unread half. The templates that are still missed are different tricks from the ones in the tuning half, so reading more misses helps one campaign at a time.
- False alarms on honest commands (NL2Bash + tldr, test split) are unchanged at 53 of 21,102 (0.25%).

### Earlier test sets with 0.1.5

PhiUSIIL 3,482 flagged / 47 false alarms, Tranco 190, SpamAssassin ham 3, ClickFix Command Catalog 42 of 52, OpenPhish 2026 3,330 of 17,801: all unchanged. PhreshPhish test split: 5,722 flagged, false alarms 98 → 96.

Raw numbers: `bench/results/holdout-0.1.5.json`, `test-0.1.5.json`, `phreshphish-0.1.5.json`.

## 0.1.4 (2026-12-03): fresh held-out data, then new rules

### Held-out data, run before any rule was changed

These sets were first fetched after 0.1.3 was frozen and were run once with the 0.1.3 rules (`bench/results/holdout-0.1.3.json`; the command rules are the same in 0.1.4). `pnpm run bench:public -- --split holdout`.

| Set | Samples | Flagged | Rate (95% CI) |
|---|---:|---:|---|
| ClickFix Observer report payloads, 2026-11-09 to 2026-12-02 (attack commands) | 931 | 870 | 93.4% (91.7–94.9) |
| ClickFix Command Catalog, one command per technique from vendor reports | 52 | 42 | 80.8% (68.1–89.2) |
| ClickGrab reports after 2026-02 (new payloads only) | 3 | 2 | – |
| Legitimate paste-to-install commands (benign, collected by hand from install pages) | 60 | 19 | 31.7% (21.3–44.2) |
| OpenPhish community feed, 65 snapshots of 2026 (phishing links) | 17,801 | 3,300 with 0.1.3, 3,330 with 0.1.4 | 18.7% (18.1–19.3) |
| SpamAssassin ham e-mail links, test half (benign) | 7,042 | 3 | 0.04% (0.01–0.13) |

- **Paste-and-run commands are where the engine is strong, and this now rests on 931 fresh payloads instead of 6.** The payloads are not independent: grouped by template (hosts, paths and ids blanked) they are 76 templates, of which 50 have every payload flagged and 26 have none. So "93% of payloads" and "66% of templates" are both true; the first weighs campaigns by how often they were seen. The misses were not inspected, so they can still serve as held-out data.
- **One legitimate install command in three is flagged** (19 of 60; `curl … | sh`, `irm … | iex` and the like from rustup, Homebrew, Bun, uv, Chocolatey and others). These commands do download and run a script, so a question before running them is defensible, but a paste guard that warns on a third of honest installers will be ignored. This is the first measurement of that cost; an allow-list of well-known installer hosts is on the roadmap.
- **Fresh phishing links: 18.7% flagged**, higher than on PhiUSIIL and PhreshPhish (7–8%), with 0.34% false alarms against the ham links and Tranco. The 0.1.4 link rules add only 30 detections here (3,300 → 3,330): the campaigns they were written for are rare in this feed.
- **Links from legitimate e-mail** (newsletters, unsubscribe and sign-in links of 2002–2003) are almost never flagged. The dev half was used for tuning (it showed "gmail" inside "enigmail"); the test half above was run once.

### New rules in 0.1.4, on the earlier test sets (third run of the same data)

| Test set | Measure | 0.1.3 | 0.1.4 |
|---|---|---:|---:|
| PhiUSIIL URLs | Phishing links flagged / false alarms | 3,342 (7.4%) / 47 | 3,482 (7.7%) / 47 |
| Tranco top-100k home pages | False alarms | 191 (0.38%) | 190 (0.38%) |
| PhreshPhish test split | Phishing links flagged / false alarms | 5,262 (6.9%) / 102 | 5,722 (7.5%) / 98 |
| | Precision of a warning at a 5% / 1% / 0.05% phishing rate | 62.2% / 24.0% / 1.5% | 63.3% / 24.9% / 1.6% |
| CredData test half (4,803 true locations) | Precision / recall / F1 | 71.1% / 33.9% / 0.459 | 73.1% / 41.3% / 0.528 |
| CredData dev half (10,481; used for tuning) | Precision / recall / F1 | 73.4% / 20.9% / 0.326 | 89.0% / 65.5% / 0.755 |
| CredData, all repositories | Wrongly flagged lines / true locations found | 1,457 / 3,821 | 1,575 / 8,848 |

- **`secret.generic-key` (new, medium):** a name with "key", "secret" or "token" in it and a long machine-made value (hex, UUID, Base32 or Base64-like text that keeps switching between letter cases and digits). Over all repositories it fires on 5,026 true locations and 118 other lines. **The honest figure is the test half: recall 33.9% → 41.3%.** The dev half gained far more (20.9% → 65.5%) because it holds a few repositories with thousands of `Key = <hex>` lines; that gain says more about those repositories than about the rule. CredData category recall over all repositories: Key 3.9% → 90.3%, Secret 18.1% → 82.7%, Token 15.8% → 48.1%.
- **Link rules:** a link whose fragment is nothing but an e-mail address (or its Base64 form) is now a warning (`url.email-in-url` at medium): 0 benign / 804 phishing on the PhreshPhish train split and 0 of 11,346 ham links. An address in the query or at the end of the path stays a weak finding, because honest newsletters do that (33 ham links in the dev half). A whole link inside the path (`/go/https://…`) is now followed like a link in the query. Train split: 17,263 → 17,785 detections, 319 → 320 false alarms.
- PhreshPhish and PhiUSIIL have now been run three times and the idea for the e-mail rule came from looking at what 0.1.3 lost on the PhreshPhish test split, so their 0.1.4 rows are not held-out results. The OpenPhish and ham rows above are.

Raw numbers: `bench/results/holdout-0.1.3.json`, `holdout-0.1.4.json`, `test-0.1.4.json`, `phreshphish-0.1.4.json`, `creddata-0.1.4.json`.

## 0.1.3 against 0.1.2 (2026-12-03)

0.1.3 fixes false alarms that the 0.1.2 run showed. **These are not fresh held-out results:** the test sets had been run once for 0.1.2, and the false-alarm lists of that run (Tranco, PhreshPhish, CredData rule totals) are what pointed at the rules to fix. The fixes themselves were tuned only on data kept for tuning: the public dev split, the PhreshPhish **train** split (498,255 URLs) and the CredData **dev half** (repository id hash even). After the last change each test set was run once more.

| Test set | Measure | 0.1.2 | 0.1.3 |
|---|---|---:|---:|
| Tranco top-100k home pages (50,052 benign) | False alarms | 258 (0.52%) | 191 (0.38%) |
| PhiUSIIL URLs (45,229 phishing, 67,062 legitimate) | False alarms | 83 (0.12%) | 47 (0.07%) |
| | Phishing links flagged | 3,520 (7.8%) | 3,342 (7.4%) |
| | Precision | 97.7% | 98.6% |
| PhreshPhish test split (76,800 phishing, 91,260 benign) | False alarms | 241 (0.26%) | 102 (0.11%) |
| | Phishing links flagged | 6,472 (8.4%) | 5,262 (6.9%) |
| | Precision | 96.4% | 98.1% |
| | Precision of a warning at a 5% / 1% / 0.05% phishing rate | 48.4% / 15.3% / 0.9% | 62.2% / 24.0% / 1.5% |
| | Average precision, 24% benchmark | 0.541 | 0.540 |
| CredData, all 337 repositories (15,284 true locations) | Wrongly flagged lines | 6,056 | 1,457 |
| | True locations found | 4,260 (27.9%) | 3,821 (25.0%) |
| | Precision / F1 | 41.3% / 0.333 | 72.4% / 0.372 |
| CredData test half (4,803 true locations) | Precision / recall / F1 | 41.7% / 39.9% / 0.408 | 71.1% / 33.9% / 0.459 |

SMS and command results are unchanged (no rule of theirs was touched), except one benign tldr example fewer flagged (54 → 53).

What changed and what it cost:

- **False alarms fell by 26% (Tranco), 43% (PhiUSIIL), 58% (PhreshPhish) and 76% (CredData lines).** A warning is right more often: on PhreshPhish at a 5% phishing rate, 62 of 100 warnings instead of 48.
- **Fewer phishing links are flagged on PhreshPhish (8.4% → 6.9%), and almost all of that loss is one rule.** `url.executable-path` no longer treats a path ending in `.com` as a program file: on the train split such paths were 189 benign review and coupon pages (`trustpilot.com/review/shop.example.com`) against 106 phishing pages. The test split, collected later, holds campaigns the train split does not: about 1,180 of the 1,210 lost detections were made by this rule, most of them on links whose path ends in an e-mail address (`…/$name@gmail.com`) or in a second link (`…/l0/https://bucket.s3.amazonaws.com`). 0.1.2 flagged them for the wrong reason. Rules for the right reason (an e-mail address or a full link inside a link) are on the roadmap; on the train split an e-mail address in the fragment was 0 benign / 763 phishing and in the query 0 / 510, but PhreshPhish's benign pages are browsed pages, not newsletter links, so that needs a second benign source first.
- **Other link fixes** (all link fixes together on the train split: 737 → 348 false alarms, 17,449 → 17,250 detections, measured before the last small change): official Google country domains from Google's own list and Microsoft cloud domains from Microsoft's endpoint lists; `cloud.com`, `yastatic.net` and similar no longer look like a brand; brand keywords inside ordinary words (`revolution`, `teleamazonas`, `openaire`) and on fan, download and review sites are ignored; a brand name in the path of a long article-style address stays a low finding.
- **Secrets:** `secret.password-assignment` no longer flags code on the right-hand side (`password: String`, `self.password = new_password`), stand-in words (`"foobar"`, `'my-secret'`) or short names where a private key was expected; `secret.connection-string` skips documentation logins (`user:password@`). Lines flagged on a true location / elsewhere: password-assignment 1,818 / 5,553 → 1,443 / 1,239; connection-string 107 / 389 → 42 / 103. Recall fell from 27.9% to 25.0%: some real passwords are plain words and are now skipped.
- The weak link findings (free hosting platform, shortener, risky ending) were **not** raised to a warning although 99% of the PhreshPhish URLs that carry them are phishing: benign pages on such platforms are rare in this dataset, so this would be a shortcut of the data, as on PhiUSIIL.

Raw numbers: `bench/results/test-0.1.3.json`, `phreshphish-0.1.3.json`, `creddata-0.1.3.json`. The tuning tools are in the benchmark scripts: `bench:phreshphish -- --split train --misses 20` and `bench:creddata -- --samples 50` (dev half only).

## Protocol

1. **Data** (`bench/datasets.json`, fetched by `pnpm run bench:fetch` into the git-ignored `bench/.data/`, SHA-256 pinned, stored gzip + Base64 and decoded only in memory; URLs are analysed as strings and never opened).
2. **Split** every dataset into dev and test before any tuning: by SHA-256 of the registrable domain (URLs), of the normalised text (messages, near-duplicates removed), of the command, tldr page or ATT&CK technique (commands), and **by date** for ClickGrab (2025 reports = dev, 2026 = test, test payloads whose normalised form occurs in dev removed).
3. **Tune on dev only.** Dev results showed three general gaps in the SMS rules; fixed in 0.1.2 with per-rule tests and a deliberate golden-output update (see CHANGELOG): prize lures that ask you to call or text to claim, "card de-activated / account will block" scares, and account scares that ask you to phone a number (new `msg.callback-number` signal and `msg.combo.threat-callback`). Dev smishing recall rose from 11.8% to 28.0% and UCI spam recall from 5.1% to 11.7% with no new false alarms (2 of 2,434 and 2 of 2,268 ham before and after).
4. **Freeze**, then run the test split **once**: rules frozen at commit `d58f59a3137e7f0848cbd22fbd91f8f833d083cb` (the 0.1.2 work; `src/` SHA-256 `2b04492a53391ee601026f33e84b1dbf3903132365e09b43699878b7ae17e0a3`, recompute with `node bench/freeze-hash.ts`). No rule was changed after the test run. The next published result must use a new held-out slice (for example ClickGrab reports after 2026-02). 0.1.3 is reported separately above, as a second run on the same test data.
5. **Report** per dataset, never pooled: confusion counts; precision, recall and false-positive rate with Wilson 95% intervals; F1; the detection rate (TPR) when the 0–100 score threshold keeps the false-positive rate at or below 1% and 0.1%; precision recomputed for 5%, 1% and 0.1% prevalence; slices; cost per check. "Flagged" means level **medium or above**, the level at which SafetyCatch apps warn.

Raw numbers: `bench/results/test-0.1.2.json` and `bench/results/dev-0.1.2.json` (aggregates only, no sample text). Reproduce with `pnpm run bench:fetch && pnpm run bench:public -- --split test`. PhreshPhish and CredData have their own scripts and result files (see their sections).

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

## PhreshPhish: real browsing data (added 2026-12-02)

[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) v1.0.1 pairs page URLs with page HTML, collected from real traffic up to December 2025. Only the URL is used here: `bench/phreshphish.ts` reads the small columns of the official **test** split with HTTP range requests (21.5 MiB instead of 48 GB; the HTML is never downloaded). The rules were already frozen at 0.1.2 and had never been run on this data, so the whole test split is held out; it was run once. The official train split has not been fetched or looked at and is the tuning set for later releases.

| Set | Phishing | Benign | TP | FP | FN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 | Average precision | TPR at FPR ≤ 1% | TPR at FPR ≤ 0.1% |
|---|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|
| Test split, all samples | 76,800 | 91,260 | 6,472 | 241 | 70,328 | 96.4% (95.9–96.8) | 8.4% (8.2–8.6) | 0.26% (0.23–0.30) | 0.155 | 0.700 | 14.7% (score ≥ 16) | 3.7% (score ≥ 36) |
| Full benchmark (`benign.txt` + `phish.txt`, 24% phishing) | 28,476 | 90,262 | 1,355 | 240 | 27,121 | 85.0% (83.1–86.6) | 4.8% (4.5–5.0) | 0.27% (0.23–0.30) | 0.090 | 0.541 | 7.3% (score ≥ 16) | 3.2% (score ≥ 36) |

The dataset's own base-rate benchmarks (the same 90,262 benign pages plus a small sample of phishing pages; mean over all benchmarks of a rate, 95% bootstrap interval):

| Phishing base rate | Benchmarks | Phishing pages each | Average precision | Precision of a warning | Recall |
|---|---:|---:|---|---|---|
| 0.05% | 586 | 45 | 0.007 (0.006–0.007) | 0.9% (0.8–0.9) | 4.8% (4.5–5.0) |
| 0.1% | 296 | 90 | 0.011 (0.011–0.012) | 1.8% (1.7–1.8) | 4.8% (4.5–5.0) |
| 0.5% | 59 | 453 | 0.046 (0.045–0.048) | 8.2% (7.9–8.6) | 4.8% (4.6–5.0) |
| 1% | 29 | 911 | 0.084 (0.082–0.086) | 15.3% (14.7–15.9) | 4.8% (4.6–5.0) |
| 5% | 5 | 4,751 | 0.263 (0.258–0.267) | 48.4% (47.5–49.5) | 4.7% (4.6–4.9) |

Recall by detected page language (phishing pages / benign pages of that language): English 9.3% (FPR 0.27%), Spanish 15.5%, French 12.5%, Dutch 3.7%, German 2.0%, Danish 1.3%, Japanese 1.2%, Italian 0.5%. Benign pages are 89% English, so the false-positive intervals of the other languages are wide (for example French 0.14–1.16%).

Cost: 168,060 checks in 43 s on one core, mean / p95 253 / 481 µs per URL. Raw numbers: `bench/results/phreshphish-0.1.2.json`. Reproduce with `pnpm run bench:phreshphish -- fetch && pnpm run bench:phreshphish`.

What it shows:

- **From the link alone, SafetyCatch warns about 1 phishing page in 12 on the test split and 1 in 21 on the dataset's harder benchmark set.** Half of the missed phishing URLs (38,240 of 70,328) carry no finding at all; most of the rest have only a weak one (a free hosting platform, plain `http`, a risky TLD).
- **At realistic base rates a link-only warning is usually wrong.** With 1 phishing page in 1,000, fewer than 2 warnings in 100 are right; with 1 in 20, about half are. The 0.27% false-positive rate is small, but real traffic is almost all benign. This is the measured form of the "precision at realistic prevalence" estimate above and it is worse than the PhiUSIIL estimate suggested (5.9% at 0.1%).
- **The 0–100 score is a poor ranking signal for phishing.** The shortcut seen on PhiUSIIL (any finding at all catches 85% at ≤ 1% FPR) does not exist here: 14.7%. Average precision on the 24% benchmark is 0.541 against 0.92–0.98 for the paper's models, which also read the page HTML.
- False alarms on benign pages come mostly from links to executable files (`url.executable-path`, about 77 of 241) and from brand names in domains that the curated official-domain list does not know (`url.brand-in-domain`, about 69).

## CredData: secrets in source files (added 2026-12-02)

[CredData](https://github.com/Samsung/CredData) (Samsung) lists 337 public repositories at fixed commits and labels every suspected credential line in 11,030 of their files by hand. `bench/creddata.ts` fetches only those files with git (a file list per repository, then exactly the labelled files: 134 MB on disk instead of 337 full clones), with complete coverage: 337 of 337 repositories, 11,030 of 11,030 files, all 68,100 label rows. `scanSecrets` was run on every line of at least 7 characters, one line at a time, once, with the 0.1.2 rules that had never seen this data. A line is flagged when a credential rule of severity medium or above fires (email, phone, card and identity-number rules are not counted: CredData does not label them). A labelled-true location counts as found when a flagged line falls inside its line range; every other flagged line is a false alarm.

| Set | Repos | Lines scanned | True locations | TP | FP lines | FN | Precision (95% CI) | Recall (95% CI) | FPR per line | F1 |
|---|---:|---:|---:|---:|---:|---:|---|---|---:|---:|
| All repositories | 337 | 16,974,491 | 15,284 | 4,260 | 6,056 | 11,024 | 41.3% (40.3–42.2) | 27.9% (27.2–28.6) | 0.036% | 0.333 |
| Test half (repository id hash odd) | 169 | 2,228,525 | 4,803 | 1,918 | 2,687 | 2,885 | 41.7% (40.2–43.1) | 39.9% (38.6–41.3) | 0.121% | 0.408 |
| Dev half (repository id hash even) | 168 | 14,745,966 | 10,481 | 2,342 | 3,369 | 8,139 | 41.0% (39.7–42.3) | 22.3% (21.6–23.2) | 0.023% | 0.289 |

Neither half was used for tuning in 0.1.2, so all three rows are held out. From now on only the dev half may be used for tuning; the two halves differ a lot in content (the dev half holds most of the large JSON files), so they are not interchangeable.

Recall by CredData category (true locations):

| Found well | Found partly | Mostly missed |
|---|---|---|
| PEM private key 100% (1,193 of 1,193) | Bearer authorization 62.6% | Generic "Key" 4.1% (175 of 4,311) |
| JSON Web Token 98.9% (179 of 181) | Auth 56.2% | UUID 0.8% (20 of 2,441) |
| Azure access token 100% (23 of 23) | Password 49.5% (1,356 of 2,737) | Token 16.0% (181 of 1,134) |
| AWS multi 100% (34 of 34) | URL credentials 47.3% | Secret 20.4% (325 of 1,593) |
| Basic authorization 83.8% (580 of 692) | API 27.7% | NTLM, Salt, JWK, PASETO, PASERK, NKEY, Twilio, Firebase 0% |
| AWS client ID 74.2% (158 of 213) | | |

By rule (flagged lines on a true location / elsewhere): `secret.password-assignment` 1,818 / 5,553 (24.7% on true locations), `secret.private-key` 1,193 / 90, `secret.bearer-token` 766 / 3, `secret.connection-string` 107 / 389 (21.6%), `secret.aws-access-key` 158 / 19, `secret.jwt` 156 / 2; the token-format rules for Google, Slack, AWS secret keys, Azure storage, GitHub and Anthropic together fired 35 times with one false alarm.

Cost: 16,974,491 lines in 440 s on one core (26 µs per line). Raw numbers: `bench/results/creddata-0.1.2.json` (counts only, no file content). Reproduce with `pnpm run bench:creddata -- fetch && pnpm run bench:creddata` (needs git).

What it shows:

- **Fixed-format secrets are found reliably and with few false alarms**: private keys, JWTs, Authorization headers and cloud keys. Without the two loose rules below, 95% of flagged lines are on true locations (2,307 against 115 elsewhere).
- **Two rules cause 98% of the false alarms.** `secret.password-assignment` (`password = …`, `secret: …`, `api_key=…`) is right one time in four in source code, and `secret.connection-string` one time in five. Of the 6,056 false alarms, 4,669 are on lines CredData's reviewers looked at and judged not a credential (test values in code, variable names, example addresses). In a paste guard, where the question is "are you about to paste a password into a chat", these are often still worth a notice; as a source-code secret scanner they are noise.
- **Nearly three in four labelled credentials are missed**, mostly values with no recognisable format: generic keys (4.1%), UUIDs used as secrets (0.8%), tokens and secrets assigned to names the rules do not know. CredData's best scanner (CredSweeper) uses a trained model for exactly these.
- Speed is fine for whole files: about 38,000 lines per second on one core of an 8th-generation laptop CPU.

Caveats: the original file contents were scanned, not CredData's obfuscated copies, so results are close to but not identical with what CredData's own benchmark script would give; scoring is by line range, while CredData's current script also matches the rule category and value position; a multi-line secret is found only if one of its lines is flagged on its own.

## What the numbers say

- **Warnings are rarely wrong; most attacks are not warned about.** At the warning level, false-positive rates are 0.1–0.5% and precision on balanced data 93–98%, but recall is low: 8% of PhiUSIIL phishing links, 24% of smishing texts, 14% of Atomic Red Team commands.
- **Link-only phishing detection is weak without reputation.** Most PhiUSIIL phishing URLs carry only weak signals (plain `http`, a free hosting platform, a risky TLD). Counting any finding at all (score ≥ 1) would catch 85% at ≤ 1% FPR, but that FPR is measured on PhiUSIIL's legitimate URLs, which are mostly `https` home pages: this is a shortcut of the dataset (see the PhiUSIIL caveat below), not evidence that a score ≥ 1 rule would work on real browsing. The extension should treat weak URL findings as context and rely on reputation feeds and page signals for most phishing.
- **Tranco false alarms (0.52%)** come mostly from brand infrastructure domains missing from the curated official list (for example `azure.net`, `onmicrosoft.com`, `office365.us`, `images-amazon.com`, `google.org`), Google country domains on ccTLDs the engine treats as vanity endings (`google.com.tw`, `google.com.co`) and ordinary words (`zoom.earth`). Adding official domains needs a source per domain; it is on the roadmap.
- **SMS:** the older UK premium-rate and marketing spam in both sets is mostly out of scope (SafetyCatch warns on scams, not marketing); smishing recall is the relevant figure. Messages that only say "urgent" or "unusual activity" without a link, number or payment request stay below the warning level by design.
- **Commands:** ClickFix payloads are where the rules are aimed, and 5 of 6 held-out 2026 payloads were flagged (and 15 of 17 of the 2025 dev payloads), but six is far too few for a confident figure: the 95% interval is 44–97%. Precision against the benign command sets is low (8.5%) only because there are 6 positives against 21,102 negatives; at a realistic 1% ClickFix share of pastes it would be about 77%. Atomic Red Team mixes attack commands with lab and discovery steps (`whoami`, `reg query`) that a paste guard should not block, so its recall is a lower bound on coverage, not a target. The benign sets are documentation-style examples, so their false-positive rates (0.19–0.28%) are optimistic; most false alarms are documented credential-dump, persistence and destructive commands, which are risky to paste from an unknown page.

## Published comparators (not directly comparable)

| Domain | System and data | Published result | Why not comparable |
|---|---|---|---|
| URLs | PhreshPhish baselines on real browsing data (arXiv 2507.10854): linear, FFN, fine-tuned GTE (BERT-family), Gemini 2.5 Pro | Average precision 0.92–0.98 at a 24% phishing rate; 0.10–0.61 at 0.05%; precision at 90% recall below 9% at 0.05% | Same benchmark design (SafetyCatch: 0.541 and 0.007), but the models read URL **and** page HTML and are trained on the train split; the paper used v1.0.0, this run v1.0.1 |
| URLs | URL-string models on CIC-Trap4Phish (built partly from PhiUSIIL) (arXiv 2602.09015): BERT-Tiny, DeBERTa-v3, ModernBERT | F1 0.986–0.993 | Trained on a split of related data; overlapping sources inflate scores |
| SMS | Commercial SMS filters, Super SMS dataset (arXiv 2609.01171) | 52–94% accuracy on a balanced set; about 40–46% on homoglyph or invisible-character spam | Different, non-public data; accuracy on balanced data |
| Commands | Microsoft AMSI PowerShell model (arXiv 1905.09538) | about 90% TPR at < 0.1% FPR | Private data, full scripts rather than pasted one-liners |
| Secrets | CredData table, April 2022 (Samsung/CredData) | F1: CredSweeper 0.86, gitleaks 0.33, truffleHog3 0.24, detect-secrets 0.21, wraith 0.21, shhgit 0.13 | Same dataset family (SafetyCatch: F1 0.333, precision 41%, recall 28%), but the 2022 table used 297 repositories with 4,583 true lines and obfuscated values; this run 337 repositories with 15,284 true locations and original values; tool versions from 2022 |

## Datasets and caveats

| Dataset | Licence | Size used | Caveat |
|---|---|---|---|
| [IMC25 smishing](https://github.com/reportsmishing/Smishing-Dataset-IMC25) (ACM IMC 2025 artifact) | CC BY 4.0 | 33,869 reported SMS, original text column | Scam reports only; links, numbers and names replaced by placeholders; some rows are marketing or genuine; mostly 2017 to 2024 |
| [MOZ-Smishing](https://huggingface.co/datasets/MOZNLP/MOZ-Smishing) | CreativeML OpenRAIL-M (as stated on the card) | 2,561 SMS | Mozambican Portuguese, mobile-money heavy; some rows labelled legitimate are forwarded scam texts |
| [MASSIVE 1.1](https://huggingface.co/datasets/AmazonScience/massive), test part, nl/de/it/pt | CC BY 4.0 | 11,736 sentences | Voice-assistant requests, not SMS; honest only; no links, bank or parcel notices |
| `bench/honest-service-sms.json` | Apache-2.0 (this repository) | 60 messages | Written by hand by the maintainers, not real messages; dev only |
| [Rahmi & Wibisono Indonesian SMS](https://github.com/agustinustheo/indonesian-sms-spam-filtering/tree/master/training_script/corpus/external/rahmi2016) v1.0 | CC BY-SA 4.0 | 1,143 SMS | 2013 to 2016; some "fraud" rows read like promotions |
| [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (Prasad & Chandra, 2024) | CC BY 4.0 | 235,795 URLs (URL column only) | Labels inverted (1 = legitimate); legitimate URLs are mostly `https` home pages, phishing often `http` with paths, so scheme and path rules look better than they are |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) v1.0.1 (Dalton et al., 2025), official test split | CC BY 4.0; anti-phishing research only | 168,060 URLs (URL column only) | Page HTML ignored, so models that read the page are not comparable; language is the page language, not the URL |
| [CredData](https://github.com/Samsung/CredData) at commit `79d882f1` | labels Apache-2.0; each file under its repository's licence; fetched, not redistributed | 11,030 files, 16,974,491 lines, 15,284 true locations | Labels come from reviewing what earlier scanners reported, so secrets no scanner found are unlabelled; credentials in test folders count as true |
| [Tranco](https://tranco-list.eu/) list 947P2, top 100,000 | no licence stated for the list; fetched, not redistributed | 100,000 domains | Home pages only; easy negatives |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | 5,574 messages (deduplicated) | About 2011; spam from a UK forum, ham mostly from Singapore students |
| [Mishra & Soni SMS phishing](https://data.mendeley.com/datasets/f45bkkt8pr/1) | CC BY 4.0 | 5,971 messages | English only; shares material with UCI |
| [NL2Bash](https://github.com/TellinaTool/nl2bash) `data/bash` | MIT | 9,305 commands | Documentation style |
| [tldr-pages](https://github.com/tldr-pages/tldr) v2.3, English | CC BY 4.0 | about 32,000 examples | Documentation style; placeholders filled with their names |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) index | MIT | about 1,840 commands (manual tests skipped) | Default arguments filled in; many lab steps |
| [ClickGrab](https://github.com/MHaggis/ClickGrab) nightly reports (9 dated samples) | code Apache-2.0; lure data from abuse.ch URLhaus; fetched, not redistributed | 17 dev + 6 test unique payloads | Pattern-extracted fields cleaned by structure only (20–4,000 characters, not truncated, no HTML, no JavaScript, not a bare URL), independent of SafetyCatch's rules; still small |

Per-language results: all message sets are English only, so no per-language figures are given; the command sets are sliced by executor instead.

**Not run yet (next steps):** multilingual and perturbed (homoglyph, invisible-character) SMS sets, a labelled set of legitimate paste-to-install one-liners, and prompt-injection sets.
