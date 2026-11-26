# Performance

How much `safetycatch-engine` costs on a modest machine, before (0.1.1) and after (0.1.2) the low-resource work. Reproduce with `pnpm run build && pnpm run bench:perf` (add `-- --dist <folder>` to measure another build with the same harness).

## Machine and conditions

- Intel Core i5-8365U laptop (2019, 4 cores / 8 threads, 1.6 GHz base), 15.8 GiB RAM of which about 2 GiB was free, Windows 11, Node 24.14.0, 2026-11-26.
- Other agents were running on the machine. The numbers below come from one back-to-back run of both builds with the same harness (0.1.1 built from commit `17681c2`, then 0.1.2), so both saw similar load; a first baseline taken earlier the same day under heavier load gave the same picture (worst bait case 37 s, 109 of 216 bait cases above 5 ms).
- Low-end phones are roughly 5-10 times slower per core than this laptop ([Infrequently Noted](https://infrequently.org/2025/11/performance-inequality-gap-2026/)); scale accordingly.
- Engine inputs: the shipped bundle `dist/safetycatch-engine.js`. Typical inputs: the labelled corpus plus the extra golden inputs (`test/golden/extra.ts`), 30 rounds after 3 warm-up rounds, every call timed. Regex bait: 27 hostile inputs of 3-100 KB (`test/fixtures/bait.ts`), best of two warm runs.

## Results

| Measure | 0.1.1 | 0.1.2 | Target |
|---|---:|---:|---|
| Import (fresh process, median of 9) | 45.8 ms | 36.8 ms | |
| All eight first calls, one process | 93.5 ms | 51.3 ms | |
| Worst regex-bait case | 17,967 ms (`analyzeQrPayload`, host of 90,000 dots) | 7.1 ms | no check above 5 ms |
| Bait cases above 5 ms | 106 of 216 | 15 of 216 (all 5.1-7.1 ms) | 0 |
| Highest p95 on typical input | 934 µs (`analyzeMessage`) | 653 µs (`analyzeDownload`) | under 1 ms for every analyzer |
| Browser bundle, shipped (raw / gzip) | 597.3 / 168.6 KiB | 502.3 / 166.5 KiB (minified) | clearly smaller |
| `dist/` folder | 3.1 MB | 1.8 MB | |
| Heap after import / after 2,000 checks | 10.6 / 15.7 MiB | 10.7 / 13.2 MiB | |
| CLI, whole process (interleaved, median of 9) | 173 ms | 174 ms without, 158 ms with the compile cache | |

First call of each analyzer alone in a fresh process (median of 5, ms):

| Analyzer | 0.1.1 | 0.1.2 |
|---|---:|---:|
| analyzeUrl | 13.6 | 16.1 |
| analyzeCommand | 28.1 | 16.8 |
| analyzePageText | 25.5 | 9.7 |
| analyzeAuthFlow | 3.8 | 4.1 |
| analyzeQrPayload | 2.5 | 2.8 |
| scanSecrets | 7.2 | 4.3 |
| analyzeDownload | 13.5 | 13.9 |
| analyzeMessage | 37.3 | 21.5 |

Per check on typical input, warm (µs):

| Analyzer | 0.1.1 mean / p95 / p99 | 0.1.2 mean / p95 / p99 |
|---|---:|---:|
| analyzeUrl | 282 / 655 / 948 | 213 / 481 / 795 |
| analyzeCommand | 268 / 771 / 1,309 | 188 / 581 / 769 |
| analyzePageText | 249 / 693 / 1,125 | 156 / 498 / 882 |
| analyzeAuthFlow | 99 / 211 / 299 | 80 / 184 / 290 |
| analyzeQrPayload | 109 / 525 / 761 | 98 / 416 / 578 |
| scanSecrets | 68 / 102 / 128 | 85 / 159 / 508 |
| analyzeDownload | 411 / 742 / 912 | 391 / 653 / 939 |
| analyzeMessage | 328 / 934 / 1,171 | 222 / 588 / 757 |

`scanSecrets` became slightly slower on short typical pastes (the per-pattern pre-filter check costs more than the few cheap patterns it skips) and much faster on long input. Single maxima of 1-3 ms in both builds are garbage-collection or scheduling spikes.

Slowest regex-bait input per analyzer (ms):

| Analyzer | 0.1.1 | 0.1.2 |
|---|---:|---:|
| analyzeUrl | 10,519 (host of dots) | 7.1 (8,000 bidi/zero-width characters) |
| analyzeCommand | 183 (`curl ` × 15,000) | 7.1 (45 links ending in 2,040 dots) |
| analyzePageText | 25 | 6.4 |
| analyzeAuthFlow | 10,699 (host of dots) | 3.9 |
| analyzeQrPayload | 17,967 (host of dots) | 6.9 |
| scanSecrets | 33 | 4.9 |
| analyzeDownload | 9,525 (host of dots) | 4.2 |
| analyzeMessage | 85 | 6.8 |

The 5 ms bait target is met for 201 of 216 cases; the other 15 take 5.1-7.1 ms on 50-100 KB of hostile text on this laptop. Every remaining cost is linear in the input length (the analyzers stop at 100,000 characters).

## What changed

1. **Quadratic regular expressions removed.** V8 retries an unanchored `/x+$/` from every position of a long run that does not reach the end. `hostInfo`'s `/\.+$/` (a 90,000-character host name: 10-18 s, reached from every analyzer that parses a link), `base64ToBytes`' `/=+$/` (3 s on a padded Bing tracking link), `/[\s.]+$/` and `/\s{5,}\.ext$/` in `analyzeDownload`, and two trailing-punctuation trims are now linear loops (`trimEndWhile` in `src/core/text.ts`). The Base64-blob pattern starts only at the start of a run (look-behind). A bait test (`test/robustness.test.ts`) and the bait fixture cover these shapes.
2. **Literal pre-filters.** Each rule pattern's required literals are derived from its source (`src/core/prefilter.ts`); patterns whose literals are absent are skipped without being compiled or run. The best clause per pattern is precomputed (`src/rules/prefilters.generated.ts`, 19 KiB) so the first call does not analyse ~550 sources; long texts (2 KB and more) use all clauses and a trigram bitmap. This cut first calls of the text analyzers by 40-60% and bounded the bounded-gap command patterns (`curl … [^\n|]{0,400} …`) on bait.
3. **Normalise once, faster.** `normalizeForMatch` uses typed arrays and whole-string fast paths (identical output, tested against the 0.1.1 code): 90 KB of text 12.4 → 1.9 ms (ASCII), 48 → 3.4 ms (Hindi), 41 → 2.9 ms (Arabic).
4. **URL checks.** Official-brand lookups are computed once per host; `platformOf` uses a host-suffix index; edit distance gets a character-count lower bound and reuses its buffers; long hosts and paths get a trigram index; URL finding is skipped when no link can exist.
5. **Bundles.** Browser bundles are minified (licence texts in `dist/safetycatch-engine.LICENSES.txt`); `tsc` emits only declarations; the CLI is a launcher that enables Node's compile cache and imports the engine bundle instead of embedding a second copy. No Unicode-property regular expression remains on a hot path (one `\p{L}` is compiled lazily for characters outside the script table).

Every change was checked by the golden outputs (`test/golden/`): level, score and rule ids of all eight analyzers on about 1,500 inputs stayed identical. The only golden updates in 0.1.2 are the three deliberate SMS rule changes described in BENCHMARKS.md.

## Limits of these numbers

- One laptop, one day, background load; nothing measured on a real low-end phone or an old PC yet.
- The bundle got 16% smaller raw but only 1% smaller after gzip: minification removes about 139 KiB, but the speed work added about 44 KiB of code and tables (pre-filter, indexes), and whitespace and identifiers compress well anyway. Most of the bundle is data (Public Suffix List trie about 146 KiB, rules about 170 KiB, seven translations about 120 KiB).
- Browser costs (extension content scripts, PWAs) were not measured here.
