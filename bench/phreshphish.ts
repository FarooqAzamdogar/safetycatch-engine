// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// PhreshPhish (Dalton et al., arXiv 2507.10854): phishing and benign pages seen in
// real browsing. Only the URL of each page is used; the page HTML is never downloaded.
//
//   node bench/phreshphish.ts fetch            read the small columns of the official test
//                                              split (HTTP range requests on the Parquet
//                                              files, about 25 MiB instead of 48 GB) and the
//                                              benchmark id lists into bench/.data/
//   node bench/phreshphish.ts [--json <file>]  score every URL once and report
//   ... --split train                          the same for the official train split, the
//                                              tuning set (no benchmark lists); with
//                                              --misses <n> the report lists the benign
//                                              sites behind the n most common false alarms
//
// Rules are tuned on the train split only; the test split is for release results. The data is pinned to one dataset revision, and the SHA-256 of
// the extracted file is pinned in bench/datasets.json. URLs are analysed as
// strings and never opened.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { parseArgs } from 'node:util';
import { gunzipSync, gzipSync, zstdDecompressSync } from 'node:zlib';
import { asyncBufferFromUrl, parquetMetadataAsync, parquetReadObjects } from 'hyparquet';
import { analyzeUrl, ENGINE_VERSION, isAtLeast, registrableDomain } from '../src/index.ts';
import { DATA_DIR, MANIFEST_FILE, readManifest, sha256 } from './data.ts';
import { averagePrecision, bootstrapMean, ci, histogram, metrics, pct, type Rate, type Scored } from './metrics.ts';

const NAME = 'phreshphish';
type Split = 'train' | 'test';
const rowsFile = (split: Split): string => `${DATA_DIR}phreshphish-${split}.json.gz.b64`;
const rowsKey = (split: Split): string => (split === 'test' ? 'rows' : 'trainRows');
const BENCH_FILE = `${DATA_DIR}phreshphish-benchmarks.json.gz.b64`;
const HEADERS = { 'user-agent': 'safetycatch-engine-benchmark' };

/** Columnar copy of the test split without the page HTML. */
interface Rows {
  sha256: string[];
  url: string[];
  /** 1 = phish, 0 = benign. */
  label: Array<0 | 1>;
  target: Array<string | null>;
  date: Array<string | null>;
  lang: Array<string | null>;
}

/** Benchmark subsets as row indexes: every benchmark is `benign` plus one list of phishing rows. */
interface Benchmarks {
  benign: number[];
  full: number[];
  /** Folder name (for example `benchmark-005` = 0.05% phishing) to the phishing rows of each benchmark. */
  rates: Record<string, number[][]>;
}

const pack = (value: unknown): { text: string; hash: string } => {
  const raw = Buffer.from(JSON.stringify(value), 'utf8');
  return { text: gzipSync(raw, { level: 9 }).toString('base64'), hash: sha256(raw) };
};

function unpack<T>(path: string, expected: string | null | undefined): T {
  if (!existsSync(path)) throw new Error('PhreshPhish is not downloaded: run `node bench/phreshphish.ts fetch`');
  const raw = gunzipSync(Buffer.from(readFileSync(path, 'utf8'), 'base64'));
  if (expected && sha256(raw) !== expected) throw new Error(`${path}: SHA-256 differs from bench/datasets.json`);
  return JSON.parse(raw.toString('utf8')) as T;
}

function entry(): { revision: string; derived: Record<string, string | null> } {
  const e = readManifest().standalone.find((d) => d.name === NAME);
  if (!e?.revision) throw new Error('phreshphish is missing from bench/datasets.json');
  return { revision: e.revision, derived: e.derived ?? {} };
}

async function getText(url: string): Promise<string> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(url, { headers: HEADERS, redirect: 'follow' }).catch(() => undefined);
    if (res?.ok) return res.text();
    if (attempt >= 5 || (res && res.status !== 429 && res.status < 500)) throw new Error(`HTTP ${res?.status ?? 'error'} for ${url}`);
    await new Promise((r) => setTimeout(r, 2000 * 2 ** attempt));
  }
}

/** Run `task` over `items`, at most `width` at a time, keeping the order of the results. */
async function pool<T, R>(items: readonly T[], width: number, task: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: width }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await task(items[i] as T);
      }
    }),
  );
  return out;
}

async function fetchData(pin: boolean, split: Split): Promise<void> {
  const { revision, derived } = entry();
  const base = `https://huggingface.co/datasets/phreshphish/phreshphish/resolve/${revision}`;
  /** Entries of one folder: files, or sub-folders with `type = 'directory'`. */
  const tree = async (dir: string, type = 'file'): Promise<string[]> => {
    const out: string[] = [];
    let url: string | undefined = `https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/${revision}/${dir}?limit=1000`;
    while (url) {
      const res: Response = await fetch(url, { headers: HEADERS });
      if (!res.ok) throw new Error(`HTTP ${res.status} listing ${dir}`);
      out.push(...((await res.json()) as Array<{ type: string; path: string }>).filter((x) => x.type === type).map((x) => x.path));
      url = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') ?? '')?.[1];
    }
    return out;
  };
  mkdirSync(DATA_DIR, { recursive: true });

  const parquet = (await tree('data')).filter((p) => new RegExp(`/${split}-\\d+\\.parquet$`).test(p)).sort();
  if (parquet.length === 0) throw new Error(`no ${split} Parquet files found`);
  const rows: Rows = { sha256: [], url: [], label: [], target: [], date: [], lang: [] };
  let bytes = 0;
  for (const path of parquet) {
    const remote = await asyncBufferFromUrl({ url: `${base}/${path}`, requestInit: { headers: HEADERS } });
    const file = {
      byteLength: remote.byteLength,
      slice: async (start: number, end?: number): Promise<ArrayBuffer> => {
        const b = await remote.slice(start, end);
        bytes += b.byteLength;
        return b;
      },
    };
    const metadata = await parquetMetadataAsync(file);
    const part = await parquetReadObjects({
      file,
      metadata,
      columns: ['sha256', 'url', 'label', 'target', 'date', 'lang'],
      compressors: { ZSTD: (input: Uint8Array) => new Uint8Array(zstdDecompressSync(input)) },
    });
    for (const r of part) {
      const label = r['label'];
      if (label !== 'phish' && label !== 'benign') throw new Error(`${path}: unexpected label ${String(label)}`);
      const date = r['date'];
      rows.sha256.push(String(r['sha256']));
      rows.url.push(String(r['url']));
      rows.label.push(label === 'phish' ? 1 : 0);
      rows.target.push(typeof r['target'] === 'string' ? r['target'] : null);
      rows.date.push(date instanceof Date ? date.toISOString().slice(0, 10) : typeof date === 'string' ? date.slice(0, 10) : null);
      rows.lang.push(typeof r['lang'] === 'string' ? r['lang'] : null);
    }
    console.log(`read     ${path}: ${part.length} rows`);
  }
  console.log(`${rows.url.length} rows from ${parquet.length} files, ${(bytes / 1048576).toFixed(1)} MiB transferred (page HTML not downloaded)`);

  const hashes: Record<string, string> = {};
  const check = (key: string, hash: string): void => {
    if (derived[key] && derived[key] !== hash) throw new Error(`${key}: SHA-256 ${hash} differs from bench/datasets.json (${derived[key]}); the dataset revision or the extraction changed`);
    if (!derived[key] && !pin) throw new Error(`${key}: no pinned SHA-256 in bench/datasets.json (run with --pin to record ${hash})`);
    hashes[key] = hash;
  };
  const packedRows = pack(rows);
  check(rowsKey(split), packedRows.hash);
  writeFileSync(rowsFile(split), packedRows.text);

  if (split === 'test') {
  const index = new Map(rows.sha256.map((h, i) => [h, i]));
  const ids = async (path: string): Promise<number[]> =>
    (await getText(`${base}/${path}`))
      .split(/\s+/)
      .filter((h) => h.length > 0)
      .map((h) => {
        const i = index.get(h);
        if (i === undefined) throw new Error(`${path}: id ${h.slice(0, 12)} is not in the test split`);
        return i;
      });
  const subdirs = (await tree('benchmark', 'directory')).map((p) => p.split('/').pop() ?? '').sort();
  const benchmarks: Benchmarks = { benign: await ids('benchmark/benign.txt'), full: await ids('benchmark/phish.txt'), rates: {} };
  for (const dir of subdirs) {
    const files = (await tree(`benchmark/${dir}`)).filter((p) => p.endsWith('.txt')).sort((a, b) => Number.parseInt(a.split('/').pop() ?? '', 10) - Number.parseInt(b.split('/').pop() ?? '', 10));
    benchmarks.rates[dir] = await pool(files, 6, ids);
    console.log(`read     benchmark/${dir}: ${files.length} benchmarks`);
  }

  const packedBench = pack(benchmarks);
  check('benchmarks', packedBench.hash);
  writeFileSync(BENCH_FILE, packedBench.text);
  }
  if (pin && Object.entries(hashes).some(([k, h]) => derived[k] !== h)) {
    const manifest = readManifest();
    const e = manifest.standalone.find((d) => d.name === NAME);
    if (e) e.derived = { ...e.derived, ...hashes };
    writeFileSync(MANIFEST_FILE, `${JSON.stringify(manifest, null, 2)}\n`);
    console.log('pinned new hashes in bench/datasets.json');
  }
  console.log('done');
}

function report(jsonFile: string | undefined, split: Split, misses: number): void {
  const { revision, derived } = entry();
  const rows = unpack<Rows>(rowsFile(split), derived[rowsKey(split)]);
  const bench: Benchmarks = split === 'test' ? unpack<Benchmarks>(BENCH_FILE, derived['benchmarks']) : { benign: [], full: [], rates: {} };
  const n = rows.url.length;

  const t0 = performance.now();
  const scored: Scored[] = new Array<Scored>(n);
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    const v = analyzeUrl(rows.url[i] as string);
    const us = (performance.now() - t) * 1000;
    scored[i] = { label: rows.label[i] as 0 | 1, score: v.score, flagged: isAtLeast(v.level, 'medium'), us, slice: rows.lang[i] ?? undefined, rules: v.findings.map((f) => f.ruleId) };
  }
  const seconds = (performance.now() - t0) / 1000;
  const pick = (idx: readonly number[]): Scored[] => idx.map((i) => scored[i] as Scored);
  const ap = (pos: readonly Scored[], neg: readonly Scored[]): number => averagePrecision(histogram(pos.map((r) => r.score)), histogram(neg.map((r) => r.score)));

  const out: string[] = [];
  out.push(`SafetyCatch engine ${ENGINE_VERSION} on PhreshPhish (official ${split} split, revision ${revision.slice(0, 12)}), ${new Date().toISOString().slice(0, 10)}. URL string only; flagged = level medium or above.`, '');
  out.push('| Set | Positives | Negatives | TP | FP | FN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 | Average precision | TPR at FPR ≤1% | TPR at FPR ≤0.1% |');
  out.push('|---|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|');
  const benign = pick(bench.benign);
  const sets: Array<[string, Scored[]]> =
    split === 'test'
      ? [
          ['Test split, all samples', scored],
          ['Full benchmark (benign.txt + phish.txt)', [...benign, ...pick(bench.full)]],
        ]
      : [['Train split (tuning set), all samples', scored]];
  const summary: Record<string, unknown> = {};
  for (const [name, set] of sets) {
    const m = metrics(set);
    const a = ap(set.filter((r) => r.label === 1), set.filter((r) => r.label === 0));
    summary[name] = { ...m, averagePrecision: a };
    const at = (x: typeof m.tprAtFpr1): string => (x ? `${pct(x.tpr)} (score ≥ ${x.threshold})` : 'none');
    out.push(`| ${name} | ${m.positives} | ${m.negatives} | ${m.tp} | ${m.fp} | ${m.fn} | ${ci(m.precision)} | ${ci(m.recall)} | ${ci(m.fpr, 2)} | ${m.f1?.toFixed(3) ?? 'n/a'} | ${a.toFixed(3)} | ${at(m.tprAtFpr1)} | ${at(m.tprAtFpr01)} |`);
  }

  // Base-rate benchmarks: the same benign set plus one small list of phishing pages each.
  const negHist = histogram(benign.map((r) => r.score));
  const fp = benign.filter((r) => r.flagged).length;
  if (split === 'test') out.push('', '#### Benchmarks at a fixed phishing base rate (mean over the benchmarks of a folder, 95% bootstrap interval)', '');
  if (split === 'test') out.push('| Base rate | Benchmarks | Phishing pages each | Average precision | Precision of a warning | Recall |', '|---|---:|---:|---|---|---|');
  const rates: Record<string, unknown> = {};
  const span = (v: Rate, d = 3): string => `${v[0].toFixed(d)} (${v[1].toFixed(d)}–${v[2].toFixed(d)})`;
  for (const dir of Object.keys(bench.rates).sort()) {
    const lists = bench.rates[dir] as number[][];
    const aps: number[] = [];
    const precisions: number[] = [];
    const recalls: number[] = [];
    for (const list of lists) {
      const pos = pick(list);
      const tp = pos.filter((r) => r.flagged).length;
      aps.push(averagePrecision(histogram(pos.map((r) => r.score)), negHist));
      precisions.push(tp + fp > 0 ? tp / (tp + fp) : 0);
      recalls.push(tp / pos.length);
    }
    const each = lists.reduce((s, l) => s + l.length, 0) / lists.length;
    const base = each / (each + benign.length);
    const row = { benchmarks: lists.length, phishEach: each, baseRate: base, averagePrecision: bootstrapMean(aps), precision: bootstrapMean(precisions), recall: bootstrapMean(recalls) };
    rates[dir] = row;
    out.push(`| ${pct(base, 2)} (${dir}) | ${lists.length} | ${each.toFixed(0)} | ${span(row.averagePrecision)} | ${ci(row.precision)} | ${ci(row.recall)} |`);
  }

  // Slices by detected page language (positives of the language against its own benign pages).
  const langs = new Map<string, Scored[]>();
  for (const r of scored) {
    const k = r.slice ?? '(none)';
    let list = langs.get(k);
    if (!list) langs.set(k, (list = []));
    list.push(r);
  }
  out.push('', '#### By page language (languages with at least 300 phishing pages)', '', '| Language | Phishing | Benign | Recall (95% CI) | FPR (95% CI) |', '|---|---:|---:|---|---|');
  const slices: Record<string, unknown> = {};
  for (const [lang, list] of [...langs].sort((a, b) => b[1].length - a[1].length)) {
    const m = metrics(list);
    if (m.positives < 300) continue;
    slices[lang] = { positives: m.positives, negatives: m.negatives, recall: m.recall, fpr: m.fpr };
    out.push(`| ${lang} | ${m.positives} | ${m.negatives} | ${ci(m.recall)} | ${ci(m.fpr, 2)} |`);
  }

  // What fires: rule ids only, never sample text.
  const tally = (list: readonly Scored[]): string[] => {
    const counts = new Map<string, number>();
    for (const r of list) {
      const key = r.rules.length > 0 ? [...new Set(r.rules)].sort().join(' ') : '(no finding)';
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, c]) => `  - ${c} × ${k}`);
  };
  out.push('', '#### Most common rule sets (rule ids only)', '- missed phishing pages:', ...tally(scored.filter((r) => r.label === 1 && !r.flagged)), '- false alarms on benign pages:', ...tally(scored.filter((r) => r.label === 0 && r.flagged)));

  if (split === 'train' && misses > 0) {
    // Tuning aid: benign sites behind the false alarms, per rule (benign host names only).
    const byRule = new Map<string, Map<string, number>>();
    scored.forEach((r, i) => {
      if (r.label !== 0 || !r.flagged) return;
      const site = registrableDomain(rows.url[i] as string) ?? '(no domain)';
      for (const rule of new Set(r.rules)) {
        let m = byRule.get(rule);
        if (!m) byRule.set(rule, (m = new Map()));
        m.set(site, (m.get(site) ?? 0) + 1);
      }
    });
    const sets = new Map<string, [number, number]>();
    for (const r of scored) {
      const key = r.rules.length > 0 ? [...new Set(r.rules)].sort().join(' ') : '(no finding)';
      let c = sets.get(key);
      if (!c) sets.set(key, (c = [0, 0]));
      c[r.label]++;
    }
    out.push('', '#### Train split: rule sets by how often they are phishing (benign / phishing)');
    for (const [k, [b, ph]] of [...sets].sort((x, y) => y[1][0] + y[1][1] - (x[1][0] + x[1][1])).slice(0, misses)) out.push(`- ${b} / ${ph} (${pct(ph / (b + ph))} phishing): ${k}`);
    out.push('', '#### Train split: benign sites behind false alarms, by rule');
    for (const [rule, m] of [...byRule].sort((a, b) => b[1].size - a[1].size)) {
      out.push(`- ${rule} (${m.size} sites): ${[...m].sort((a, b) => b[1] - a[1]).slice(0, misses).map(([k, c]) => (c > 1 ? `${k} ×${c}` : k)).join(', ')}`);
    }
  }

  const all = metrics(scored);
  const machine = `${os.cpus()[0]?.model.trim()}, Node ${process.version}`;
  out.push('', `${n} checks in ${seconds.toFixed(1)} s; mean / p95 per check ${all.costUs.mean.toFixed(0)} / ${all.costUs.p95.toFixed(0)} µs. Machine: ${machine}.`);
  console.log(out.join('\n'));
  if (jsonFile) {
    writeFileSync(jsonFile, `${JSON.stringify({ dataset: 'PhreshPhish', revision, split: `official ${split}`, engine: ENGINE_VERSION, date: new Date().toISOString(), machine, summary, baseRates: rates, languages: slices }, null, 2)}\n`);
  }
}

const { values, positionals } = parseArgs({
  options: { json: { type: 'string' }, pin: { type: 'boolean', default: false }, split: { type: 'string', default: 'test' }, misses: { type: 'string' } },
  allowPositionals: true,
});
if (values.split !== 'train' && values.split !== 'test') throw new Error('--split must be train or test');
if (positionals[0] === 'fetch') await fetchData(values.pin, values.split);
else report(values.json, values.split, Number(values.misses ?? 0));
