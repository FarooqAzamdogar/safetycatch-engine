// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// CredData (Samsung): source files of public repositories with every suspected
// credential line reviewed by hand. Used here to measure `scanSecrets`.
//
//   node bench/creddata.ts fetch            get the labels (meta/*.csv) at a pinned CredData
//                                           commit, then, for every repository in its
//                                           snapshot, the labelled files at the pinned commit
//   node bench/creddata.ts [--json <file>]  scan every line once and report
//   ... --missed <n>                        tuning aid, dev half only: also print every n-th missed credential line
//   ... --samples <n>                       tuning aid, dev half only: also print every n-th
//                                           false-alarm line (a line not labelled as a credential)
//
// CredData's own script clones every repository in full. This one asks git for
// the file list only (a blob-less fetch of one commit) and then for exactly the
// labelled files, so the download is a small part of a clone. The files stay
// inside git object stores under bench/.data/creddata/ (git-ignored, compressed,
// checked by git's own hashes); nothing is checked out and nothing is executed.
//
// Difference from CredData's published numbers: this reads the original file
// contents, not CredData's obfuscated copies (its obfuscation replaces each
// credential in place with a random value of the same shape; line numbers are the
// same). No sample text or credential is printed or written to the results.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { parseArgs } from 'node:util';
import { crc32 } from 'node:zlib';
import { ENGINE_VERSION, listRules, scanSecrets } from '../src/index.ts';
import { DATA_DIR, readManifest } from './data.ts';
import { csvRows, type HashSplit, splitOf } from './load.ts';
import { ci, pct, rate } from './metrics.ts';

const ROOT = `${DATA_DIR}creddata/`;
const META_DIR = `${ROOT}_creddata.git`;
const MARKER = 'safetycatch.json';
const GIT = process.platform === 'win32' ? 'git.exe' : 'git';
// Never prompt and never offer stored credentials: every repository here is public.
const GIT_ENV = { ...process.env, GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' };

function git(dir: string, args: readonly string[], input?: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const child = spawn(GIT, ['-c', 'credential.helper=', '-C', dir, ...args], { env: GIT_ENV, stdio: ['pipe', 'pipe', 'pipe'] });
    const out: Buffer[] = [];
    let err = '';
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => (err += c.toString('utf8')));
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(Buffer.concat(out)) : reject(new Error(`git ${args[0]} failed (${code}): ${err.trim().split('\n').pop() ?? ''}`))));
    child.stdin.on('error', () => undefined);
    child.stdin.end(input ?? '');
  });
}

interface TreeFile {
  oid: string;
  path: string;
}

/** A bare repository holding the trees of one commit and no file contents. */
async function fetchTree(dir: string, url: string, commit: string): Promise<TreeFile[]> {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  await git(dir, ['init', '-q', '--bare']);
  await git(dir, ['remote', 'add', 'origin', url]);
  await git(dir, ['config', 'remote.origin.promisor', 'true']);
  await git(dir, ['config', 'remote.origin.partialclonefilter', 'blob:none']);
  await git(dir, ['fetch', '-q', '--depth', '1', '--filter=blob:none', '--no-tags', 'origin', commit]);
  const out: TreeFile[] = [];
  for (const rec of (await git(dir, ['ls-tree', '-r', '-z', commit])).toString('utf8').split('\0')) {
    // "<mode> <type> <oid>\t<path>"; regular files only (CredData skips symbolic links).
    const m = /^(\d{6}) blob ([0-9a-f]{40,64})\t([\s\S]+)$/.exec(rec);
    if (m && m[1] !== '120000') out.push({ oid: m[2] as string, path: m[3] as string });
  }
  return out;
}

/** Download the given objects in one request. */
const fetchBlobs = (dir: string, oids: readonly string[]): Promise<Buffer> =>
  git(dir, ['-c', 'fetch.negotiationAlgorithm=noop', 'fetch', '-q', 'origin', '--no-tags', '--no-write-fetch-head', '--recurse-submodules=no', '--filter=blob:none', '--stdin'], `${oids.join('\n')}\n`);

/** Contents of objects already in the store, read in batches of at most about 48 MiB. */
async function* readBlobs(dir: string, oids: readonly string[]): AsyncGenerator<[string, Buffer]> {
  const sizes = (await git(dir, ['cat-file', '--batch-check'], `${oids.join('\n')}\n`))
    .toString('utf8')
    .split('\n')
    .filter((l) => l.length > 0)
    .map((l) => {
      const [oid = '', type = '', size = '0'] = l.split(' ');
      if (type !== 'blob') throw new Error(`object ${oid} is ${type}, not a blob`);
      return { oid, size: Number(size) };
    });
  let batch: string[] = [];
  let total = 0;
  const flush = async function* (): AsyncGenerator<[string, Buffer]> {
    if (batch.length === 0) return;
    const buf = await git(dir, ['cat-file', '--batch'], `${batch.join('\n')}\n`);
    let p = 0;
    for (const oid of batch) {
      const nl = buf.indexOf(0x0a, p);
      const size = Number(buf.subarray(p, nl).toString('latin1').split(' ')[2]);
      yield [oid, buf.subarray(nl + 1, nl + 1 + size)];
      p = nl + 1 + size + 1;
    }
    batch = [];
    total = 0;
  };
  for (const s of sizes) {
    if (total + s.size > 48 * 1048576) yield* flush();
    batch.push(s.oid);
    total += s.size;
  }
  yield* flush();
}

interface MetaRow {
  fileId: string;
  start: number;
  end: number;
  truth: boolean;
  categories: string[];
}

interface Repo {
  /** CredData repository id: CRC-32 of the 32-byte snapshot key. */
  id: string;
  url: string;
  commit: string;
  rows: MetaRow[];
}

interface Marker {
  commit: string;
  /** For a repository: CredData file id (first 8 hex digits of the SHA-256 of the path) to git object id. For CredData itself: path to object id. */
  files: Record<string, string>;
  missing?: string[];
}

const readMarker = (dir: string): Marker | undefined => (existsSync(`${dir}/${MARKER}`) ? (JSON.parse(readFileSync(`${dir}/${MARKER}`, 'utf8')) as Marker) : undefined);

function pinnedRevision(): string {
  const e = readManifest().standalone.find((d) => d.name === 'creddata');
  if (!e?.revision) throw new Error('creddata is missing from bench/datasets.json');
  return e.revision;
}

/** Snapshot and labels from the CredData repository in the local store. */
async function readCredData(revision: string): Promise<Repo[]> {
  const marker = readMarker(META_DIR);
  if (marker?.commit !== revision) throw new Error('CredData labels are not downloaded at the pinned revision: run `node bench/creddata.ts fetch`');
  const byOid = new Map(Object.entries(marker.files).map(([path, oid]) => [oid, path]));
  const text = new Map<string, string>();
  for await (const [oid, data] of readBlobs(META_DIR, [...byOid.keys()])) text.set(byOid.get(oid) as string, data.toString('utf8'));
  const snapshot = JSON.parse(text.get('snapshot.json') ?? '{}') as Record<string, string>;
  const repos: Repo[] = [];
  for (const [key, url] of Object.entries(snapshot)) {
    if (!/^[0-9a-f]{64}$/.test(key)) throw new Error(`bad snapshot key ${key}`);
    const id = (crc32(Buffer.from(key, 'hex')) >>> 0).toString(16).padStart(8, '0');
    const rows: MetaRow[] = [];
    let cols: Record<string, number> | undefined;
    for (const row of csvRows(text.get(`meta/${id}.csv`) ?? '')) {
      if (!cols) {
        cols = Object.fromEntries(row.map((h, i) => [h.trim(), i]));
        continue;
      }
      const get = (name: string): string => row[cols?.[name] ?? -1] ?? '';
      const start = Number(get('LineStart'));
      const end = Number(get('LineEnd'));
      if (!get('FileID') || !Number.isInteger(start) || !Number.isInteger(end)) continue;
      rows.push({ fileId: get('FileID'), start, end: Math.max(start, end), truth: get('GroundTruth') === 'T', categories: get('Category').split(':').filter((c) => c.length > 0) });
    }
    repos.push({ id, url, commit: key.slice(0, 40), rows });
  }
  return repos.sort((a, b) => a.id.localeCompare(b.id));
}

async function fetchData(only: string | undefined): Promise<void> {
  const revision = pinnedRevision();
  mkdirSync(ROOT, { recursive: true });
  if (readMarker(META_DIR)?.commit !== revision) {
    const tree = (await fetchTree(META_DIR, 'https://github.com/Samsung/CredData', revision)).filter((f) => f.path === 'snapshot.json' || /^meta\/[0-9a-f]{8}\.csv$/.test(f.path));
    await fetchBlobs(META_DIR, tree.map((f) => f.oid));
    const marker: Marker = { commit: revision, files: Object.fromEntries(tree.map((f) => [f.path, f.oid])) };
    writeFileSync(`${META_DIR}/${MARKER}`, JSON.stringify(marker));
    console.log(`fetched  CredData labels (${tree.length - 1} meta files) at ${revision.slice(0, 12)}`);
  }
  const repos = (await readCredData(revision)).filter((r) => r.rows.length > 0 && (!only || r.id === only));
  let started = 0;
  let failed = 0;
  const work = async (): Promise<void> => {
    while (started < repos.length) {
      const repo = repos[started++] as Repo;
      const dir = `${ROOT}${repo.id}.git`;
      const tag = `${String(started).padStart(3)}/${repos.length} ${repo.id}`;
      if (readMarker(dir)?.commit === repo.commit) continue;
      const wanted = new Set(repo.rows.map((r) => r.fileId));
      try {
        const t0 = performance.now();
        const files: Record<string, string> = {};
        for (const f of await fetchTree(dir, repo.url, repo.commit)) {
          // As CredData's download_data.py: XML files are left out, the id is a hash of the path.
          if (f.path.endsWith('.xml')) continue;
          const id = createHash('sha256').update(f.path, 'utf8').digest('hex').slice(0, 8);
          if (wanted.has(id)) files[id] = f.oid;
        }
        const oids = [...new Set(Object.values(files))];
        if (oids.length > 0) await fetchBlobs(dir, oids);
        const marker: Marker = { commit: repo.commit, files, missing: [...wanted].filter((id) => !(id in files)) };
        writeFileSync(`${dir}/${MARKER}`, JSON.stringify(marker));
        console.log(`fetched  ${tag}: ${oids.length} files${(marker.missing ?? []).length > 0 ? `, ${(marker.missing ?? []).length} not found` : ''} in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
      } catch (e) {
        failed++;
        rmSync(dir, { recursive: true, force: true });
        console.log(`FAILED   ${tag}: ${(e as Error).message.slice(0, 160)}`);
      }
    }
  };
  await Promise.all(Array.from({ length: 4 }, work));
  console.log(failed > 0 ? `${failed} repositories could not be fetched (run again to retry; the report says how many are covered)` : 'done');
}

interface Tally {
  repos: number;
  files: number;
  lines: number;
  /** Labelled-true credential locations (file + line range). */
  positives: number;
  tp: number;
  fn: number;
  /** Flagged lines that are not inside a true location. */
  fp: number;
  fpLabelledFalse: number;
  fpUnlabelled: number;
  truncatedLines: number;
  scanMs: number;
}
const emptyTally = (): Tally => ({ repos: 0, files: 0, lines: 0, positives: 0, tp: 0, fn: 0, fp: 0, fpLabelledFalse: 0, fpUnlabelled: 0, truncatedLines: 0, scanMs: 0 });

interface Location {
  start: number;
  end: number;
  truth: boolean;
  categories: Set<string>;
  hit: boolean;
}

async function report(jsonFile: string | undefined, sampleEvery: number, missedEvery: number): Promise<void> {
  const samples: string[] = [];
  const missed: string[] = [];
  let misses = 0;
  let falseAlarms = 0;
  const revision = pinnedRevision();
  const repos = await readCredData(revision);
  const warnLevels = new Set(['medium', 'high', 'critical']);
  const credentialRules = new Set(
    listRules()
      .filter((r) => r.analyzer === 'secrets' && r.tags.includes('credential') && warnLevels.has(r.severity))
      .map((r) => r.id),
  );
  const tallies: Record<HashSplit, Tally> = { dev: emptyTally(), test: emptyTally() };
  const byRule = new Map<string, { tp: number; fp: number }>();
  const byCategory = new Map<string, { positives: number; detected: number }>();
  const coverage = { repos: repos.length, withLabels: 0, fetched: 0, labelledFiles: 0, filesRead: 0, rows: 0, rowsCovered: 0, rowsPastEndOfFile: 0 };
  let keyHeaderNextToTrue = 0;

  for (const repo of repos) {
    coverage.rows += repo.rows.length;
    if (repo.rows.length === 0) continue;
    coverage.withLabels++;
    coverage.labelledFiles += new Set(repo.rows.map((r) => r.fileId)).size;
    const dir = `${ROOT}${repo.id}.git`;
    const marker = readMarker(dir);
    if (marker?.commit !== repo.commit) continue;
    coverage.fetched++;
    const tally = tallies[splitOf(repo.id)];
    tally.repos++;
    const rowsByFile = new Map<string, MetaRow[]>();
    for (const r of repo.rows) {
      let list = rowsByFile.get(r.fileId);
      if (!list) rowsByFile.set(r.fileId, (list = []));
      list.push(r);
    }
    const idsByOid = new Map<string, string[]>();
    for (const [id, oid] of Object.entries(marker.files)) idsByOid.set(oid, [...(idsByOid.get(oid) ?? []), id]);
    for await (const [oid, data] of readBlobs(dir, [...idsByOid.keys()])) {
      const lines = data.toString('utf8').replace(/\r\n?/g, '\n').split('\n');
      for (const fileId of idsByOid.get(oid) ?? []) {
        coverage.filesRead++;
        tally.files++;
        const rows = rowsByFile.get(fileId) ?? [];
        coverage.rowsCovered += rows.length;
        // Locations: one per distinct line range; true when any row there is labelled T.
        const locations = new Map<string, Location>();
        for (const r of rows) {
          if (r.start > lines.length) coverage.rowsPastEndOfFile++;
          const key = `${r.start}-${r.end}`;
          let loc = locations.get(key);
          if (!loc) locations.set(key, (loc = { start: r.start, end: r.end, truth: false, categories: new Set(), hit: false }));
          if (r.truth) {
            loc.truth = true;
            for (const c of r.categories) loc.categories.add(c);
          }
        }
        const onLine = new Map<number, Location[]>();
        for (const loc of locations.values()) {
          for (let l = loc.start; l <= loc.end; l++) onLine.set(l, [...(onLine.get(l) ?? []), loc]);
        }
        const t0 = performance.now();
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i] as string;
          // CredData counts a line when it has at least 7 characters besides surrounding space.
          if (line.length < 7 || line.trim().length < 7) continue;
          tally.lines++;
          const v = scanSecrets(line, { redactMinSeverity: 'critical' });
          if (v.truncated) tally.truncatedLines++;
          if (v.findings.length === 0) continue;
          const fired = v.findings.map((f) => f.ruleId).filter((id) => credentialRules.has(id));
          if (fired.length === 0) continue;
          const here = onLine.get(i + 1) ?? [];
          const trueHere = here.filter((l) => l.truth);
          for (const l of trueHere) l.hit = true;
          for (const id of fired) {
            let r = byRule.get(id);
            if (!r) byRule.set(id, (r = { tp: 0, fp: 0 }));
            if (trueHere.length > 0) r.tp++;
            else r.fp++;
          }
          if (trueHere.length === 0) {
            tally.fp++;
            if (sampleEvery > 0 && splitOf(repo.id) === 'dev' && falseAlarms++ % sampleEvery === 0) samples.push(`${fired.join('+')} [${here.length > 0 ? 'F' : '-'}] ${line.trim().slice(0, 150)}`);
            if (here.length > 0) tally.fpLabelledFalse++;
            else tally.fpUnlabelled++;
            if (fired.includes('secret.private-key') && [i, i + 2].some((l) => (onLine.get(l) ?? []).some((x) => x.truth))) keyHeaderNextToTrue++;
          }
        }
        tally.scanMs += performance.now() - t0;
        for (const loc of locations.values()) {
          if (!loc.truth) continue;
          tally.positives++;
          if (loc.hit) tally.tp++;
          else {
            tally.fn++;
            if (missedEvery > 0 && splitOf(repo.id) === 'dev' && misses++ % missedEvery === 0) missed.push(`[${[...loc.categories].join(',')}] ${(lines[loc.start - 1] ?? '').trim().slice(0, 170)}`);
          }
          for (const c of loc.categories) {
            let k = byCategory.get(c);
            if (!k) byCategory.set(c, (k = { positives: 0, detected: 0 }));
            k.positives++;
            if (loc.hit) k.detected++;
          }
        }
      }
    }
  }

  const sum = (a: Tally, b: Tally): Tally => {
    const out = emptyTally();
    for (const k of Object.keys(out) as Array<keyof Tally>) out[k] = a[k] + b[k];
    return out;
  };
  const sets: Array<[string, Tally]> = [
    ['All fetched repositories', sum(tallies.dev, tallies.test)],
    ['Test half (repository id hash odd)', tallies.test],
    ['Dev half (repository id hash even)', tallies.dev],
  ];
  const out: string[] = [];
  out.push(`SafetyCatch engine ${ENGINE_VERSION}, scanSecrets on CredData (labels at ${revision.slice(0, 12)}), ${new Date().toISOString().slice(0, 10)}. One line at a time; flagged = a credential rule of severity medium or above fired on the line.`, '');
  out.push(
    `Coverage: ${coverage.fetched} of ${coverage.withLabels} labelled repositories fetched (${coverage.repos} in the snapshot); ${coverage.filesRead} of ${coverage.labelledFiles} labelled files read; ${coverage.rowsCovered} of ${coverage.rows} label rows covered; ${coverage.rowsPastEndOfFile} rows point past the end of their file.`,
    '',
  );
  out.push('| Set | Repos | Files | Lines scanned | True locations | TP | FP lines | FN | Precision (95% CI) | Recall (95% CI) | FPR per line | F1 | µs/line |');
  out.push('|---|---:|---:|---:|---:|---:|---:|---:|---|---|---:|---:|---:|');
  const summary: Record<string, unknown> = {};
  for (const [name, t] of sets) {
    const precision = t.tp + t.fp > 0 ? rate(t.tp, t.tp + t.fp) : undefined;
    const recall = t.positives > 0 ? rate(t.tp, t.positives) : undefined;
    const negatives = t.lines - t.positives;
    const f1 = precision && recall && precision[0] + recall[0] > 0 ? (2 * precision[0] * recall[0]) / (precision[0] + recall[0]) : undefined;
    const usPerLine = (t.scanMs * 1000) / Math.max(1, t.lines);
    summary[name] = { ...t, negatives, tn: negatives - t.fp, precision, recall, fpr: t.fp / negatives, f1, usPerLine };
    out.push(
      `| ${name} | ${t.repos} | ${t.files} | ${t.lines} | ${t.positives} | ${t.tp} | ${t.fp} | ${t.fn} | ${ci(precision)} | ${ci(recall)} | ${pct(t.fp / negatives, 4)} | ${f1?.toFixed(3) ?? 'n/a'} | ${usPerLine.toFixed(1)} |`,
    );
  }
  const all = (sets[0] as [string, Tally])[1];
  out.push(
    '',
    `False alarms: ${all.fpLabelledFalse} on lines CredData reviewed and labelled not a credential, ${all.fpUnlabelled} on lines without a label. ${keyHeaderNextToTrue} private-key header lines were flagged directly next to a true location (counted as false alarms). ${all.truncatedLines} lines were longer than the engine's input limit and only their first part was scanned.`,
  );
  out.push('', '#### Recall by CredData category (true locations; a location can have several categories)', '', '| Category | True locations | Found | Recall (95% CI) |', '|---|---:|---:|---|');
  const categories = [...byCategory].sort((a, b) => b[1].positives - a[1].positives);
  for (const [c, k] of categories) if (k.positives >= 20) out.push(`| ${c} | ${k.positives} | ${k.detected} | ${ci(rate(k.detected, k.positives))} |`);
  out.push('', '#### By SafetyCatch rule (flagged lines; a line can match several rules)', '', '| Rule | On true locations | Elsewhere | Share on true locations |', '|---|---:|---:|---:|');
  const rules = [...byRule].sort((a, b) => b[1].tp + b[1].fp - (a[1].tp + a[1].fp));
  for (const [id, r] of rules) out.push(`| ${id} | ${r.tp} | ${r.fp} | ${pct(r.tp / (r.tp + r.fp))} |`);
  const machine = `${os.cpus()[0]?.model.trim()}, Node ${process.version}`;
  out.push('', `${all.lines} lines in ${(all.scanMs / 1000).toFixed(0)} s of scanning. Machine: ${machine}.`);
  console.log(out.join('\n'));
  if (missed.length > 0) console.log(`\n#### Dev half: sampled missed credentials (categories, first line)\n${missed.join('\n')}`);
  if (samples.length > 0) console.log(`\n#### Dev half: sampled false alarms (rule, F = labelled not a credential, line)\n${samples.join('\n')}`);
  if (jsonFile) {
    writeFileSync(
      jsonFile,
      `${JSON.stringify({ dataset: 'CredData', revision, engine: ENGINE_VERSION, date: new Date().toISOString(), machine, coverage, summary, keyHeaderNextToTrue, categories: Object.fromEntries(categories), rules: Object.fromEntries(rules) }, null, 2)}\n`,
    );
  }
}

const { values, positionals } = parseArgs({ options: { json: { type: 'string' }, only: { type: 'string' }, samples: { type: 'string' }, missed: { type: 'string' } }, allowPositionals: true });
if (positionals[0] === 'fetch') await fetchData(values.only);
else await report(values.json, Number(values.samples ?? 0), Number(values.missed ?? 0));
