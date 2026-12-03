// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `pnpm run bench:public [-- --split dev|test|holdout]`: detection on public data
// (bench/datasets.json; fetch it first with `node bench/fetch.ts`).
//
// Protocol (BENCHMARKS.md): rules are tuned on the dev split only; the test split
// is run once per release, after the rules are frozen. "Flagged" = level medium or
// above, the level at which SafetyCatch apps warn. For every dataset: confusion
// counts, precision and recall with Wilson 95% intervals, F1, the detection rate at
// 1% and 0.1% false-positive rate (sweeping the 0-100 score), precision recomputed
// at realistic prevalence, slices, and the cost per check on this machine.
//   --split dev|test   which split (default dev)
//   --split holdout    data added after a release was frozen (ClickGrab reports after 2026-02) against the test split's benign commands
//   --json <file>      also write the numbers
//   --misses <n>       (dev only) print the rule ids of up to n misses and false alarms per dataset

import { writeFileSync } from 'node:fs';
import os from 'node:os';
import { parseArgs } from 'node:util';
import { analyzeCommand, analyzeMessage, analyzeUrl, ENGINE_VERSION, isAtLeast } from '../src/index.ts';
import type { Verdict } from '../src/types.ts';
import { readManifest } from './data.ts';
import { honestServiceSms, legitInstallers, loadSamples, nearKey, type Sample, type Split, templateKey } from './load.ts';
import { ci, type Metrics, metrics, pct, type Scored } from './metrics.ts';

const { values } = parseArgs({ options: { split: { type: 'string', default: 'dev' }, json: { type: 'string' }, misses: { type: 'string' } } });
const split = values.split as Split;
if (split !== 'dev' && split !== 'test' && split !== 'holdout') throw new Error('--split must be dev, test or holdout');
const showMisses = split === 'dev' ? Number(values.misses ?? 0) : 0;

const run = (s: Sample): Verdict => (s.domain === 'url' ? analyzeUrl(s.text) : s.domain === 'message' ? analyzeMessage(s.text, { channel: 'sms' }) : analyzeCommand(s.text));

const BRAND_LINK = 'msg.brand-link-mismatch';

function score(samples: readonly Sample[]): Scored[] {
  const out: Scored[] = [];
  for (const s of samples) {
    const t = performance.now();
    const v = run(s);
    const us = (performance.now() - t) * 1000;
    const flagged = isAtLeast(v.level, 'medium');
    const brandLinkOnly = flagged && v.findings.some((f) => f.ruleId === BRAND_LINK) && v.findings.every((f) => f.ruleId === BRAND_LINK || !isAtLeast(f.severity, 'medium'));
    out.push({ label: s.label, score: v.score, flagged, high: isAtLeast(v.level, 'high'), us, slice: s.slice, rules: v.findings.map((f) => f.ruleId), ...(brandLinkOnly ? { brandLinkOnly } : {}) });
  }
  return out;
}

// ------------------------------------------------------------------ run
const manifest = readManifest();
const t0 = performance.now();
const all = loadSamples();
const loadMs = performance.now() - t0;
const results: Record<string, unknown> = {
  split,
  engine: ENGINE_VERSION,
  date: new Date().toISOString(),
  machine: `${os.cpus()[0]?.model.trim()}, Node ${process.version}`,
};
const out: string[] = [];
out.push(`SafetyCatch engine ${ENGINE_VERSION}, ${split} split, ${new Date().toISOString().slice(0, 10)}. Flagged = level medium or above.`, '');

interface Eval {
  name: string;
  domain: string;
  rows: Scored[];
  samples: Sample[];
}
const evals: Eval[] = [];
const take = (name: string, filter: (s: Sample) => boolean = () => true, from: Split = split): Sample[] => (all.get(name) ?? []).filter((s) => s.split === from && filter(s));
const heap0 = process.memoryUsage().heapUsed;
const add = (name: string, domain: string, samples: Sample[]): void => {
  evals.push({ name, domain, rows: score(samples), samples });
};
if (split === 'holdout') {
  const benign = [...take('nl2bash', undefined, 'test'), ...take('tldr', undefined, 'test')];
  // Payloads that were already in ClickGrab's dev or test split are not new evidence.
  const old = new Set((all.get('clickgrab') ?? []).filter((s) => s.split !== 'holdout').map((s) => nearKey(s.text)));
  const fresh = (name: string): Sample[] => take(name).filter((s) => !old.has(nearKey(s.text)));
  add('ClickFix Observer report payloads, 2026-11-09 to 2026-12-02, unread half of the templates, vs NL2Bash + tldr (test split)', 'command', [...fresh('clickfix-observer'), ...benign]);
  add('ClickFix Command Catalog (vendor reports) vs NL2Bash + tldr (test split)', 'command', [...fresh('clickfix-catalog'), ...benign]);
  add('ClickGrab ClickFix clipboard payloads after 2026-02 vs NL2Bash + tldr (test split)', 'command', [...take('clickgrab'), ...benign]);
  add('Legitimate paste-to-install commands, third set (benign, hand-collected)', 'command', legitInstallers(3));
  add('OpenPhish feed 2026 (phishing) vs SpamAssassin ham links + Tranco (test split)', 'url', [...take('openphish'), ...take('spamassassin-ham', undefined, 'test'), ...take('tranco', undefined, 'test')]);
} else {
add('PhiUSIIL (phishing vs legitimate URLs)', 'url', take('phiusiil'));
add('Tranco top 100k home pages (benign)', 'url', take('tranco'));
add('SpamAssassin ham e-mail links (benign)', 'url', take('spamassassin-ham'));
add('UCI SMS Spam Collection (spam vs ham)', 'message', take('uci-sms'));
add('Mishra & Soni (smishing vs ham)', 'message', take('mishra-soni', (s) => s.slice !== 'spam'));
add('Mishra & Soni (spam only)', 'message', take('mishra-soni', (s) => s.slice === 'spam'));
add('IMC25 reported smishing, 30+ languages (scam reports only, links masked)', 'message', take('imc25-smishing'));
add('Rahmi & Wibisono Indonesian SMS (fraud vs normal)', 'message', take('rahmi-id-sms', (s) => s.slice !== 'promo'));
add('Rahmi & Wibisono Indonesian SMS (promotions only, not fraud)', 'message', take('rahmi-id-sms', (s) => s.slice === 'promo'));
add('MOZ-Smishing, Portuguese SMS from Mozambique (smishing vs legitimate)', 'message', take('moz-smishing'));
add('MASSIVE short everyday sentences, Dutch, German, Italian, Portuguese, Spanish, French (honest; not SMS)', 'message', take('massive-short'));
if (split === 'dev') add('Honest service messages written by hand, Dutch, German, Italian, Portuguese, Indian English, Spanish, French (honest)', 'message', honestServiceSms());
const benignCommands = [...take('nl2bash'), ...take('tldr')];
add('ClickGrab ClickFix clipboard payloads vs NL2Bash + tldr', 'command', [...take('clickgrab'), ...benignCommands]);
add('Atomic Red Team commands vs NL2Bash + tldr', 'command', [...take('atomic-red-team'), ...benignCommands]);
if (split === 'dev') {
  add('ClickFix Observer report payloads, dev half of the templates, vs NL2Bash + tldr', 'command', [...take('clickfix-observer'), ...benignCommands]);
  add('Legitimate paste-to-install commands, first set (benign, hand-collected)', 'command', legitInstallers(1));
  add('Legitimate paste-to-install commands, second set (benign, hand-collected)', 'command', legitInstallers(2));
}
add('NL2Bash (benign)', 'command', take('nl2bash'));
add('tldr-pages (benign)', 'command', take('tldr'));
}
const heapMiB = (process.memoryUsage().heapUsed - heap0) / 1048576;

out.push('| Dataset | Positives | Negatives | TP | FP | TN | FN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 | TPR at FPR ≤1% | TPR at FPR ≤0.1% | µs/check mean / p95 |');
out.push('|---|---:|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|');
const summary: Record<string, Metrics & { slices?: Record<string, Metrics> }> = {};
for (const e of evals) {
  const m = metrics(e.rows);
  const sliceNames = [...new Set(e.rows.map((r) => r.slice).filter((s): s is string => s !== undefined))];
  const slices: Record<string, Metrics> = {};
  if (sliceNames.length > 1) for (const s of sliceNames) slices[s] = metrics(e.rows.filter((r) => r.slice === s || r.label === 0));
  summary[e.name] = { ...m, ...(Object.keys(slices).length > 0 ? { slices } : {}) };
  const at = (x: Metrics['tprAtFpr1']): string => (x === undefined ? 'n/a' : x === null ? 'none' : `${pct(x.tpr)} (score ≥ ${x.threshold})`);
  out.push(
    `| ${e.name} | ${m.positives} | ${m.negatives} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${ci(m.precision)} | ${ci(m.recall)} | ${ci(m.fpr, 2)} | ${m.f1 === undefined ? 'n/a' : m.f1.toFixed(3)} | ${at(m.tprAtFpr1)} | ${at(m.tprAtFpr01)} | ${m.costUs.mean.toFixed(0)} / ${m.costUs.p95.toFixed(0)} |`,
  );
}
out.push('', '#### Precision at realistic prevalence (medium+ operating point)', '', '| Dataset | 5% | 1% | 0.1% |', '|---|---:|---:|---:|');
for (const [name, m] of Object.entries(summary)) {
  if (!m.precisionAtPrevalence) continue;
  const p = m.precisionAtPrevalence;
  out.push(`| ${name} | ${pct(p['5%'])} | ${pct(p['1%'])} | ${pct(p['0.1%'])} |`);
}
out.push('', '#### Slices (positives of one slice against all negatives of the dataset)', '', '| Dataset | Slice | Positives | Recall (95% CI) |', '|---|---|---:|---|');
for (const [name, m] of Object.entries(summary)) {
  for (const [s, sm] of Object.entries(m.slices ?? {})) if (sm.positives > 0) out.push(`| ${name} | ${s} | ${sm.positives} | ${ci(sm.recall)} |`);
}
// ClickFix Observer payloads are campaign variants: also count them by template.
const observer = evals.find((e) => e.name.startsWith('ClickFix Observer'));
if (observer) {
  const groups = new Map<string, [number, number]>();
  observer.samples.forEach((smp, i) => {
    if (smp.label !== 1) return;
    const k = templateKey(smp.text);
    const g = groups.get(k) ?? groups.set(k, [0, 0]).get(k)!;
    g[0]++;
    if (observer.rows[i]?.flagged) g[1]++;
  });
  const g = [...groups.values()];
  const templates = { total: g.length, allFlagged: g.filter(([n, f]) => f === n).length, noneFlagged: g.filter(([, f]) => f === 0).length };
  results['clickfixObserverTemplates'] = templates;
  out.push('', `ClickFix Observer by template (addresses, numbers and ids blanked): ${templates.total} templates, ${templates.allFlagged} with every payload flagged, ${templates.noneFlagged} with none flagged.`);
}
// IMC25 hides every link, and the loader's stand-in link is never a company's own site. So the rule
// "speaks as a company, links elsewhere" fires on every row that speaks as a known company and has a
// link, also on genuine messages whose real link was the company's own. Those rows are counted apart.
const masked = evals.find((e) => e.name.startsWith('IMC25'));
if (masked) {
  const pos = masked.rows.filter((r) => r.label === 1);
  const only = pos.filter((r) => r.brandLinkOnly === true).length;
  const flagged = pos.filter((r) => r.flagged).length;
  results['imc25BrandLinkOnly'] = { positives: pos.length, flagged, brandLinkOnly: only, flaggedWithoutThem: flagged - only };
  out.push('', `IMC25 with masked links: ${only} of the ${flagged} flagged rows have "${BRAND_LINK}" as their only finding of level medium or above. The real link is hidden, so these cannot be checked; without them the rate is ${pct((flagged - only) / pos.length)} (${flagged - only} of ${pos.length}).`);
}
// "Flagged" counts medium, which the apps show as a question. High is where the paste guard
// replaces the clipboard and the agent guard blocks, so command sets are also counted at high.
const highRows = evals.filter((e) => e.domain === 'command').map((e) => {
  const pos = e.rows.filter((r) => r.label === 1);
  const neg = e.rows.filter((r) => r.label === 0);
  return { name: e.name, positives: pos.length, positivesHigh: pos.filter((r) => r.high).length, negatives: neg.length, negativesHigh: neg.filter((r) => r.high).length };
});
if (highRows.length > 0) {
  results['highOrAbove'] = highRows;
  out.push('', '#### Commands at level high or above (stopped by the paste guard and the agent guard)', '', '| Dataset | Attacks high+ | Honest high+ |', '|---|---:|---:|');
  for (const h of highRows) out.push(`| ${h.name} | ${h.positives > 0 ? `${h.positivesHigh} of ${h.positives} (${pct(h.positivesHigh / h.positives)})` : '–'} | ${h.negatives > 0 ? `${h.negativesHigh} of ${h.negatives} (${pct(h.negativesHigh / h.negatives)})` : '–'} |`);
}
const totalChecks = evals.reduce((s, e) => s + e.rows.length, 0);
out.push('', `${totalChecks} checks; loading and decoding the data took ${(loadMs / 1000).toFixed(1)} s; heap grew ${heapMiB.toFixed(1)} MiB while scoring (includes the loaded data). Machine: ${results['machine'] as string}.`);
out.push(`Datasets: ${manifest.datasets.map((d) => `${d.name} (${d.licence.split(';')[0]})`).join(', ')}.`);

if (showMisses > 0) {
  out.push('', '#### Dev split: most common rule sets on misses and false alarms (rule ids only, no sample text)');
  for (const e of evals) {
    const tally = new Map<string, number>();
    for (const r of e.rows) {
      if ((r.label === 1) === r.flagged) continue;
      const key = `${r.label === 1 ? 'miss' : 'false alarm'}: ${r.rules.length > 0 ? [...new Set(r.rules)].sort().join(' ') : '(no finding)'}`;
      tally.set(key, (tally.get(key) ?? 0) + 1);
    }
    const top = [...tally].sort((a, b) => b[1] - a[1]).slice(0, showMisses);
    if (top.length > 0) out.push(`- ${e.name}:`, ...top.map(([k, n]) => `  - ${n} × ${k}`));
  }
}

results['summary'] = summary;
console.log(out.join('\n'));
if (values.json) writeFileSync(values.json, `${JSON.stringify(results, null, 2)}\n`);
