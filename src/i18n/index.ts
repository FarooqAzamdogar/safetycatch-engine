// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { ALL_RULES } from '../rules/index.ts';
import type { RiskLevel, Verdict } from '../types.ts';
import { ADVICE_EN, LEVEL_LABELS_EN } from './advice.ts';
import { ar } from './locales/ar.ts';
import { es } from './locales/es.ts';
import { fr } from './locales/fr.ts';
import { hi } from './locales/hi.ts';
import { id } from './locales/id.ts';
import { pt } from './locales/pt.ts';
import { ur } from './locales/ur.ts';
import type { Catalog } from './types.ts';

/** Locales with a message catalog. English is the source; the others are machine translations awaiting native review. */
export const SUPPORTED_LOCALES: readonly string[] = Object.freeze(['en', 'es', 'fr', 'pt', 'ar', 'hi', 'ur', 'id']);

/** Right-to-left locales. Interpolated values are wrapped in Unicode isolates so domains cannot reorder the sentence. */
export const RTL_LOCALES: readonly string[] = Object.freeze(['ar', 'ur']);

/** English catalog, generated from the rules and the advice list. */
export const CATALOG_EN: Catalog = (() => {
  const out: Record<string, string> = { ...ADVICE_EN };
  for (const r of ALL_RULES) {
    out[`${r.id}.title`] = r.title;
    out[`${r.id}.detail`] = r.detail;
  }
  for (const [level, label] of Object.entries(LEVEL_LABELS_EN)) out[`level.${level}`] = label;
  return Object.freeze(out);
})();

const CATALOGS: Readonly<Record<string, Catalog>> = { en: CATALOG_EN, es, fr, pt, ar, hi, ur, id };

const ADVICE_BY_TEXT: ReadonlyMap<string, string> = new Map(Object.entries(ADVICE_EN).map(([k, v]) => [v, k]));

/** Pick the best supported locale for a BCP-47 tag (`pt-BR` → `pt`, `ur-PK` → `ur`); unknown tags give `en`. */
export function resolveLocale(tag: string): string {
  if (typeof tag !== 'string') return 'en';
  const primary = tag.trim().toLowerCase().replace(/_/g, '-').split('-')[0] ?? '';
  return SUPPORTED_LOCALES.includes(primary) ? primary : 'en';
}

function isolate(value: string, rtl: boolean): string {
  return rtl ? `\u2068${value}\u2069` : value;
}

const PLACEHOLDER_RE = /\{([a-zA-Z][a-zA-Z0-9_]*)\}/g;

/** Fill `{name}` placeholders. A placeholder without a value is kept as written, never silently dropped. */
function fill(template: string, params: Readonly<Record<string, string>> | undefined, rtl: boolean): string {
  return template.replace(PLACEHOLDER_RE, (whole, name: string) => {
    const value = params?.[name];
    return typeof value === 'string' ? isolate(value, rtl) : whole;
  });
}

/** True when every placeholder in `template` has a value in `params`. */
function canFill(template: string, params: Readonly<Record<string, string>> | undefined): boolean {
  for (const m of template.matchAll(PLACEHOLDER_RE)) if (typeof params?.[m[1] ?? ''] !== 'string') return false;
  return true;
}

/**
 * Translate one catalog key (`advice.cmd.dont-run`, `cmd.ps.encoded.title`, `level.high`).
 * Placeholders without a value in `params` are left as written (for example
 * `{brand}`) so the gap is visible. Returns `undefined` when neither the locale
 * nor English has the key.
 */
export function translate(key: string, locale: string, params?: Readonly<Record<string, string>>): string | undefined {
  const loc = resolveLocale(locale);
  const template = CATALOGS[loc]?.[key] ?? CATALOG_EN[key];
  if (template === undefined) return undefined;
  return fill(template, params, RTL_LOCALES.includes(loc) && CATALOGS[loc]?.[key] !== undefined);
}

/** Localised name of a risk level ("High risk", "Riesgo alto"...). */
export function levelLabel(level: RiskLevel, locale: string): string {
  return translate(`level.${level}`, locale) ?? LEVEL_LABELS_EN[level] ?? level;
}

/**
 * Return a copy of the verdict with finding titles, details and advice in the
 * requested language where a translation exists, falling back to English.
 * `meta.locale` is set to the locale used; `meta.untranslated` counts strings left in English.
 */
export function localize(verdict: Verdict, locale: string): Verdict {
  const loc = resolveLocale(locale);
  const catalog = CATALOGS[loc] ?? CATALOG_EN;
  const rtl = RTL_LOCALES.includes(loc);
  let untranslated = 0;
  const findings = (verdict.findings ?? []).map((f) => {
    const key = f.messageKey ?? f.ruleId;
    const copy = { ...f };
    if (f.params) copy.params = { ...f.params };
    if (f.span) copy.span = [f.span[0], f.span[1]];
    // A translation that needs a value the finding does not carry would come out
    // with a gap; keep the (complete) English text instead.
    const title = catalog[`${key}.title`];
    const detail = catalog[`${key}.detail`];
    if (title !== undefined && canFill(title, f.params)) copy.title = fill(title, f.params, rtl);
    else if (loc !== 'en') untranslated++;
    if (detail !== undefined && canFill(detail, f.params)) copy.detail = fill(detail, f.params, rtl);
    else if (loc !== 'en') untranslated++;
    return copy;
  });
  const advice = (verdict.advice ?? []).map((a) => {
    const key = ADVICE_BY_TEXT.get(a);
    const t = key ? catalog[key] : undefined;
    if (t === undefined) {
      if (loc !== 'en') untranslated++;
      return a;
    }
    return t;
  });
  const out: Verdict = { ...verdict, findings, advice, meta: { ...(verdict.meta ?? {}), locale: loc, untranslated } };
  return out;
}
