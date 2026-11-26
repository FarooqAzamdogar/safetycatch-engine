# Architecture

```
src/
  index.ts            public API (re-exports) and JSDoc
  types.ts            RiskLevel, Finding, Verdict, contexts
  cli.ts              Node-only CLI (excluded from the purity check and the browser bundle)
  core/               shared, dependency-light building blocks
    levels.ts         severity scale, bands, thresholds, noisy-OR scoring
    verdict.ts        VerdictBuilder: findings, pattern matching, combos, absorption, advice, error verdicts
    text.ts           input capping, invisible characters, normalisation with index map, rx(), safe evidence
    encoding.ts       Base64, UTF-8/UTF-16LE, PowerShell -EncodedCommand decoding
    punycode.ts       RFC 3492 decoder
    confusables.ts    look-alike skeletons, script detection, mixed-script and whole-script checks
    distance.ts       edit distance, keyboard adjacency, conservative typosquat classifier
    domain.ts         host analysis on the Public Suffix List (tldts), registrableDomain()
    urls.ts           loose URL parsing, URL extraction from text
    brand-match.ts    official-domain, brand-in-label, platform and claimed-brand helpers
  analyzers/          one file per public analyzer (url, command, page, auth, qr, secrets, download, message)
  rules/              declarative rules and data (CC-BY-4.0)
  i18n/               English advice, catalogs for es fr pt ar hi ur id, localize()
```

Flow of one analysis: cap input → (normalise) → pattern rules on the text → structural checks emit check rules → nested analyses (decoded payloads, links in messages, URLs in commands, QR links) are merged → combo rules → score, level, advice → `Verdict`.

Analyzers call each other only downwards (`message`, `download`, `command` → `url`; `page` → `command`; `qr` → `url`, `auth`, `message`) and limit recursion depth, so a payload cannot make the engine loop.

Every public analyzer is wrapped in `guarded()`: an internal exception becomes an "incomplete" verdict (`level: 'low'`, `meta.incomplete: true`), never a throw and never "safe".

`tsconfig.lib.json` type-checks `src/` with only the ES2023 and WebWorker libraries and no Node types, so any accidental use of `process`, `Buffer`, `fs` or `document` fails `pnpm run typecheck`.
