# Contributing

Thank you for helping protect people from scams and malware.

## Development setup

Requirements: Node.js ≥ 22.18 (24 recommended) and npm. No native modules or compilers are needed (the project avoids them so it builds on machines with Windows Smart App Control enabled).

```bash
pnpm install --frozen-lockfile
pnpm run check        # typecheck + tests + build — must pass before you open a pull request
```

Scripts:

| Script | What it does |
|---|---|
| `pnpm run typecheck` | `tsc --noEmit`, plus a purity check that `src/` uses no Node or DOM APIs |
| `pnpm test` | Node's test runner on the TypeScript sources (`node --test "test/**/*.test.ts"`) |
| `pnpm run build` | `dist/` (ESM + `.d.ts` via tsc) and the single-file browser bundles (esbuild) |
| `pnpm run perf` | timing budgets (per-check speed, cold start); run on an idle machine |
| `pnpm run bench` | self-written corpus (regression set) |
| `pnpm run golden:update` | record deliberate behaviour changes in `test/golden/verdicts.json` |
| `pnpm run prefilters:update` | regenerate the literal pre-filter table after changing a rule pattern |
| `pnpm run knip` | unused files, exports and dependencies |
| `pnpm run bench:perf` | cost report (see docs/PERFORMANCE.md) |
| `pnpm run bench:fetch` / `bench:public` | public-data benchmark (see BENCHMARKS.md; tune on dev only) |

## Adding or changing a rule

Read [docs/RULES.md](docs/RULES.md). In short: rules are data in `src/rules/`; every rule needs at least one positive and one negative case in `test/rule-cases.ts`; check false positives against `test/corpus.ts`; keep regular expressions linear.

## Adding a language

- Phrase patterns: add `L('<lang>', '…')` entries to the relevant page or message rules. They are flagged `needsNativeReview` automatically.
- Messages: add `src/i18n/locales/<lang>.ts` (copy an existing file), register it in `src/i18n/index.ts` and `SUPPORTED_LOCALES`, and keep the "MACHINE TRANSLATION, NEEDS NATIVE REVIEW" header until a native speaker has reviewed it. Placeholders (`{brand}`) must match the English text.
- Native speakers: reviewing an existing language is one of the most valuable contributions. Remove the review flag in the same pull request.

## Test data rules

- Defanged domains only: `example.com`, `example.org`, `*.example`, `*.test`, `*.invalid`. Never commit live malicious URLs, real victims' data or real secrets.
- Antivirus may quarantine files that contain realistic attack strings. Split them with the `¦` marker and `arm()` (tests) or character classes (rules), or Base64-encode them.
- Never type invisible characters into source files; use escapes.

## Review rules

- Every change keeps `pnpm run check` green and adds tests.
- New runtime dependencies need a strong reason, a permissive license, recent maintenance and a README "Dependencies" entry; pin exact versions.
- No network access, telemetry or dynamic code in the engine.
- Warnings must stay plain-language and honest; update README "Limitations" when you find a gap.

## License of contributions

By contributing you agree that code is licensed under Apache-2.0 and rules/data in `src/rules/` under CC-BY-4.0.
