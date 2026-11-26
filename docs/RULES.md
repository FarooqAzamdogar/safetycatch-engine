# Writing and testing rules

Rules live in `src/rules/*.ts` as plain data (CC-BY-4.0). Analyzers in `src/analyzers/` apply them. A rule never contains code; if a check needs parsing (URLs, QR payloads, OAuth scopes), the analyzer does the parsing and emits the rule by id.

## The rule format

```ts
interface RuleDef {
  id: string;            // '<prefix>.<name>' — prefix = cmd | page | url | auth | qr | secret | download | msg
  analyzer: AnalyzerName;
  severity: RiskLevel;   // severity of this finding on its own
  weight?: number;       // 0-100, must sit inside the severity band (safe 0-9, low 10-29, medium 30-54, high 55-79, critical 80-100)
  title: string;         // short headline, may use {placeholders}
  detail: string;        // what we saw + why it is risky, ~12-year-old reading level
  tags?: string[];       // used by combo rules ('download', 'execute', 'lure', ...)
  patterns?: (RegExp | { re: RegExp; lang: string; needsNativeReview?: boolean })[];
  requires?: RegExp[];   // pattern rules: all must also match somewhere (context gate)
  notAfter?: RegExp;     // pattern rules: ignore a match preceded by this (negation, e.g. "do not share")
  when?: string[][];     // combo rules: AND over groups, OR inside a group, of tags or rule ids
  silent?: boolean;      // sets tags for combos but never shows up as a finding
  advice?: string[];     // advice keys from src/i18n/advice.ts
  refs?: string[];       // public write-ups of the technique
}
```

Three kinds, derived from the fields (`ruleKind()`):

- **pattern** — has `patterns`. The analyzer matches them (case-insensitive, on raw and normalised text) and reports the first match as evidence with a span.
- **combo** — has `when`. Evaluated after all other findings, highest weight first. It fires when every group is satisfied by some finding's tag or rule id, and it *absorbs* the findings it used (they stay visible; their weight is replaced by the combo's). A combo whose contributing findings are already all absorbed is skipped. `when` is an AND of OR-groups; write "A and (B or (C and D))" by distributing it: `[[A], [B, C], [B, D]]` (see `page.combo.download-lure`).
- **check** — neither. The analyzer emits it by id after structural checks, passing `params` for the `{placeholders}`.

**Params are clean values.** Every `params` value is the bare value (`amount: '0.01'`, `payee: 'Tea Stall'`), trimmed, without glued spacing or brackets, because apps read params directly. When a template needs an optional fragment with its own spacing or punctuation, pass it in a separate template-only param whose name ends in `Text` (`amountText: ' (amount 20 INR)'`, empty or absent when there is no amount) and write `{payee}{amountText}` in the template. Only `...Text` params keep their surrounding spaces; `test/corpus.test.ts` checks every corpus verdict for this.

## Writing good patterns

1. **ReDoS safety first.** Inputs are capped at 100,000 characters, but patterns must still be linear: no nested unbounded quantifiers (`(a+)+`, `(\s*x)*`), and use bounded gaps such as `[^\n]{0,200}?` or `\s{1,5}` instead of `.*` or `\s+`. A test lints every pattern and the robustness suite times each analyzer on backtracking bait.
2. **Word boundaries in other scripts, and start-up cost.** JavaScript's `\b` only knows ASCII. Write phrase patterns with `phrase(lang, source, flags)` from `src/rules/types.ts` (page, message and command rules wrap it as `L(lang, source)`): it compiles the pattern lazily, once, on first use, and turns `\b` into a script-aware boundary built from explicit code-point ranges (`WORD_RANGES` in `src/core/text.ts`; extend them if you add a script). Do not use `\p{…}` Unicode property classes in rules: each costs about 7 ms to compile in V8 and they made the 0.1.0 cold start take seconds; `test/coldstart.test.ts` guards this. Page and message text is lower-cased before matching, so their patterns must be lower case and need no `i` flag.
3. **Language tags.** Mark every phrase pattern with its language. Non-English patterns must set `needsNativeReview: true` (the `L()` helper does this) until a native speaker has reviewed them; a test enforces it.
4. **False positives matter more than coverage.** Ask what developers, IT tutorials, security articles and ordinary messages look like. Prefer a low-severity component rule plus a combo over one broad high-severity pattern.
5. **Keep the source file harmless.** Do not write full, realistic attack strings in rules or tests. Split sensitive words with a character class (`ams[i]utils`) in rules, and with the `¦` marker in tests (`arm('msh¦ta …')`), so antivirus does not quarantine the repository. Never type invisible characters; write `\uXXXX` escapes in sources and `String.fromCharCode()` in tests.
6. **Plain language.** Titles say what is happening ("Runs in a hidden window"), details say why it matters, advice says what to do. No jargon without an explanation.

## Adding a rule

1. Add the `RuleDef` to the right file in `src/rules/`.
2. If it is a check rule, emit it from the analyzer with `b.add('<id>', { params, evidence, span })`.
3. Add at least one positive and one negative example to `test/rule-cases.ts`. The test `every rule has positive and negative cases` fails until you do.
4. If the rule changes how real samples score, add them to `test/corpus.ts` (attack or benign) and run `pnpm run bench`.
5. Optionally add translations of the title/detail to `src/i18n/locales/*.ts` (keys `<id>.title`, `<id>.detail`).
6. Run `pnpm run check`.

## Testing a rule quickly

```bash
node -e "import('./src/index.ts').then(m => console.log(m.analyzeCommand(process.argv[1])))" "your sample"
npx safetycatch cmd "your sample" --json
node --test --test-name-pattern="cmd.ps.encoded" "test/**/*.test.ts"
```

## Brand and platform data

- `src/rules/brands.ts`: brand → official registrable domains, brand TLDs, keywords (distinctive, substring-matched), tokens (ordinary words, whole-token only), weak product words. Only add domains you can confirm are official; put unconfirmed ones in `UNVERIFIED_BRAND_DOMAINS` with a note.
- `src/rules/platforms.ts`: user-content platforms (with optional path prefixes), shorteners, redirectors, risky TLDs, webmail/chat hosts, ad-click markers, free-mail domains.
- `src/rules/auth.ts`: device-code endpoints, OAuth endpoints, the scope risk table, first-party client ids, identity-provider path signatures.
- `src/rules/download.ts`: extension groups, decoy extensions, lure and crack name patterns, popular software and their official download domains.
