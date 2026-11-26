# SafetyCatch rules and data

The detection rules and data in this folder — rule definitions, phrase patterns, brand and official-domain lists, platform lists, OAuth scope risk tables, device-code endpoints, software download domains and known-installer prefixes — are licensed under the **Creative Commons Attribution 4.0 International license (CC-BY-4.0)**: https://creativecommons.org/licenses/by/4.0/

You may copy, adapt and use them in any project, including commercial ones, if you give credit, for example:

> Detection rules from safetycatch-engine by The SafetyCatch Authors, CC-BY-4.0.

Each file carries an SPDX header. Everything here is CC-BY-4.0 except `catalog.ts` (Apache-2.0, like the engine code outside this folder).

Notes for reuse:

- Non-English phrase patterns are machine-written and flagged `needsNativeReview` until reviewed by a native speaker.
- The brand list contains only domains we are confident are official; unconfirmed candidates are listed separately in `brands.ts` (`UNVERIFIED_BRAND_DOMAINS`) and are not used.
- See `docs/RULES.md` for the rule format and how to test a rule.
