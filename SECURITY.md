# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems.

Useful reports include:

- inputs that make an analyzer throw, hang, or use excessive CPU or memory (ReDoS);
- warnings that can be spoofed or reordered in the UI (bidi or invisible characters surviving sanitisation);
- secrets that appear un-masked in evidence or un-redacted in `scanSecrets().redacted`;
- detection bypasses for a technique the README says is covered (include a defanged sample: `example.com`, `.test`, `.invalid` domains, and split attack strings so they do not trigger antivirus).

We aim to acknowledge reports within 5 working days and to agree a disclosure date with you. Detection gaps that are not security bugs in the engine itself can be filed as normal issues (please still defang samples).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| < 0.1 | no |

Only the latest 0.x release receives fixes until 1.0.
