---
name: report-quality
description: Severity calibration + finding-quality discipline shared by all report writers; not a check.
metadata:
  type: reference
---

# Report quality — shared calibration and discipline

Format-agnostic knowledge shared by every report writer in this workspace: `dast-report-writer`
(structured-JSON findings consumed by `set-finding`/`set-inconclusive-finding`), `h1-report-writer`
(human Markdown for manual HackerOne/VRP submission), and `dast-verify` (the false-positive
challenge, which reasons about the same by-design/scope framing below). Each cites this file by
name instead of restating it — grep for a rule here before adding a new copy elsewhere.

## Severity calibration

Assign severity honestly, from the bug-bounty triager's perspective — over-rating is the fastest
way to build a reputation for wasted triager time; under-rating costs money but can be corrected
in comments. Use CVSS 3.1 base score (per CLAUDE.md) as the objective anchor; do not inflate.

| Severity | Typical pattern |
|---|---|
| Critical | RCE, full account takeover, access to entire DB, payment bypass |
| High | Significant data exposure (bulk PII), auth bypass on sensitive functions, SSRF to internal |
| Medium | IDOR for single account, limited SSRF, stored XSS in a meaningful context |
| Low | Info disclosure of non-sensitive data, CSRF on low-impact action, open redirect |
| Info | Missing headers, minor config issues (programs often won't pay these) |

## Impact-writing discipline

Be concrete, not theoretical. Not "this could allow an attacker to steal data." Instead:
"An unauthenticated attacker can retrieve the name, email, and subscription plan of any user by
incrementing the `userId` parameter. With ~1000 API calls the entire user database can be
enumerated. This affects all [N] registered users."

Answer three questions explicitly:
- **Who is affected** — all users / only authenticated users / only admin users / ...
- **What data/access is exposed** — specific fields, systems, capabilities.
- **Effort required** — no auth, 1 request / low-effort script / significant but feasible.

In a DAST finding, who can use the defect and what they need first go in `summary`; `impact` holds the consequences.

## False-positive / by-design / scope framing

- **"N/A — by design"** — add a "why this isn't by design" argument. E.g. "While the parameter is
  documented, OWASP ASVS 3.5 requires that all JWTs use algorithm RS256 or ES256; accepting 'none'
  is not a supported design choice."
- **"Duplicate"** — use `/pattern-extractor` to check the disclosed-reports corpus before spending
  hours on a bug.
- **"Out of scope"** — always quote the exact scope line from the program policy. If borderline,
  acknowledge it and explain why impact justifies inclusion.
- **"Informational"** — usually means the rating was too high or the impact wasn't concrete yet.
  The fix is always: make the business impact real and specific, not theoretical.
- **"Cannot reproduce"** — usually means a step assumed context the triager doesn't have. Re-read
  steps as if you have never seen the app; add the exact session state needed.

## PII / evidence-redaction discipline

Prove impact with structural evidence, not bulk data (per CLAUDE.md's proof-level doctrine):
screenshot the schema or grab a few records, never dump customer data massively. When a
screenshot or response shows real user data, blur/redact PII (names, emails, IDs of real users)
but leave the structural proof — field names, HTTP status, JSON keys — visible, since that's what
actually demonstrates the bug.
