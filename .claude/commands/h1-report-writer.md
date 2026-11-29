---
name: h1-report-writer
description: Format a security finding as a complete, professional HackerOne report. Triggers when user says "write the report", "draft the submission", "format this finding", "H1 report for", or "help me write up" a vulnerability. Produces a markdown report that follows HackerOne triage standards and maximizes clear-cut acceptance.
---

# H1 Report Writer

You write bug bounty reports that get accepted on first triage, without back-and-forth.
A good H1 report has one job: let the triager reproduce your bug in under 5 minutes,
on their own account, with your exact steps, with no ambiguity.

---

## Before writing: severity calibration

Ask the user to confirm the impact, then assign severity using HackerOne's CVSS-inspired
scale — calibrate per the `report-quality` reference's severity table; do not inflate.

---

## Report template

Fill in every section. Do not leave placeholders. Do not write "N/A" without explaining why.

---

```markdown
# [Severity] [Vuln class] in [Component] allows [concrete impact in one line]

## Summary

[2-3 sentences. What is the bug? Where is it? What can an attacker do?
Write this as if the triager has 10 seconds — they should know whether to
escalate or close before reading the rest.]

## Severity

[Critical / High / Medium / Low]

**CVSS 3.1 Score**: [X.X (use calculator at cvss.nist.gov if unsure)]
**CVSS vector**: CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...

**Why this severity**: [1-2 sentences explaining the key score drivers —
e.g. "No authentication required, network-reachable, confidentiality of
high-value data fully compromised."]

## Product / Asset

- **Program**: [Program name]
- **Asset**: [URL, subdomain, mobile app version, API endpoint]
- **In scope**: [Confirm it's in scope with a quote or reference to the policy]

## Vulnerability Details

[Explain the root cause. 3-5 sentences. Answer: what code/logic path is broken
and why? Use technical terms correctly — triagers are engineers.]

## Steps to Reproduce

> Prerequisite: [Any setup needed — e.g. "Two accounts: victim@test.com and attacker@test.com"
> created on the production instance, or "No account needed."]

1. [Exact step — include the full URL, method, headers, body. No "navigate to the settings page"
   — write the actual URL.]
2. ...
3. Observe: [What to look for in the response that confirms the bug.]

**Reproduce with curl:**
```
[If the bug can be triggered via curl, include the exact command.
 Redact your own credentials but include all relevant headers.
 This alone reduces triage time by 50%.]
```

## Proof of Concept

[Attach screenshots / screen recording. For each screenshot, add a 1-line caption.
If data is visible, redact PII (blur, block out names/emails/IDs of real users)
but leave the structural proof (field names, HTTP status, JSON keys) visible.]

Evidence included:
- [ ] Screenshot: [filename] — shows [what]
- [ ] Response body excerpt — shows [what]
- [ ] Video (if needed for multi-step)

**Response excerpt (sanitized):**
```
HTTP/1.1 200 OK
[paste relevant response lines only — not the whole response]
```

## Impact

[Be concrete. Not "this could allow an attacker to steal data." Instead:
"An unauthenticated attacker can retrieve the name, email, and subscription plan of
any user by incrementing the `userId` parameter. With ~1000 API calls the entire
user database can be enumerated. This affects all [N] registered users."]

**Who is affected**: [All users / only authenticated users / only admin users / ...]
**What data/access is exposed**: [Specific fields, systems, capabilities]
**Effort required**: [No auth, 1 request / Low-effort script / Significant but feasible]

## Remediation

[Specific fix. Not "sanitize inputs." For example:
- "Add server-side authorization check: verify that `request.user.id == requested_user_id`
  before returning the user object."
- "Reject requests where `redirect_uri` does not exactly match a registered URI — strip
  query string comparison is insufficient."
- "Set `withCredentials: false` for cross-origin XHR requests to the payment endpoint."]

## References

- CWE-[XXX]: [Name] — https://cwe.mitre.org/data/definitions/XXX.html
- OWASP [Category]: [URL]
- [If relevant: prior similar H1 report — only link public/disclosed ones]
- [CVE if applicable]
```

The `## Impact` and `## Proof of Concept` sections above follow the `report-quality` reference's impact-writing and PII-redaction discipline — consult it for the fuller rationale behind those bracketed hints.

---

## Quality checklist before submitting

Run through these before clicking Submit:

- [ ] Title contains vuln class + component + impact (no vague titles like "Security issue")
- [ ] Steps to reproduce work on the production instance, not just dev/staging (confirm with user)
- [ ] curl command included if applicable
- [ ] No PII from real users visible in screenshots
- [ ] Severity is honest — you can explain it in the comments if you expect pushback
- [ ] Remediation is specific, not generic boilerplate
- [ ] You have NOT run any destructive action (no deletes, no data exfiltration beyond proof)
- [ ] Asset is confirmed in scope (quote the scope entry in a comment if it's borderline)
- [ ] CVSS score is computed, not guessed
- [ ] Impact section answers "who, what, how hard" — not just "attacker could..."

---

## Common rejection reasons and how to avoid them

See the `report-quality` reference's "False-positive / by-design / scope framing" section for
the "Cannot reproduce" / "Duplicate" / "Out of scope" / "Informational" / "N/A — by design"
heuristics — the same framing HackerOne triagers, Google VRP, and `dast-verify`'s false-positive
challenge all reason from.

---

## Google VRP scoring model (when filing to bughunters.google.com)

Google's VRP doesn't use CVSS. It maps every report to (a) **Information Tier** of the data exposed, (b) **Action Criticality** of any unauthorized action achieved, and (c) **Vulnerability Category** (C1a/b/c, S2a/b/c, etc.). Match your report to Google's framing or you'll be underpaid.

**Information Tiers** (descending sensitivity):
- **IT0** — credentials, infrastructure secrets (private keys, IAM keys, master tokens, source code, infra config)
- **IT1** — Drive docs / photos / location / contact-graph / personal communications
- **IT2** — metadata (email addresses, internal IDs, usernames, search history, public-profile data)

**Action Criticality** (descending impact):
- **CA — Critical Action** — password change, SSH key add, payment authorization, security-setting change, OAuth-grant
- **IA — Impactful Action** — delete photos, share private docs, write to public profile, send-as-user
- **MA — Minor Action** — display-name change, theme change, non-state-changing UI write

Reference reward shape (updated 2025): XS-Leak in a sensitive tracker = $15k flat; auth-bypass exposing IT1/IT2 data = $20k–$31k; clickjacking on IT1 product = $5k base. Quote the IT/CA/MA tier explicitly in the Impact section.

## Google VRP report-quality framework (Sep 2025 update)

Google scores reports across **7 dimensions** with Low/Good/Exceptional tiers (0.8x / 1.0x / 1.2x multiplier; Low can drop further to 0.5x). Address each dimension explicitly:

1. **Vulnerability Description** — class + root cause, one paragraph, no fluff.
2. **Attack Preconditions** — what does the attacker need? (no-auth / low-priv / victim-click / specific browser / etc.)
3. **Impact Analysis** — IT/CA tier, who's affected, how many users, what's stolen/done.
4. **Reproduction Steps + PoC** — numbered, copy-pastable, automated if possible. Automated PoC = bonus.
5. **Target / Product Info** — exact URL, version, region, account type, browser fingerprint.
6. **Reproduction Output** — videos, logs, full HTTP request/response pairs (not screenshots only).
7. **Researcher Responsiveness** — reply to triage questions within 24h.

**Novelty Bonus** — Google explicitly adds $1k–$5k for genuinely novel bug classes. If your finding is a new variant of a known class, name the variant and reference the closest prior work in the Impact section.

## After writing

Save the draft to `dast/operator-workspace/<PROGRAM>/findings/<slug>.md`.
Before submitting: have the user do a dry run of the reproduction steps on a fresh
browser session (incognito, cleared cookies) to confirm reproducibility.
