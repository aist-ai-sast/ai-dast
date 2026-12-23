# Runbook — provision & verify an account the run needs, then register it

Create an account a run needs (a second tenant, a lower-privilege user, …) when its account key has no usable secret. The `dast-runbook` agent runs this with self-service email verification. Secrets belong to the external credentials store; non-secret provisioning facts follow §6.

## When this fires
The orchestrator (or a check-runner) needs an account for cross-tenant/BOLA/multi-account work, and the key
the engine named for this run is empty in the installation store configured by `org.yaml`'s `creds_path`. The key comes from
`work/launch.json`'s `prepared.auth.missing_account_refs` for the Phase-1 job and from
`snapshot/resolved-target.json`'s `account_refs` from Phase 2 on; `dast schema resolved-target` states what
its form means. Provision it rather than recording the check `not-tested`.

**An unscoped entry beside a scoped key is a legacy one.** When the store holds a bare `ref` that the run's own
key is NOT (so the spec does not mark it `scope: target`), log in with it against this run's host first: if it
authenticates, copy the secret to the run's key and you are done — that account exists and a second one is
waste. Register a new account only when there is no such entry or the target rejects it.

## 1. Pick a mailbox you control
- A throwaway/tempmail inbox, or an inbox the operator has made accessible, whose messages you can read programmatically (API/IMAP/web) to extract the verification link or code.
- Use a fresh address per account so verifications never collide.

## 2. Register through the product's own flow
- Use the target's real registration endpoint/UI on the environment the run's key names, the same flow a user would.
- Set a strong unique password; record it for step 4.
- The endpoints are the target's, not this runbook's: take them from the product runbook the target owns
  through the exact provisioning documents supplied in the job packet. Research a missing procedure and
  record it as a target-owned recipe rather than adding product endpoints to this shared runbook.

## 3. Verify the email yourself
- Poll the mailbox, read the verification message, follow the link or submit the code to activate the account.
- Confirm the account logs in (token grant / session) before continuing, using the auth method the target spec declares.

## 4. Save the secret to the creds store (only there)
For an isolated execution profile, write the new credential records to `/output/credentials.json`,
keyed by the exact assigned references, and return through the delegated-operation protocol. The shared
executor imports that private output using the existing credential store and returns only references.
The recipe does not run the host CLI or receive the installation's whole credential file.

For a trusted host operation, hand the engine `dast credentials apply` a JSON object over private stdin:
`updates` maps the exact account key from the packet to its credential record (`email`, `secret`, and
applicable identifiers). Generate the payload from the registration response inside the execution
process; do not embed secret literals in tool arguments, command text, transcripts or stdout. The
engine resolves `org.yaml.creds_path`, locks the store, merges only those records and atomically saves
an owner-only file. Its response contains only the count of changed records. It does not verify login;
that evidence belongs to the product flow in step 3.

An identical create is idempotent. Exit 3 means a conflicting existing record: inspect only the authorized
record and reconcile the account rather than overwrite it or register a duplicate. An intentional update
also supplies `expected`, mapping that key to the exact previous record over the same private channel.
Exit 2 rejects malformed input; exit 4 indicates an unavailable store or an uncertain write outcome that
needs reconciliation. The recipe stops on nonzero exit. Both execution paths use this same store and
conflict policy.

Secrets live in the store alone — never in a spec, report, or runbook. Do not hand-edit the shared JSON;
that bypasses conflict detection and can discard another account's concurrent provisioning.

## 5. Hand fixture requirements to environment preparation
- Verify the account's agreed tenant relationship. Record any organization or tenant necessarily created by the registration flow, including its ownership.
- Keep scenario population in Phase 3's target fixture runbook. Account provisioning does not seed cameras, files, catalog items or other test content merely to finish this phase.

## 6. Record non-secret provisioning facts
For a pinned target bundle, record the verified identity, role, tenant and verification method in this
attempt's `resources` row for the account, under the assigned credential key. The approved bundle
is immutable; propose descriptor corrections through target onboarding. Do not edit its files.

For a mutable repository target, update the descriptor as follows.
In the target's `auth.accounts[]`, add non-secret facts to the ref's existing entry so the spec
self-documents what exists. Three fields, and only these three — the row's other fields are shown here
unchanged, as they must stay:
```yaml
- {ref: secondary, tier: test,                       # you do not write these
   role: "second tenant (cross-tenant BOLA / multi-account)",
   description: "owns the sample tenant blue",
   provisioned: {by: dast, when: 2025-01-01, mailbox: tempmail}}
```
`ref`, `tier` and `scope` decide which credential key a run resolves and on which environment, so the
engine stops a run that alters one, and adding a row stops it too. A row naming no `tier` already
resolves for every tier of that target, so leave it as it is; a row whose `tier` or `scope` is wrong is
a finding to report. Then `python3 dast/engine/dast_engine.py targets validate <target>`.

## Safety
- On a test stand, the full flow above. On a `controlled-write` prod tier, only the additive half CLAUDE.md's
  autonomy envelope permits: register OUR OWN account and seed our own resources, never touch another
  tenant's, never build or launch anything, never delete.
- On `full`, the one removal is Phase 9's, of an account this run registered — see Cleanup.
- Create accounts and resources additively; modify or delete nothing pre-existing.
- Record the account reference and the identity/role evidence in the finding report when it demonstrates impact;
  credential values remain in the store, as required by CLAUDE.md #5.

## Cleanup
A target whose own runbook says how to remove an account is followed instead of this section. Otherwise, for
an account whose `resources` row says `created_this_run: true`:
1. Log in as that account and confirm the identity is the row's `resource_id` and carries its ownership marker.
2. Remove it through the product's own flow for closing the caller's account, never through another
   principal's administrative route.
3. Confirm the login is refused, and record the account `cleaned` with that evidence. The host then frees its
   credential key; leave the store as it is.

A product that offers no such flow leaves the account in place: record it `unverified` and name what was missing.

## If it cannot complete
If registration or email verification is unreachable (no mailbox access, sign-up gated), return the unavailable account and the evidence of the blocker. An assigned Phase 1 account remains a failed precondition until usable credentials are saved and verified; do not substitute anonymous execution. Optional operator-supplied accounts follow the target's declared degraded-coverage policy and are not provisioning assignments.
