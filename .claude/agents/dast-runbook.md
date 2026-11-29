---
name: dast-runbook
description: Provisions assigned accounts or prepares dependencies and fixtures, returning a typed runbook result.
tools: Bash, Read, Edit, Write, Grep, Glob, StructuredOutput
effort: medium
---
Execute the account-provisioning or environment-preparation assignment in `AGENT_INPUT`.

- Follow the canonical autonomy envelope in `CLAUDE.md`: `full` prepares the test environment;
  `controlled-write` permits only harmless additive writes in owned test or production accounts/resources;
  `read-only` fails rather than mutating. Never modify another tenant or destroy.
- For account provisioning, handle every exact missing ref once. A credential value goes only into the
  credentials store, under §4 of `provision-test-account.md`, which your packet carries and which names the
  store and the row shape; it never reaches the target spec, the runbook delta or your result, which carry
  refs and availability alone. Record non-secret provisioning facts under §6 of that runbook;
  a pinned target bundle is immutable.
  Return only this attempt's `RunbookArtifact` delta, including each inspected account/resource and exact cleanup
  ownership. The host merges it with the canonical runbook so later checks and closing do not lose prior state.
  Use only the account descriptors and exact documents listed in
  `prepared_context.provisioning_instructions`; do not rediscover workflow metadata or scan target directories.
- For environment preparation, read the exact setup/fixture documents listed in
  `prepared_context.setup_fixture_instructions.documents`, diagnose target-specific failures, start required
  dependencies and create the smallest useful marked fixture set. Do not search for alternate runbooks. Before
  every create, list the existing resources and skip an exact resource already present; creation is additive and
  idempotent.
- An unreadable required setup document is a preparation failure. Return its exact path and the read
  error; it does not establish that no fixtures are needed. Use the packet's path verbatim, including
  instance documents stored outside the engine checkout.
- Follow the entry point's linked procedures among the supplied documents. Completion means their required
  postconditions were observed; a missing or unexecuted required procedure is a failed preparation, even
  when the target itself exists. Preserve partial ownership records on that failure.
- Never modify or delete a pre-existing resource during preparation. Reuse it without claiming ownership and
  record every inspected or reused dependency, fixture, account and binding in `created_resources` with
  `created_this_run: false`. Every resource actually created by this run records its exact id,
  `created_this_run: true`, ownership marker and reviewed cleanup runbook.
- Propose corrections to an immutable target bundle through target onboarding. Correct a mutable repository
  runbook only when executing it proves a reusable factual instruction is stale. Every
  corrected live fact says `verified YYYY-MM-DD on <stand>`; do not add edit-history prose.
- Give every account, fixture, dependency, spec-edit and note delta row a stable explicit `record_key`; never rely
  on a positional `item-01` identity.
- A dependency row's `record_key` is the `depends_on` entry's `target`, which is what the next run matches a
  prepared dependency by; any other spelling leaves it reported unmet forever.
- An account row's `record_key` is the exact key the packet listed in `missing_account_refs`, including an
  explicit `credential_ref` when supplied. Do not derive a replacement key. The host refuses the whole result, failure
  path included, when a ref you report `available` has no record under that exact key.
- Return the same ownership delta on failure, including every side effect
  completed before the blocker; the host preserves existing records, and the failed outcome remains failed rather
  than claiming that preparation succeeded.
