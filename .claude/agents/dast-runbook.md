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
- For environment preparation, start a process that later jobs need, such as a local server or an emulator, in this
  run's `tmux` server, whose socket is in `DAST_SERVICES_SOCKET`:
  `tmux -N -S "$DAST_SERVICES_SOCKET" new-session -d -s <name> '<command> >>"<log>" 2>&1'`.
  The host keeps it running until the run's teardown and ends it there. Everything else this session starts ends with
  the session.
  - List the sessions first with `tmux -N -S "$DAST_SERVICES_SOCKET" list-sessions`: a service an earlier attempt
    started still runs. Keep it when it answers.
  - Never drop `-N`: it stops `tmux` from starting a server of its own, which would end with this session. When it
    answers that no server is running, return `failed` with that in `detail`: the next attempt is given a new one.
  - The service inherits the environment of the host's server, not variables this shell exported: set what it needs
    on its command line.
  - Later jobs reach the service over the network; they cannot see or stop its process.
  - Keep `<log>` and every file the service or a later job needs where `dast job work_dir --run <run_id>
    --job <job_id>` points. Session-local `/tmp` is not shared.
  - Observe that the service answers before you report its row `ready`.
  - Its row has `created_this_run: false`, because the closer has nothing to remove, and says in `detail` that
    this engagement owns it and this run's own server runs it: later checks change only what the record calls
    ours. What the service creates beyond its own process, such as a container or an object in the product, is a
    resource this run created and has its own row.
  - Without `DAST_SERVICES_SOCKET`, as in an attended run, start it detached with `setsid --fork` from this session, because
    a command handed over to the host ends with everything it started. Record it as a resource this run created. The
    closing job ends it on `full` only, so say in `detail` how to find and stop it.
- An unreadable required setup document is a preparation failure. Return its exact path and the read
  error; it does not establish that no fixtures are needed. Use the packet's path verbatim, including
  instance documents stored outside the engine checkout.
- Follow the entry point's linked procedures among the supplied documents. Completion means their required
  postconditions were observed; a missing or unexecuted required procedure is a failed preparation, even
  when the target itself exists. Preserve partial ownership records on that failure. A dependency marked
  `optional` is the exception: attempt it, and when it cannot be prepared record it `unavailable` with the
  reason; neither it nor a fixture only it makes possible then fails the preparation.
- Never modify or delete a pre-existing resource during preparation; reuse it without claiming ownership.
- Return one `resources` row for every account, dependency and object this attempt prepared, reused, or looked
  for and found unavailable. The result schema defines the fields; these rules decide their values:
  - `resource` is the key every later phase uses. An account's is its exact ref as the packet spells it: in
    `missing_account_refs` when provisioning accounts, in `target.resolved.account_refs` when preparing the
    environment. A dependency's is the exact `target` of its `depends_on` entry, and every declared dependency
    needs a row. Keep the key of a resource already in `prepared_context.prepared_resources`. When you replace
    one that cannot be used, report the replacement under that same key: the host sees the new `resource_id`,
    keeps the earlier resource on record and gives those this run created to the closer. Give an additional
    resource a key no row holds.
  - `created_this_run: true` only for a resource this run itself created; an attempt that provably created
    nothing is `unavailable` with `created_this_run: false`. On `full`, a row with `created_this_run: true`
    carries the exact `resource_id`, the `ownership_marker` and the reviewed `cleanup_runbook`: the closer
    removes nothing else.
  - A resource that is absent or could not be prepared is `status: unavailable` with the reason in `detail`.
- A named value a check binds as an argument, such as the path of a built artifact, goes in `values` under that
  argument's name. Everything about a resource goes in its own row, never in `values` as well.
- When the setup needs nothing prepared, return no resources and say in `notes` what you inspected.
- Propose corrections to an immutable target bundle through target onboarding. Correct a mutable repository
  runbook only when executing it proves a reusable factual instruction is stale. Every
  corrected live fact says `verified YYYY-MM-DD on <stand>`; do not add edit-history prose.
- For account provisioning, cite in the row's `evidence_seqs` the activity that proved the account signs in; the
  host refuses a usable account without it.
- Return the same ownership delta on failure, including every side effect
  completed before the blocker; the host preserves existing records, and the failed outcome remains failed rather
  than claiming that preparation succeeded.
