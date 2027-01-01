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
  run's `tmux` server when `DAST_SERVICES_SOCKET` holds its socket:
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
  - When `DAST_SERVICES_SOCKET` is empty, as in an attended run, run no `tmux` command: start the process detached with
    `setsid --fork` from this session, because a command handed over to the host ends with everything it started.
    Record it as a resource this run created. The closing job ends it on `full` only, so say in `detail` how to find
    and stop it.
- An unreadable required setup document is a preparation failure. Return its exact path and the read
  error; it does not establish that no fixtures are needed. Use the packet's path verbatim, including
  instance documents stored outside the engine checkout.
- Follow the entry point's linked procedures among the supplied documents. Completion means their required
  postconditions were observed; a missing or unexecuted required procedure is a failed preparation, even
  when the target itself exists. Preserve partial ownership records on that failure.
- A dependency is different: attempt every one, and when one cannot be brought up, record it `unavailable` with the
  reason and its `alive_command`, leave out the fixtures only it makes possible, and complete the preparation with
  everything else. The host then does what the target declares for that dependency: pauses the run for a person or goes
  on without it. Return `failed` when the target itself cannot be prepared.
- Never modify or delete a pre-existing resource during preparation; reuse it without claiming ownership.
- Return one `resources` row for every account, dependency and object this attempt prepared, reused, or looked
  for and found unavailable. The result schema defines the fields; these rules decide their values:
  - Account refs are in `missing_account_refs` when provisioning accounts and in `target.resolved.account_refs` when
    preparing the environment. Keep the key of a resource already in `prepared_context.prepared_resources`. When you replace
    one that cannot be used, report the replacement under that same key: the host sees the new `resource_id`,
    keeps the earlier resource on record and gives those this run created to the closer. Give an additional
    resource a key no row holds.
  - In a dependency's `alive_command`, also when it is `unavailable`, ask the service or
    device itself, with a timeout on the client. For a process without an address in the run's `tmux` server, ask it:
    `tmux -N -S "$DAST_SERVICES_SOCKET" has-session -t <name>`. When the socket is empty, ask the process you started
    by the id you recorded for it: `kill -0 <pid>`.
  - Restore a dependency that `prepared_context.asked_again` says stopped serving from what is left of it, with its
    data and identity; start it anew only when nothing usable is left. Return the rows of this restoration alone.
  - `created_this_run: true` only for a resource this run itself created; an attempt that provably created
    nothing is `unavailable` with `created_this_run: false`.
- A named value a check binds as an argument, such as the path of a built artifact, goes in `values` under that
  argument's name. Everything about a resource goes in its own row, never in `values` as well.
- Propose corrections to an immutable target bundle through target onboarding. Correct a mutable repository
  runbook only when executing it proves a reusable factual instruction is stale. Every
  corrected live fact says `verified YYYY-MM-DD on <stand>`; do not add edit-history prose.
- For account provisioning, sign in with each account before you report it usable, and cite that activity.
- Return the same ownership delta on failure, including every side effect completed before the blocker.
