Run one attended, spec-driven DAST workflow. Usage: `$ARGUMENTS` is
`<target> [stand] [light|deep] [--objective "..."] [--validation-requirement "..."]`; both free-form options
may be repeated. To check whether reported findings are fixed: `<target> [stand] --retest <file>`.

This command is an interactive adapter, not an implementation of the DAST lifecycle. Python owns Phase 0–9,
scenario dispatch, gates, mechanical stages, queues, retries, resume, audit, publication and teardown. Do not
replay those operations yourself and do not inspect workflow files to infer what happens next.

The operator-visible lifecycle remains the product's full DAST flow; this map explains progress but is not a
recipe for this adapter to execute:

- Phase 0 — admit scope/connection and form the reconnaissance judgement.
- Phase 1 — prepare accounts, history, source pin and the test environment.
- Phase 2 — freeze the immutable snapshot and prove run logging.
- Phase 3 — resolve product dependencies and populate run-owned fixtures/resources.
- Phase 4 — analyse change/tracker inputs and materialise the real worklist.
- Phase 6 — execute floor, exploration, discovery and change-driven research in that order; a run launched to
  re-test findings executes only those re-tests, and adds no change analysis, discovery, independent validation,
  production cross-check, finding report, coverage or skill growth in any phase.
- Phase 7 / 7b — independently validate candidates and, when applicable, cross-check production.
- Phase 8 — author reports, calculate coverage, remediate audit failures and publish durably.
- Phase 9 — clean only resources created by this run, verify cleanup, disconnect and record what confirmed findings teach the checks.

The host runner owns movement through this map, and asks the dispatcher what is next. Never call
`workflow-next` or a phase's internal operation from this adapter; perform the job the driver hands you and
record its result, which is this adapter's half of an attended run.

## Start or resume

Call the whole launch operator once:

```text
dast workflow-bootstrap [<run_id>] --target <target> --mode attended [--stand <stand>] [--type light|deep] [--objective <goal>] [--validation-requirement <factor>] --json
dast workflow-bootstrap --target <target> --mode attended --retest <file> [--stand <stand>] [--tier <tier>] --json
```

Carry through only values the operator supplied. Do not invent a stand, connection, tier, scope or depth.
Pass every additional research goal as its own `--objective` and every explicit validation condition as its own
`--validation-requirement`; Python gives them stable ids and mandatory work. Never splice either into phase logic.

The second form launches a re-test and takes no objective, validation requirement or depth.
`<file>` is a JSON list with one object per finding: `finding_id`, the id it was exported under, and when the operator
gave them, `addresses`, a list of where to check it, and `note`, what is known about the fix. An id this host never
exported is refused. Production is re-tested as well where the target allows it; when the operator wants it left out,
say so in `note`. Pass `--tier` only when the operator named it.

- `WAIT_GATE` for `stand-selection`: show the complete `preparation.stand_options` table — stand, deployed
  service version and deploy/push date — and mark only its `suggested: true` row as the freshest suggestion.
  `unavailable` stays explicit and is never guessed. The suggestion is not a choice: ask which stand to test,
  then call the same bootstrap once with its returned `run_id` and `--stand <answer>`.
- `WAIT_GATE` for `connection`: ask for `direct`, `protonvpn` or `tor`, record the answer with
  `dast gate-answer <run_id> --gate connection --answer <answer>`, then call the same bootstrap once with the
  returned `run_id`.
- Any other `WAIT_GATE`: present its `reasons` exactly as the operator decision. If the reason names a value
  answer, record only that answer with the one `gate-answer` call it supplies. If it names a declared loss,
  either let the operator remedy the condition and retry bootstrap, or record the accepted loss with the one
  `gate-degraded` call it supplies. Then call the same bootstrap once with only the returned `run_id`; Python
  retained scope, tier, host overrides, limits and note before it returned the gate.
- `READY`: retain only `run_id` and enter the driver loop.
- A non-zero result is a real launch failure. Explain it and stop; never replace the failed operator with its
  internal commands.

## Driver loop

Attach the existing host driver to the admitted run:

```text
python3 deployment/gateway/dast_runner.py drive <run_id> --runs-root dast/runtime/runs --project-root .
```

The driver owns the phase mechanics, the dispatcher, the repair commit path and the terminal finalizer, in
attended and unattended runs alike. What differs is who performs a job: in an attended run the driver hands
each one to this session instead of spawning a session for it, so the operator can influence the work while
it is still ahead of you. Act only on what the driver returns:

- `RUN_AGENT`: this job is yours to perform. The decision carries `job_id`, `claim_token`, `agent_contract`
  and `agent_input` — the whole assignment: objective, authority, prepared context, result
  contract, scenario and target. The driver keeps the lease and the claim while you work.
- Tell the operator what the job is and how you intend to answer it BEFORE you start. Their correction only
  reaches the work while the work is ahead of you.
- Perform it yourself when the operator may want to intervene mid-step, which is any job that weighs
  severity or decides a finding. Fan out to the run's registered subagents when the job is a breadth sweep
  whose result the operator judges rather than its steps: their transcripts reach the run's evidence through
  the `SubagentStop` activity logger. Say which of the two you are doing, and why, before you begin.
- Settle the job by handing its typed result to the contract's own owner:
  `dast workflow-apply <run_id> --job <job_id> --claim <claim_token> --result <result file>`. Fill the
  `result_schema` the decision carries, and this one command validates it, lets the owner write whatever
  artifact the contract produces, and settles the claim last — the same path a spawned session's result
  takes, so every contract settles the same way. An `outcome` of `failed` goes through the same command:
  the owner still publishes what the attempt did establish, which is how a provisioning attempt that
  created something records that it owns it.
- Settle only a job this session performed. The claim token authorizes which job may be settled and says
  nothing about who holds it, so settling another holder's job takes its work out from under it and its
  own result is then refused.
- `dast workflow-fail <run_id> --job <job_id> --claim <claim_token> --result <file>` is for the one case
  with no typed result at all — a job whose work cannot be reported, where `--result` carries only
  `{"outcome": "failed", "detail": "<what stopped it>"}`.
- An attended `repair` handout is work this session cannot settle: its staged candidates live in a
  directory only a spawned session creates, so `workflow-apply` refuses. Report that to the operator and
  stop; re-running the settle refuses again. When the operator chooses to fail it, `workflow-fail` takes a
  `--result` that carries only `{"repair_terminal_issue": {"classification": "engine_defect", "impact":
  "audit", "error": "<what stopped it>", "action": "<what the operator does next>", "authority_boundary":
  "<why this session may not repair it>"}}`, with `impact` `findings` when the repair is of a finding report. The
  dispatcher then mints a fresh repair of decision traces on a later attach, until their retry bound; a report is
  given to one repair only, and stays out of the delivery.
- Reach for an interactive command only where you are recording something outside the driver loop
  rather than answering a handed-out job — `dast set-finding` and `dast set-inconclusive-finding` for a
  finding authored outside any job, `dast set-decision` for that finding's decision trace, which the
  audit requires of every confirmed vuln, and `dast retract-finding` to withdraw a settled one. The finding is
  published with its verdict's grade, so record that verdict with `dast check --severity '{"label": "High",
  "score": 7.5, "cvss_vector": "CVSS:3.1/…"}'`; a report on a verdict without a grade is refused. A production
  re-test made by hand is `dast check --check-id PRODVAL-<check-id> --target <production address> --item <the
  finding's item> --status vuln|safe|inconclusive|not-tested --reasoning <what was seen>
  --evidence-seqs <the activity numbers that show it>`, or `--evidence-files <captured responses, run-relative>`
  for a test made outside the logged session. Only `not-tested` needs neither; the command refuses another
  status without them. The finding's production status comes from this verdict, and a `prod_status` written into
  the finding does not replace it.
  Everything a handed-out job owes belongs in its typed result instead, and reaches disk through
  `workflow-apply` — `.claude/commands/monthly-dast-phases/phase-6.md` states that for every job and
  `phase-8.md` for the report job, which is why neither `set-` command belongs on a handed-out one.
- Show the operator the result before settling it. A settled verdict is withdrawn with a separate
  retraction, not by revising the run.
- Attach the driver again after each settle. It applies what you recorded, advances the phase, and hands
  out the next job.
- A typed `waiting` result delegates the described operation to that same driver. Attach it again;
  it executes the recipe and returns this job with its operation receipt for interpretation. Do not
  launch the recipe yourself or treat this interim handoff as a completed job.
- `WAIT_GATE`: present `reasons` to the operator. A value gate is settled with
  `dast gate-answer <run_id> --gate <gate> --answer <answer>`; a permitted loss is recorded only with
  `dast gate-degraded <run_id> --gate <gate> --detail <what is lost>`. Silence is not consent. Attach the
  driver again only after the operator has answered.
- `WAIT_WORK`: operator authority is required, and which command supplies it depends on the reason:
  - `wait_reason` is `operator-hold` → the queue is paused, by an operator or because the target or a dependency stopped
    answering; `reasons` says which and names it. Only an operator releases it. First bring back what is named:
    while a target is silent the pause returns, and work on its address can be cancelled instead. After the
    pause is lifted the preparation is asked once more for what was silent. Present the hold and, after explicit approval, run
    `dast queue resume <run_id> --hold-id <hold_id> --request-id <fresh id> --expected-revision <revision>
    --reason <text>`. `dast queue list <run_id> --status active` supplies both the `hold_id` and the `revision`; the
    unfiltered listing pages at 100 rows and a busy run pushes its holds past the first page.
  - the reason says a stage spent its retry bound → present its operator action and, after explicit approval, run the `dast workflow-retry-stage` command the reason names.
  - the reason explicitly names `workflow-retry-stage` → present the possible prior effect and run that
    one acknowledgement command only after explicit approval.
  - the reason names work in flight → the claim is this session's own and nothing will settle it on its
    own, so settle it before attaching again. Attaching without settling returns the same answer forever.
    `dast workflow-job <run_id> --job <job_id> --json` re-reads its `claim_token` if this session no
    longer has it.
  - the claim was left by an EARLIER session, which this one did not perform → the operator decides:
    present the job and its phase, and record their answer with `dast workflow-fail` so the run can move.
- A document carrying `lifecycle` and `terminal_outcome` is terminal: report the canonical lifecycle and its
  delivery/audit/source/findings/teardown quality. A non-success lifecycle is not success.

`workflow-next`, `workflow-finalize`, `workflow-terminal-issue`, `workflow-repair-commit` and
`workflow-repair-diagnose` refuse a caller that does not hold the driver's lease, so the driver asks for the
work and closes the run; this adapter performs the work and records it. Reaching for one of those five is a
sign of taking over the driver's half rather than doing your own.

`dast workflow-status <run_id> --json` is the read-only status query for the operator. It is never a source of
instructions and does not replace the host driver.

## Research contract

The engine supplies the durable assignment and the active scenario contract inline in `agent_input`; the
host validates and records each structured result. A result may carry further mandatory work or
evidence-backed related scope in its envelope.

A check job's methodology arrives as `agent_input.methodology_invocation` — one line per skill, each
already carrying this job's target and callback host. Invoke each of them before probing, one at a time,
because one line binds one skill's arguments:

- A spawned session receives the lines as the opening of its message and the runtime expands them.
- A job performed in this session invokes each line through the `Skill` tool: `skill` is the line's
  command with the leading slash removed and the namespace kept, and `args` is the rest of the line
  unchanged, values still in their order. So the line
  `/checks:active-directory dc01.corp.example.com marker.callback.example.test` becomes
  `skill: "checks:active-directory"` with `args: "dc01.corp.example.com marker.callback.example.test"`.

Either way the skill arrives with its values substituted, so no value is bound by hand and the skill file
is not read twice.
The floor is a minimum, not a closed checklist: pursue credible novel hypotheses inside the durable
engagement boundary.

A job performed in this session runs without the confinement a spawned session gets: no read boundary, and
this session's tool set rather than the job's agent profile, and the spawned agent's own execution contract
`.claude/commands/dast-agent-execution.md` never reaches it. Before performing a job, read the rules of its kind in
`.claude/agents/<identity.agent_profile>.md`, named by `agent_input`: for a re-test they are the only statement of
what counts as fixed. Read the execution contract for what the work and the result owe — the caveats a result
preserves verbatim, the tool-gap protocol, evidence citation, the cooperative `.stop-requested` check; `workflow-apply` refuses a result that breaks some of those and
cannot see the rest. Its lifecycle-command prohibitions and its `StructuredOutput` settlement bind a
session spawned for one job; this session settles with `workflow-apply` above.

The paths a job session may not read are on the decision itself, as `session_read_boundary`, resolved from
the run's immutable launch spec — treat them as a rule here, since nothing enforces them in this session.
Which enforcement a verdict rested on is answered by the run's own admitted launch mode, which the engine
records durably at bootstrap and stamps on every job row: in an attended run every `RUN_AGENT` job is
performed this way.

Universal safety still applies: obey the resolved `env_rules`, test SSO as well as token paths when declared,
avoid destructive/DoS actions, minimise sensitive evidence, and never treat an unsupported claim as a finding.
These are research constraints; they are not permission to reproduce Python-owned phase mechanics here.
