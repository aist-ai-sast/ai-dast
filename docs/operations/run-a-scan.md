# Run a scan

## Pick a target

```bash
dast targets list
dast targets show <target>       # tiers, stands, accounts, required checks, exploration menu
dast targets validate <target>   # the spec is consistent and every profile it names is declared
```

Run `validate` after any edit to a specification. It is cheap.

## Start it

```
/monthly-dast <target> [tier] [light|deep]
```

Both optional. No tier → the target's default. No depth → deep for the first run of a quarter, light
otherwise, escalating to deep if the target has drifted materially.

## What you will be asked

Two questions, and both genuinely wait:

1. **How to reach the target** — VPN, Tor, or directly.
2. **Confirm and go** — the resolved stand, the host, the required checks, the planned breadth.
   Nothing is probed before you answer.

For a target with several stands, the second question includes which to test, with each one's
deployed version and deployment date. **Pick deliberately** — testing the stand furthest behind is a
common way to find nothing.

A question that times out is not answered. The run keeps waiting rather than choosing a default.

## While it runs

| You see | Where |
|---|---|
| a job's own account of its work, workflow transitions, each verdict and finding once durably taken | the caller's event stream, for a gateway-admitted run |
| the same session stream | `dast/runtime/runs/<run id>/session.log`, for a hand-started run |
| a five-minute heartbeat — active assignment, phase-job completion, action count, latest evidence sequence, settled verdicts | the caller's event stream |
| a failed shell action, or a process the kernel killed for memory, as soon as an activity record shows it | the caller's event stream; for a hand-started run, that record in `activity.jsonl` |

Probe commands and evidence are recorded by the activity hook, not narrated. Work goes out in bounded
waves, and each wave's results are recorded before the next starts.

That recording is what makes a run **resumable**: after an interruption — an exhausted session, a lost
connection — starting again picks up from the recorded verdicts and re-runs only what is missing.
Updates address the engine-assigned result identity and keep its earlier revisions
([how a result is kept apart](../architecture/findings-and-evidence.md#how-a-result-is-kept-apart-from-every-other-result)).

## Inspect and control the queue

[The work queue](../architecture/work-queue.md) explains what the listing means. This is the commands.

```bash
dast queue list <run id> --limit 100
dast queue show <run id> --item-id <job id>
dast queue descriptor <run id>
```

- The queue holds jobs, planned assignments, holds and inadmissible proposals — with origin, scope,
  inputs, dependencies, attempts, bounded session/cost history, and why work is waiting.
- Each row also carries `actions`: what may be done to it, where each is sent and the exact fields
  it takes. A field a row does not offer is a field the command path refuses.
- Filter with `--status`, page with `--offset`; maximum page size 500. `--no-planned` leaves out
  work the run owes but has not declared, from the rows and the `counts` alike.
- `counts` covers the whole queue under the current filter, which a capped page cannot be counted
  for.
- Use the response's `revision` for an edit. Never guess one from a job's attempt count.
- `descriptor` prints what the statuses, wait reasons, row kinds, phases and actions mean, which
  values each list-valued field accepts, and what the run can have in flight. The gateway serves
  the same description; `capabilities` and `run_actions` are the caller's own, and at a terminal
  that caller is an operator holding all three.

Every change needs a reason, an expected revision and a unique request ID. An identical retry returns
its original receipt. Reusing a request ID for different contents, or applying an obsolete revision,
is a conflict — read the queue again before preparing a different command.

### Pause and release

```bash
dast queue pause <run id> --request-id <request id> \
    --expected-revision <revision> --reason 'Operator inspection'
dast queue resume <run id> --hold-id <hold id> --request-id <request id> \
    --expected-revision <revision> --reason 'Inspection finished'
```

- The hold takes effect immediately at the claim boundary, consumes no model slot and survives a
  driver restart.
- Already issued work may finish and publish, so `pausing` is not yet `paused`. **Pause is not a
  guarantee of zero network traffic.**
- Each hold is released individually. A hold stops new issuance of every kind of work; an explicit run
  stop and its required cleanup still proceed.
- On a terminal run, `resume` releases the hold — it does not restart the run or authorise new work,
  and other queue changes are refused.

### Edit, cancel, defer

```bash
dast queue edit <run id> --item-id <job id> --request-id <request id> \
    --expected-revision <revision> --reason 'Clarify the question' \
    --changes '{"objective":"Test the stated boundary using the approved accounts"}'
dast queue cancel <run id> --item-id <job id> --request-id <request id> \
    --expected-revision <revision> --reason 'Withdraw this investigation'
dast queue delay <run id> --item-id <job id> --request-id <request id> \
    --expected-revision <revision> --reason 'Continue in a compatible future run'
dast queue rerun <run id> --item-id <job id> --request-id <request id> \
    --expected-revision <revision> --reason 'The VPN access it lacked is in place'
```

**Rerun** reaches only a completed check whose every verdict is `inconclusive`, until the run exports and audits its
results.

**Edit** reaches only unclaimed pending work. Scope and skill are revalidated — an edit never
expands the run's authority — and a refusal names the input it refused. An inadmissible proposal is
corrected through `edit`, which admits it against the run's remaining check budget; it is not
executable work that `cancel` or `delay` can dispose of.

What an edit may change depends on the row, and the row says so:

```bash
dast queue edit <run id> --item-id <plan-bound job id> --request-id <request id> \
    --expected-revision <revision> --reason 'The partner tenant shares this account' \
    --changes '{"operator_note":"Use the partner account; the staging tenant shares it"}'
```

- `operator_note` is context for whoever runs the work. It adds to the assignment and replaces no
  part of it, so it carries no authority and reaches the session beside the run's annotations.
- Work bound to a plan row or a source verdict takes the note and keeps its assignment: the run
  must be able to say whether it executed that row.
- Unbound work also takes `objective` and `scope`, and a check also takes `skill`. The last two are
  chosen from what the descriptor lists: the assets the run already reaches, and the checks that
  exist. `inputs` is shown and never taken.

**Cancel and delay** keep a record and stop the assignment being generated again in this run.

- For running or waiting work the receipt first says `stop-requested`. The final disposition follows
  only after the host confirms the process has shut down.
- Where external effects may remain, the record says so on the job and the run carries on. Nothing
  reconciles the target for you, and no later attempt undoes it. **Stopping a local process does not
  undo what it did to the target.**
- Neither disposition manufactures a verdict or counts as coverage.
- Safety gates, setup, cleanup, repair and finalisation cannot be removed this way.

**Delay** starts no run. The next compatible run must match ownership, target, environment, scenario
and authority, and accepts the handoff without copying old evidence as new proof. A handoff that
cannot yet be accepted stays visible with its blocking reason.

### Annotate

```bash
dast queue annotate <run id> --request-id <request id> \
    --expected-revision <revision> --reason 'Additional operator context' \
    --comment 'Explain any account-specific assumptions in the result'
```

Annotations are kept with their author and context revision, and enter **subsequent** packets only.
To change work already issued, pause or cancel it. The gateway exposes these same transitions under
explicit [queue authority](../architecture/integration-gateway.md#queue-authority) — not a separate
unattended queue.

## Inspect a job's inputs

```bash
dast job target_url --run <run id> --job <job id>
dast job work_dir   --run <run id> --job <job id>
```

- These return what **that job** was given, not the run's general target. `target_host` and
  `auth_methods` expose the host and the authentication descriptors; the latter carry no credentials.
- Without `--run`, the current session's armed run is used. Without `--job`, exactly one running job
  is required — an ambiguous selection is refused.
- For callback evidence see
  [out-of-band relay](../deployment/oob-relay.md#read-captures-without-confusing-background-traffic-with-evidence).

## Stop it

```bash
dast request-stop <run id>
```

A stop is **asked, not guaranteed**.

- Once the runner sees the request at the top of a dispatch pass it hands out no further investigative
  jobs, lets active processes wind down, then asks the workflow only for its closing assignment.
- That closing process is deliberately **not** stopped by the sentinel already on disk: it gets the
  bounded cleanup authority and closes exactly as at the end of any run — see [what the run cleans up,
  and what it hands to you](#what-the-run-cleans-up-and-what-it-hands-to-you).
- After a completed closing result, mechanical teardown verifies it, ends the services preparation
  started and disconnects; the finalizer records the stopped outcome. Earlier pending checks are not
  performed merely to reach teardown.
- A process that does not stop within the grace period is signalled, and the caller's event stream
  says which happened. **A run cut by a signal has no audited report to deliver**, whatever partial
  evidence it holds.

`dast request-stop` writes the sentinel in the run's own tree:

| Situation | What happens |
|---|---|
| an attended driver is active | it sees the sentinel at the next dispatch pass |
| no driver is active | the request is recorded; nothing exists to escalate it until driving resumes |
| the sentinel is already there when dispatch begins, run has no footprint | no agent process is started |
| …and work from that run already exists | the recorded state is resumed, straight to the closing assignment, under the same exception |

## What the run cleans up, and what it hands to you

Every run ends with a closing assignment, a stopped run included. It releases what the run created on
the stand. It may remove a resource only when the run's own record says this run created it, and only
after re-checking that resource's ownership marker. Removal happens only on a tier whose rules allow
it (`full`); on any other tier everything the run created stays where it is. A service the host kept
running for the run is the host's own process, and it ends with the teardown on every tier.

Each resource the run recorded ends with one outcome:

| Outcome | What it means | What follows |
|---|---|---|
| `cleaned` | removed, its ownership re-checked first and its absence verified | nothing |
| `not-created` | it existed before the run and was left unchanged, or it is a service the host keeps for the run, which teardown ends | nothing |
| `left-standing` | kept, because the tier's rules forbid removing it | nothing |
| `unverified` | created by this run, but the access available to this run cannot remove it (read-only access, or a removal the provider refused for permission), cannot prove its state, or finds its run marker missing or not this run's, so nothing was removed. The closing session must say what blocked it; an `unverified` outcome that does not is refused, and the cleanup fails | it becomes an operator action for you, and the run ends `completed_with_degradation` unless something else fails it |
| `failed` | a removal was attempted and the resource's absence is not verified — still there, the removal errored for any reason other than a permission refusal, or its result is unknown | cleanup is incomplete: the closing assignment is retried within [its limits](../architecture/system-overview.md#what-a-jobs-limits-count), and a run whose cleanup never completes fails |

The closing assignment can report itself `completed` only when every resource has an outcome and none
is `failed`. A complete cleanup does not oblige it to: a close may still fail for another reason its
contract names, such as a tool it must ask the host for. A stopped run ends `stopped` whatever its
cleanup reached.

An `unverified` resource does not hold the run up. The closing assignment completes, teardown
releases the connection, and the run is delivered with its findings. It is still marked degraded,
because something the run created may still be standing.

Each `unverified` resource becomes an operator action of its own. Teardown records those actions
before it records itself as done; if recording one fails, teardown fails and runs again, so the run is
never recorded as torn down while a resource it left has not been handed to you. The action reads

```
Remove, or confirm the absence of, run-created resource <resource>
```

and, for a cloud resource whose owning account the closing session observed, adds the access that
reaches it. The engine works that out itself from the AWS profiles your organisation configuration
declares, when it records the action. It names a declared profile only when that profile is known to
reach the account: its current session answers as that account, or, with no session, its own
configuration names that account — which only an SSO profile does. Otherwise it names the account:

```
…, with a session for declared AWS profile <profile> (account <account>)
…, with a credential for AWS account <account>, which no declared AWS profile is known to reach
```

When more than one declared profile reaches the account, the first form names each of them. For an
SSO profile named without a current session, [log in again](aws-access.md#the-interactive-path) before
removing the resource or confirming it is gone. The second form means whoever holds access to that
account settles it. If the declared profiles cannot be read at all, the action names the account and
says that the profiles could not be read, with the reason.

Operator actions are kept in `dast/runtime/runs/<run id>/artifacts/operator-actions.json` and
announced among the run's workflow events as they are recorded.

What `unverified` does not cover: the outcome is the closing session's own account. The engine checks
that it names the recorded resource and cites activity recorded by this closing attempt — the access
it tried. It cannot prove that nothing else was tried against the resource.

## Afterwards

```bash
dast list          # runs, most recent first
dast dashboard     # a summary across runs
```

Reports land under the reports tree: one per finding, grouped by programme, plus a bundle for the run
and a hub across all of them. Work through them on the
[triage board](../architecture/triage-board.md).

## A scan somebody else started

A run started over the network is the same run, in the same working tree, against the same history.

- It appears in `dast list` alongside yours, and its reports land in the same place.
- **Do not start a run by hand while an unattended one is in flight.** They share one history, and the
  limit the gateway enforces on itself does not know about yours.

Follow one across every process by its run identity —
[reading the records](telemetry.md#reading-the-records).
