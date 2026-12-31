# The work queue

A run owes a list of work: checks it is running right now, checks it has declared but not started,
pauses that stand on it, and leads an agent raised that the run would not accept. That whole list
is the queue. An operator reads it with `dast queue`, and an authorised external service reads and
commands the same thing over HTTPS at `/integrations/v2/runs/{run_id}/queue`.

This page is about steering a run that is already going — stopping it, taking work out of it, or
pushing work to a later run.

![How an operator steers a running scan](../assets/work-queue.svg)

## Reading it

The real listing is JSON; these are the same fields, abbreviated to one row each.

```
revision=4  state=active  counts={pending: 16, running: 1, completed: 30, planned: 4}
row-floor-AUTH-7   job  running  wait=-                     actions=[cancel, delay]
row-floor-IDOR-3   job  pending  wait=research-environment  actions=[cancel, delay, edit]
```

`counts` describes the whole queue under that read's filter, not the page: a page is capped at 500
rows, so the totals have to come from the side that can see all of them. Filter by status, ask for
one item, or leave out work the run owes but has not declared, and the rows and the counts narrow
together — the two always describe one set. Its shape is

```
counts  by_status={pending: 16, running: 1, completed: 30}  planned=4  total=47
```

where `planned` counts rows that also appear in `by_status`, not a bucket beside them.

`AUTH-7` has an agent in it. `IDOR-3` is waiting, and `wait` says why: the run's **research
reservation**, which is the rule that **one investigating session at
a time**. Every such session reaches the same stand and the same callback channel, so two at once
make either one's evidence impossible to attribute to a cause. Work that only reads what the run
already recorded — writing reports, repairs, growing the checks — takes no part of that and runs in
parallel.

`revision=4` is the queue's version — the whole queue's, not a single row's, and not the revision a
verdict's reserved place carries. It matters because of the two checks below.

`state=active` is the **queue's** state — whether work is being handed out — and it is not the run's.
A run that finished an hour ago, with nobody holding a pause on it, reports `active` because nothing
is stopping issuance; there is simply nothing left to issue. What the **run** is doing is a field of
its own:

```
state             active | pausing | paused   is the queue issuing work?
run_state         the run's lifecycle         is the run still going?
mutations_frozen  true | false                is the run's lifecycle refusing commands?
```

The two disagreeing is the normal case, not a bug. `run_state` and `mutations_frozen` are read from
the run's own state, the same one the command path's guard reads, so what the page advertises and
what a command gets back are one answer. The wording for each `run_state` value — its label, help
and icon — is in the descriptor's `vocabulary.run_state`, the same way a row's own ids are
resolved; `run_state` itself is a field of the page, not of a row.

`mutations_frozen` is true for a **terminal** lifecycle — `succeeded`,
`completed_with_degradation`, `failed_with_partial_results`, `failed`, `stopped`. A run that is
merely stopping is not one of them: `stop_requested` keeps the queue's full set of controls,
because withdrawing the rest of the work is exactly what an operator wants there.

## Live phase summaries and complete reads

`presentation` is projected from the complete queue, before any page or status filter. It publishes
ordered phases, each with a name and an icon, and only those that hold work, can still get some or are the
one the run is in; the selected phase, current job identities, work collections, result badges and
absolute metric series. The phases that get a run ready are shown as one, "Set up environment", and a
row's `phase` is the shown one. A consumer renders these values; it does not infer them from job
identifiers or logs. Each selection names literal memberships in a row's `presentation.facets`.

Jobs can be discovered throughout the run. Phase totals and remaining counts are observations of
currently known work, not a fixed denominator or a completion estimate. Remaining work includes
retries the dispatcher still owes. Cancelled and deferred jobs are not completed.

A row carries one of two facets for unfinished work — pending or planned work, work that is
running, and failed work whose retry is still owed — and never both:

```
remaining: open       the run will still do this work            live run only
not_run: run_ended    the run is over and left this unfinished   terminal run only
```

So a terminal run's phases report `remaining` 0, and the phase's `not_run` measure ("Unfinished —
run ended") counts and selects the work the run left unfinished. `not_run` is null on a live run and on a
phase that left nothing undone; when present it is also one of the phase's `indicators`. Engine-executed
work is available in its own collection and included in phase counts; active jobs remain visible
independently of filters. Outcome badges describe this job's recorded results, not a source verdict
that another job supplied. A job answering several result slots can carry several outcome badges.

Phase metrics come from the canonical token-usage report. The host dispatcher refreshes it during
execution and when dispatch ends, using the existing collector over registered sessions, including
active transcripts. The gateway reads that shared report for both queue metrics and spend log lines;
it never needs access to the host’s private model directories. Input/output and cache-write/cache-read
are separate series. Missing measurements are null, not zero; unreported calls are never estimated.
The sample carries its observation time. Unchanged transcript reads are reused by file identity,
size and modification metadata. Sampling holds no workflow lock while reading transcripts and
does not change the command revision. A telemetry failure leaves the previous sample available
and does not stop dispatch.

A large HTTP read carries `next_page`: an address and opaque parameters for continuing that same
read. DAST retains the redacted projection in its gateway SQLite database for two minutes; it is
not a second workflow ledger. Expired reads are removed when another paginated read is captured.
Every continuation rechecks run ownership and current capabilities. The run can add jobs, settle
work and advance phases while the consumer retrieves these pages. A fresh request without the
continuation always observes the live queue. Consumers must not assemble independent offset reads
and assume they describe one state. An expired continuation requires a fresh read.

Each row carries its recent command history and `history_total`, so a card can say when its history
is truncated. The existing item endpoint remains available for an addressed read. Commands still
use the existing revision check and idempotency key; retaining a read grants no authority to mutate.

## What a row is about

A row names the work. `work_subjects` names the **verdicts** that work is about, which is what an
operator steering the queue actually reads:

One row contributes one line per subject. The columns below are the row's contract and id, then
the subject's role, item, asset, status and conclusion:

```
check   ATHZ-idor     outcome   "Cross-tenant read of orders"  qa.example    vuln
                                "Tenant A read tenant B's order through the export endpoint."
check   SESS-fixation assigned  "SESS-fixation"                qa.example
verify  verify-athz   source    "Cross-tenant read of orders"  qa.example    vuln
                                "Tenant A read tenant B's order through the export endpoint."
prodval prodval-athz  source    "Cross-tenant read of orders"  qa.example    vuln
                                "Tenant A read tenant B's order through the export endpoint."
prodval prodval-athz  assigned  "PRODVAL-ATHZ-idor"            prod.example
```

A row can carry more than one subject, and the one the work was raised from comes first. The
wording for each role — its label, help and icon — is in the descriptor's `vocabulary.subject_role`;
what the descriptor cannot say is that a production validation carries two, its source verdict and
the slot it owes against production, which becomes an `outcome` once it records.

A subject that holds a verdict carries the check's own name, the asset, the verdict's status and
one line of the recorder's summary of the decision. An `assigned` subject carries the registered
slot's id and the asset it is owed on, and nothing else, because there is nothing yet to report.
An `inconclusive` verdict's subject also carries `blocking_precondition`: what was missing, in its author's words.
Nothing is stored twice: both are read from the run's own recorded verdicts and decision traces
when the page is projected, so a row cannot say something the run does not. The reasoning, the
evidence and the report are not here — this page is for steering, and a full answer is published
where it can be acted on.

Work that names no verdict — reconnaissance, setup, a pause, a retained lead — carries none.

A row's `presentation.sections` are the blocks its card shows: each has a `title` and `groups`. A group has an
optional `heading` worded like a vocabulary entry, the `total` of its entries, and `entries`; no two groups of a section
share a heading. An entry has an `id` unique in its section, an optional `title` and labelled `facts` with a text, links
to other rows of the queue, or both. A section may also carry a `subtitle` and `tags`. A group's `display` says how it is
first shown: `open`, `closed`, or `note`, set apart as what a person has to act on. A group with `row_fields` shows the
row's own fields, which the descriptor lists once under that name in `card_fields`: each with its label and how it is
drawn. Those are declared on the row models themselves with `on_card`. A consumer lays a card out as given, and offers
an action whose catalogue entry says `in_list: false` on the card alone. `workflow/queue_decisions.py` writes them for a
queue review — every decision of it that was recorded, once it has finished, grouped by what became of its subject — and for a check
or a retained lead such a review ruled on, whose one section says why it has its place.

A retained lead names the `phase` its check would run in and is either `question-waiting`, for a place in this run, or
`admission-rejected`, refused. Phase counts are over jobs, so neither is part of them.

A job row also carries `sessions`: its last 20 registered session rows — one per session, and one
per child agent a session ran — with `session_count` and `cost_usd` over all of them. A session
resumed keeps its one row, whether it corrects its answer, continues after a delegated experiment,
answers another review round or retries a failed attempt.

Each entry's `outcome` is how the attempt that session served ended — the latest attempt any of its
rows records — read from the job ledger and rendered from the descriptor's
`vocabulary.attempt_outcome`. The ledger is the one record of it:

- the attempt a job still stands on is answered by the job's status: `accepted` when the job
  completed on it, `running` while the job holds it or writes its accepted result down. On a
  terminal run nothing will finish it: an accepted result never written down is `rejected`, and any
  other attempt still held is `failed`;
- every other attempt is answered by the record the store wrote when it ended it: `accepted` for a
  completed attempt that was reopened, `rejected` when the session returned a result the job did not
  complete on — refused, its own report of failure, or an answer that could not be written down —
  and `failed` when it returned none: stopped, interrupted, timed out or crashed.

`outcome` is null where the ledger has no answer: an attempt that ended before attempts were recorded,
and an attempt handed back to continue in its session, until a later claim continues it.

### Tokens

Every token figure on the page comes from the run's token collector — the canonical report the phase
metrics also read — and the collector attributes each model call once: to a phase, as the phase metrics
count it, and to a bucket by how the job ledger answers the attempt its session served. The integrator
export and `dast audit` run the same collector, at the moment they are produced. A token is input, output,
cache read and cache write together.

- A session entry's `usage` is what the collector charged that session identity, small-model calls
  included; null where the sample charged it nothing — not measured yet, no calls, or its transcript
  already counted under another identity.
- A job row's `tokens` is `{total, accepted, discarded, running, outside_jobs}` over **all** of the job's
  sessions, not only the 20 listed: `accepted` and `running` by the ledger's answer, `discarded` for every
  other answer or none, `outside_jobs` always zero. `total` is always the sum of the parts. A row that is
  not a job, or a job nothing was spent on, carries zeros.
- A phase's and the run's `spend` is the collector's own split for that phase and for the run, so what was
  spent in a phase the page does not list is still in the run's figure, and its
  `total` equals the phase metrics' tokens and the run's collected total; `outside_jobs` is what sessions
  that serve no job spent — the orchestrator's own turns. It also carries `retried_jobs` (jobs the ledger
  handed out more than once), `unaccepted_jobs` (jobs that spent and that the ledger shows with no accepted
  attempt and none still running), `sampled_at` and `measures` to render them; the two job measures select
  their rows through the facet `spend: retried` and `spend: unaccepted`. `spend` is null where nothing was
  spent, and where the stored sample predates this split — the phase metrics then still show its tokens.

The collector's report is a sample: the host refreshes it while the run works, so token figures can trail
the row's live `status` and `outcome` until the next sample, and the finalizer takes the last one once it
has filed the run, when an attempt the run still held becomes discarded spend. `sampled_at` says when the
figures were taken.

`role`, the verdict's `status` and the row's `agent_contract` each render from the descriptor's
vocabulary, so the sentence a consumer shows — "Verification · Working from · Cross-tenant read of
orders · Vulnerable" — is composed from the payload rather than written on its side.

## What a row offers

Each row carries the actions it offers, not just their names: the method and address each one is
sent to, and the exact fields it takes — their type, whether they are required, how long they may
be, and what the row holds now. A reader of the queue builds its controls from the row rather than
from knowledge of this system.

- The actions are the ones the command path would accept, narrowed over HTTP to the ones the
  calling integrator is permitted to use. If an action is not on the row, sending it is refused; if
  a field is not on the action, so is that.
- A field marked read-only is shown so an operator can see what the work carries, and is refused if
  it is sent back. `inputs` is the one that is always read-only.
- An asset and a methodology are offered as lists of what exists rather than as free text — the
  assets the run may already reach, and the methodologies that resolve. Both advertised lists are
  capped at a fixed length, so a run permitted more assets than the cap is advertised a
  truncated list; the command path still accepts every value the run permits. An operator cannot widen
  what the run may reach from here; an asset an agent proved related is admitted separately.
- A refused change names the input it refused and, where it knows them, the values it would accept.
- `allowed_actions` is the older field: bare names, no addresses and no fields, and for a retained
  lead it still says `edit` where `actions` says `admit`. It is kept for one contract version so
  the change is additive, and `actions` is what to read.

Alongside, one description of the queue itself names the run's current `run_state`. It carries one
closed vocabulary per value a row can show, the values each list-valued field accepts, and what
every action does; `docs/architecture/integration-gateway.md` enumerates the vocabularies, which is
the one place they are listed. A row names the list it draws on rather than repeating it, so
a long page stays small. The description carries a digest that each page repeats, so a reader
fetches it once and again only when it changes.

## An operator note

A row takes a note exactly when it offers `edit` — unclaimed work the operator may steer at all,
which excludes the safety gates, setup, cleanup, repair and finalisation that no operator may touch.
A note adds to the assignment and replaces no part of it — not the question, not the methodology,
not the scope — so it carries no authority and work the run is otherwise bound to accepts one.

That is the difference between a note and an edit. A check raised by the plan cannot have its
question changed: the run must be able to say it executed that row, or say it did not. It can still
be told something its session should know.

## How a command is kept from landing twice, or too late

- Every command carries its own id, so a retried or double-clicked command is applied once and the
  first answer comes back again.
- Every command names the queue version it was decided against. Decided at `revision=4`, sent when
  the queue is at 6 → refused, so an operator cannot cancel whatever has since taken that row's
  place.
- What was applied, by whom and why is kept on record.

## Pausing

A pause is its own entry in the queue, not a fake piece of work. `pause` places one and `resume`
lifts it.

A pause stops every kind of work being handed out, reports and repairs included; an explicitly
requested run stop and its required cleanup still proceed. It does not stop an experiment already
running: the queue reads pausing while work already handed out finishes, then paused. `cancel` is
what stops an experiment already running.

The engine places a pause itself in two cases. In the first the target declares `checks.on_target_unavailable: pause`,
and an address the waiting work needs stops answering HTTP. The addresses are asked before work is
handed out, several times a few seconds apart. The pause names each address that did not answer, and only an
operator lifts it. Lifted while the address is still down, it is placed again before the next handout; cancel
the work on that address to go on without it. Any HTTP response counts as an answer, an error page or a VPN
notice included, and an address that does not state `http` or `https` is not asked.

In the second a required dependency declares `on_unavailable: pause` and does not serve, by the command its
preparation recorded. A dependency that has a `setup` and stopped serving after work was handed out first goes
back to the preparation, in the session that prepared it. The pause is placed when that did not help. Lifted, it
has the preparation asked once more.

Each pause is released individually, and lifting one does not lift the others. On a terminal run it
releases the pause without restarting the run or authorising new work.

Every other queue change on a terminal run is refused, and the queue says so before it is asked:
the page reports `mutations_frozen: true`, and no row and no run-level control carries an action
except a pause that still stands, which still offers `resume`. A consumer renders a finished run
read-only from the payload and never shows a control the run's lifecycle would refuse. The
descriptor's digest moves when the run ends, so a consumer caching it is told to read it again.

Reads are not frozen with it. The page, the descriptor and a single item all keep answering after
the run ends: a finished run's queue is the record of what it cancelled, delayed and never covered,
which is exactly what someone opening a finished pipeline wants to see.

What can stop answering is access, which [the integration gateway](integration-gateway.md) owns: an
old run can start answering `UNKNOWN_RUN` or `POLICY_DENIED` long after it finished. That is
expected, and a consumer renders it as "this run's queue is no longer available" rather than as an
error.

## Running a check again

`rerun` has a completed check whose every verdict is `inconclusive` answered again, once what it lacked is there. It
starts over in a new session. It is offered from the checks phase until the report phase starts to export and audit,
never during cleanup, and not while work on that verdict is running.

- The earlier verdict stands until a new one replaces it. If the check cannot be answered, or the run reaches cleanup
  first, it stays, and the check is completed as before.
- Work that rests on the verdict waits for it. Verification, the production re-test and the report are raised anew from
  the new verdict when it owes them; a report already written is written once more.
- Nothing asks for a second answer by itself: each one is an operator's command, on record like the others.

## Cancelling and deferring

`cancel` drops the work from this run. The check is marked `operator-cancelled` — never done — and
the run counts it as not covered.

`delay` offers the work to the next run of the same target instead. The check is marked
`operator-delayed` — never done — and this run counts it as not covered. A re-test cannot be delayed: the
next run was not asked about that finding. Cancel it and request it again.

Either way:

- If nobody has started it, it leaves at once.
- If an agent is in it, the wish is recorded and the work keeps running until the host confirms the
  process has actually exited. Only then does it settle.
- Coverage is never invented from an operator's action.

If work was interrupted at a point where it may have changed the target, the run records that on the
job and carries on. An unattended run has nobody to ask, so the gap is stated rather than waited on —
and a verdict is never invented from it.

## Editing, admitting, annotating

An edit reaches only unclaimed pending work and never widens the run's authority. Work bound to a
plan row or a source verdict keeps its assignment and takes an operator note.

An edit that answers why a lead was refused turns it into executable work, and so does any edit of a waiting one, ahead
of its review. It is admitted against
this run's remaining check budget, which can refuse it. That is what a row calls `admit`: a separate
affordance with its own outcome, sent as the same edit.

`annotate` records a note against the run. A note reaches every session the run opens afterwards as
context. It expands no scope, environment rule, tool or launch permission.

## Where deferred work goes

Nothing is launched. The work waits until the *next* run of the same target starts that researches it — a
re-test run takes up none — and that run
takes it up only if it matches: same owner, target, scenario, stand, tier, target host and
environment rules; it
started after the offer was made; and it has reached the stage the work belongs to.

The question crosses; the authority does not:

```
carried    objective, skill, scope, inputs, the source repository it reads
cleared    environment rules, launch mode, plan rows — the receiving run resolves its own
recorded   which run and which work it was deferred from
```

Work tied to a plan row is not copied across. It waits for the new run's own plan to raise that row
and attaches to it, so no duplicate appears. Report and verification work waits the same way for the
verdict it belongs to.
