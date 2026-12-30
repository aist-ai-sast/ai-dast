# System overview

One decision shapes everything else: **the part reachable from the network holds no credentials and
cannot decide what gets executed; the part that holds the credentials is not reachable from the
network.**

![DAST system overview](../assets/system-overview.svg)

## The four things that run

| | What it is | What it is trusted with |
|---|---|---|
| **The tools host** | a hardened Linux machine with the security toolchain and the agent CLI | everything below runs on it; this is where testing happens |
| **The run execution** | a workflow engine and a runner that start one short-lived named agent process per unit needing judgement | the credentials — it runs as the operator's own login account |
| **The integration gateway** | the HTTPS door for external callers: admits a run, reports status, exposes [queue controls](integration-gateway.md#queue-authority) | nothing. Hardened container, read-only root, no Linux capabilities, no credentials, no port of its own — a TLS edge is the only thing bound to a host port |
| **The triage board** | a web interface for reviewing findings, over HTTPS from a private internal CA | editing and indexing the rendered reports; it never produces them |

Why the run execution needs a real login account: a run needs a live cloud session, an authenticated
agent CLI, mirrors of the target's source and real network tooling. A locked-down service account
holds none of those. A process is still not trusted with everything that account can see — what its
scenario says it may not read is enforced as a filesystem boundary
([trust boundaries](../security/trust-boundaries.md#the-boundary-inside-the-trusted-account)).

## How a run reaches the machine

- **An operator** starts it from their own shell and answers the gates in person.
- **An external caller** authenticates to the gateway, which admits the run and publishes a launch
  request on disk. The same host-side runner picks it up and **builds the command itself**, so a
  caller cannot name a command, a tool, a flag or a path.

That hand-off is the system's principal security boundary.
[Trust boundaries](../security/trust-boundaries.md) covers what it defends against and, as
importantly, what it does not.

## How one unit of work runs

The engine advances the deterministic stages itself — state, scheduling, gates, validation,
publication. When something needs investigation or judgement it builds a redacted **packet** and
starts one named agent process on it.

What the packet names: one execution contract, one agent profile, the exact assignment and authority,
the prepared context, and the result schema. Its size is measured rather than capped — a budget that
refused a large packet would refuse the job before the agent ran. `dast tokens` reports what a run's
packets came to.

The process gets the packet on standard input, which is then closed. It investigates with the tools
its profile permits, settles through **one structured result**, and exits — so it does not carry the
next job's history in a continuing conversation. The profile limits its tools and any filesystem
boundary limits what it can read; neither prevents an allowed tool from affecting the target, which is
why the tier in its assignment is an authority it is instructed to honour rather than a fence. What it writes to its stream is published as it
runs, so an operator sees a multi-hour check while it happens.

Back on the host, nothing is written until the result's schema, the still-held claim, the assigned
authority and the intended publications all check out. Then the artifact owners publish, and
settlement confirms the durable outputs. [One check, from handout to
verdict](check-lifecycle.md) follows that sequence on real data.

Three properties worth stating plainly:

- A malformed, mismatched or incomplete result **fails that exact claim** — it is never interpreted
  from prose. So does a session that ends with no structured result.
- The session's **first answer settles the claim**. The client stays alive while background work the
  session started still runs and opens turns of its own as that work ends; their result frames are kept
  as receipts and settle nothing. A session that has answered is owed a short drain, not the run-stop
  grace.
- Environment preparation goes the same route: its result updates the one runbook artifact later jobs
  read, instead of each job keeping its own copy.

### A long measurement is handed to the host

Instead of answering, a session can return a typed waiting request naming an operation and its
deadline.

- The host records ownership, supervises the process to its **actual exit**, and keeps the output as
  evidence.
- Waiting releases the model slot but **keeps the research reservation**.
- Completion or failure makes exactly one continuation eligible, carrying the outcome. A script that
  failed is information for the investigator — never a security verdict invented by the host.
- A lost executor is recorded as an outcome the host could not establish — a reader is told the result
  is unknown rather than given a verdict the host cannot support — and the job is handed out again. An
  environment preparation is instead taken up again by the host. Either way the loss counts toward the
  job's limit on failing at all, as a command the host could not start does.

### A session waits for its own background work

A session that started a long command in the background and must have its output returns the same
typed waiting request without a command: a deadline and a description of what it waits for.

- The session stays alive and the client wakes it when that work ends; it then answers, or waits again,
  in the same session.
- Every wait of one attempt shares one bound, counted from the first: the declared deadline, capped by the
  operator's operation ceiling, which the job's packet states. The session keeps its model slot and the
  research reservation meanwhile.
- At the bound, or when nothing of the session's own is running to wake it, the host stops the session and
  its work and asks it once, in the same session, to settle from what that work wrote to the job's working
  directory and the evidence it holds. No correction turn may wait, whatever it corrects, so a correction
  never opens a second bound.
- Only a session the runner spawned for one job is kept this way. An attended session is not offered the
  form, and a result carrying it is refused where results are applied.
- A run stop during a wait stops the session at once: it takes no turn while it waits, so it cannot use
  the cooperative grace.

The runner confirms the owned process namespace has exited before another attempt may run. A final
answer does not by itself prove the helper processes stopped. A stale terminal notification does not
create a fresh assignment, and a quiet evidence counter alone is not a reason to kill a running
experiment.

If a CLI keeps running after its terminal result, the same supervisor ends its namespace after the
drain grace period. The session registry records the actual exit status and the owner's confirmed
stop. That result can still be validated or recovered; an unexpected crash, cancellation, broken
stream or conflicting answer cannot. Receiving a result alone never acknowledges process cleanup.

### A rejected answer earns a correction turn, not a new attempt

The correction happens inside the attempt that answered. The runner **resumes that
same session** — with the context it already built — and gives it a second packet, written by the
host, naming what was refused and telling it to return the same conclusions with only those parts
corrected. The reply is checked exactly as the first was.

The point is that the work is not done twice. A new session would start empty, re-read the
assignment and probe the target again over a defect in how the answer was *written*. Resuming re-runs
the launch that attempt already started under, unchanged — so a correction is not a way to obtain
tools, reach or context the attempt did not already have.

Two bounds keep it from becoming a loop: **one correction per attempt**, and a limit on how many of a
job's attempts may end without a result.

A retry continues the failed attempt's session, which still holds the evidence it gathered, and is told why the
attempt was not accepted — but only when that attempt **opened** the session. An attempt that was itself a
continuation, of a failed attempt, a host command or another review round, is followed by a new session, and so
is one whose session process never started. Continued or new, an attempt that ends without a result counts toward
the limits below in the same way.

### What a job's limits count

An agent job has two limits, and both count only attempts that ended **without** a result: a failure,
a claim found stale, a claim its holder gave back, or a host command that could not be started or lost
its executor. An attempt that produced an answer spends
neither, so a job handed out again because its earlier answer no longer holds — a review given
another round, for instance — keeps its whole budget. A mechanical stage is held to the same limits:
its own stage logic runs it again after a failure until it reaches one, and then it stops and is handed
to a person like any job.

| Limit | Default | What it counts |
|---|---|---|
| failing the same way | 3 | attempts that nothing between attempts would change |
| failing at all | 8 | every attempt that ended without a result, whatever the cause |

Which failures count toward the first:

| Counted toward the 3 | Not counted toward the 3 — retried as normal |
|---|---|
| the host read a complete answer, refused it, and the correction did not repair it | an interruption, or a lost result channel |
| the agent reported a blocker and asked for nothing that would make the next attempt different | a session whose model backend could not be configured |
| the host found the session's launch invalid or unsafe, and never started it | a claim that moved underneath an answer |
| | an attempt that ended naming a package for the host to install — the next attempt meets a different machine |

Every one of them still counts toward the 8. When an attempt ends without a result and that makes
eight, the job is left failed rather than handed out again, and a person is told. That is what stops a
job whose sessions keep dying, or whose infrastructure never lets an attempt finish, from being paid
for indefinitely.

An answer the host accepted but could not write down is not an attempt: only the write is repeated,
waiting longer each time, up to the same 8. After that the job fails with its answer kept, and an
operator action is recorded for it.

Installing a tool a job needs is therefore never what exhausts the same-way limit, though each such
attempt is one of the eight. What bounds that install: [the one privileged action a run may
cause](../security/trust-boundaries.md#the-one-privileged-action-a-run-may-cause).

### When a limit is reached

Whichever limit it reaches, the job stops being handed out and becomes a person's, recorded as an
operator action. The stop is recorded first; a failure to record the action is logged as a rejected
event on the run's ledger and does not undo it:

- at the same-way limit, as a defect in the answer, with what those attempts ended on — one line per
  distinct refusal, in order. For a refused result that carries both what failed it *and* what the
  correction turn was told, so whoever picks it up sees the newest constraint, not only the oldest.
- at the overall limit, as an infrastructure problem: no attempt produced a result. The record lists
  the refusals those attempts collected, when there were any.
- where the work may have left state on a target, the record says so, because no later attempt undoes
  it.
- other work proceeds — only a [pause](work-queue.md#pausing) stops issuance — and retries use backoff rather than
  an immediate dispatch loop.
- the run does not finish clean: required work that ended failed makes the run itself fail.

A limit is enforced by the step that reaches it, for every job, required or not. The retry policy alone
decides whether failed work is handed out again: a job the run does not require gets the same retries,
and at its limit the run goes on without it. A job whose policy makes failure terminal is not handed out
again. Either one that a failure brings to a limit is handed to a person like any other.

## Where the data lives

Three layers, and only the first is an authority.

| Layer | What it holds | Rebuildable |
|---|---|---|
| Run folders | every command executed, its raw output, the plan, the run state, the verdicts | no — this is the record |
| History index | a queryable summary of runs, plans, verdicts and decision traces | yes, from the run folders |
| Rendered reports | a report per finding, a bundle per run, the hub and the triage board | yes, from the folders and the index |

The run folder is what another person audits. The index exists so "has this finding appeared before
on this target" is answerable without walking a year of folders — it is regenerated, never repaired.
The reports are output.

None of the three survives the machine on its own, so the whole runtime tree is snapshotted to a
durable repository off the box as part of every run. A run that could not be persisted is treated as a
failure, not a warning. That default can be switched off deliberately — see
[Backup and recovery](../operations/backup-and-recovery.md#persisting-is-a-hard-requirement).

## What is deliberately not centralised

No always-on service is required to read a result. The reports are static files and the triage board
is an optional editor on top of them. Stop every server on the host and the last year of findings is
still readable.
