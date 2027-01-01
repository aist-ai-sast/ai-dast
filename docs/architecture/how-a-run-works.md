# How a run works

One **run** tests one target from end to end. What happens inside a single check is
[one check, from handout to verdict](check-lifecycle.md).

![How one DAST run proceeds](../assets/run-pipeline.svg)

## The sequence

1. Resolve the target, the tier, the stand, and the depth.
2. Ask permission — twice. Nothing touches the target until both are answered.
3. Prove the run's own command log works.
4. Plan against what the last run found.
5. Test, in waves, along four channels.
6. Challenge everything found — twice.
7. Publish, persist off the machine, clean up.

## 1–2. Depth, and the two gates

| | |
|---|---|
| **light** run | a rotating slice of the surface |
| **deep** run | all of it — first run of a quarter, or a light run that saw the target change materially |

Two gates, answered by a person or by the policy an external caller was registered with:

- **How to reach the target** — VPN, Tor, or directly.
- **Go ahead?** — shown the stand, the resolved host, the required checks, the planned breadth.

Rules while a gate is open:

- A timeout is not an answer. Silence is not consent. The run waits.
- Local files may be read. Nothing reaches the target.
- Exception: the reconnaissance that builds the go-ahead screen itself — listing stands and
  subdomains is how the operator is given the choice.

## 3. The log is tested before the target

The audit later checks every verdict against the command log, so a run that stopped recording would
produce findings nobody can verify.

- Run a marker command → ask whether it was recorded → abort if not.
- Repeat for the parallel workers, before launching them.

## 4. Planning against the last run

Compared with the previous run of the same target:

- new or changed endpoints, service versions that moved, defences that got weaker
- where the target has source, the diff between the two builds, read for security consequence

A run searches for new defects. It does not re-test the findings of earlier runs; that is
[a launch of its own](#a-re-test).

All of it becomes a **worklist** file. That file, not a conversation, drives the run: work is claimed
from it, marked as it completes, and resumed from it after an interruption.

## 5. The four channels

| Channel | What it covers | How much |
|---|---|---|
| Floor | the checks the target declares as required | audited — a missing verdict fails the run |
| Exploration | the target's declared menu of candidate surfaces | deep: all; light: a rotating slice |
| Discovery | new flaws published for the exact deployed build, plus chains nothing else covers | every run |
| Change-driven | what the source diff says matters most this time | when the target has source |

**The floor is a floor.** A run that covered only the required checks and found nothing is reported
as a **miss**, not as a clean result.

How the work is spread:

- Bounded waves. Each wave's verdicts are written before the next starts, so an interrupted run
  re-launches only what has no verdict.
- **One investigation at a time** — the [research reservation](work-queue.md#reading-it).
  Every investigating session reaches the same stand and the same callback channel; two at once make
  either one's evidence impossible to attribute.
- Report writing, repairs and the skill contracts only read what the run already recorded. They take
  no part of that and run in parallel.
- The model-session capacity is a separate upper bound. Raising it never lets two investigations
  share the stand.

What a session is and is not prevented from doing is the [trust
boundaries](../security/trust-boundaries.md) page.

Two things a run will not do:

- **Install a tool itself.** The attempt ends naming the package; it is installed outside the
  process; the retry has it. If it still does not, that surface is recorded inconclusive — never
  reported as tested.
- **Assert a verdict from reasoning.** "Safe" and "could not be reached" require having probed it, by
  every route that might reach it, and the verdict cites those probes.

## 6. The two challenges

**Verification** — an independent session tries to refute each candidate finding: intended
behaviour? stale? public by design? only in a debug configuration? It re-tests on its own and returns
confirmed, false positive, or not settled.

- Not settled, but the hypothesis is worked out and blocked on one nameable thing — an account nobody
  provisioned, a callback host, an inbox, a session type the run lacked → recorded **inconclusive**,
  with a report stating exactly what a person needs to finish it.
- Confirmed on a test stand, and the target has production → re-tested there, and the report says
  plainly whether production is affected. Test stands run ahead, so a test bug may already be live —
  or already fixed.

**The audit** — every verdict is checked against the run's own command log. A verdict the log does
not support is downgraded, and the run fails rather than rendering a clean result.
[What the audit refuses](findings-and-evidence.md#what-the-audit-checks).

## A re-test

A **re-test** is a run asked one question about findings that were already reported: are they fixed? It
starts only on request, with the list of findings to check, from the command line
(`dast workflow-bootstrap --retest <file>`) or through the [integration gateway](integration-gateway.md).

- The request names each finding by the id DAST exported it under. The finding itself comes from this host's
  own record; one it does not hold is refused.
- Addresses and a note from the request go to the agent as context. Without addresses it checks the finding as it was
  reported. Production is checked either way, unless the note leaves it out.
- The environment is prepared once for the whole list, as for any run of the target: the one that serves most of
  the addresses to check, unless the request names another. Then each finding is checked on its own.
- There is no floor, no exploration, no discovery and no coverage figure, no new report is written, and the
  run proposes no change to the check skills.
- Each finding is answered **fixed**, **partly fixed**, **open** or **not settled**, with the steps that let
  a person repeat the check and what was seen at each address it was checked at.
- *Fixed* has to be shown: the protection answers, or what was vulnerable is gone while the rest of the
  application still answers the same client. A request that merely failed does not show it.
- One session answers for each finding. Independent verification and production validation are not repeated:
  they ask whether a finding is real and reaches production, and the run that found it settled that. The audit
  still checks every answer against the command log.
- The audit fails the run when a requested finding has no answer. A re-test that is stopped and still
  delivers its report answers for each: a finding it did not reach is *not settled*, with the reason.
- On production the check keeps to production's own rules and accounts. A request that wants production left out
  says so in the note.

## What a run leaves behind

- a report per confirmed finding, and one per inconclusive lead; from a re-test, an answer per requested
  finding instead
- a run bundle — the command log and the evidence and, except for a re-test, what changed since last time and
  how much of the surface was worked
- except for a re-test, where the surface is enumerable: how much of what it discovered it went on to analyse — the answer
  to *"it reported nothing, but did it look?"*
- an updated hub of every finding across runs, and a triage board to work through them
- a snapshot of all of it in a durable repository off the machine

**Persisting is a hard requirement.** If the durable copy cannot be written, the run reports failure
— evidence on one machine only is evidence that can be lost. It can be switched off deliberately
([backup and recovery](../operations/backup-and-recovery.md#persisting-is-a-hard-requirement)).

Then the run releases what it created on the stand and, unless it was a re-test, records the techniques that
produced confirmed findings. While that cleanup can still be retried, it keeps the network path it raised and the services it kept
running; it releases both once the cleanup is verified, or when the run ends without that. On a `full` tier,
something it created that the access available to this run cannot remove (read-only access, or a
removal the provider refused for permission), cannot prove the state of, or finds carrying a run marker
missing or not this run's, is not removed and is handed to an operator, one action per resource; on its own that degrades the run rather
than failing it. On any other tier everything it created stays where it is, apart from the services the
host itself kept running for the run, which end on every tier — [what the run cleans
up](../operations/run-a-scan.md#what-the-run-cleans-up-and-what-it-hands-to-you).
