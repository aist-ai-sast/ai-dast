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

Every prior finding is re-tested → **fixed** · **still open** · **fixed and back again**. The last is
the most important result a run can produce.

Not every finding is re-tested, and the run says which and why:

- its asset is outside this run's slice of the pool
- it was answered recently — each finding rests for a cooldown after any verdict was reached on it,
  and a run takes only its share of the rested ones, oldest first. A re-test the audit later refused
  to trust still counts as an answer; a row saying it was not tested does not. Both the cooldown and
  the share are per-target settings with an engine default.
- the engine cannot name the check that would re-test it. A re-test is handed to a runner as one
  methodology bound to one asset, and the check comes from the work the original finding was
  recorded against — so a finding whose source run's own plan is no longer readable settles here,
  with that reason, instead of becoming work nothing can perform.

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

## What a run leaves behind

- a report per confirmed finding, and one per inconclusive lead
- a run bundle — what changed since last time, how much of the surface was worked, the command log,
  the evidence
- where the surface is enumerable: how much of what it discovered it went on to analyse — the answer
  to *"it reported nothing, but did it look?"*
- an updated hub of every finding across runs, and a triage board to work through them
- a snapshot of all of it in a durable repository off the machine

**Persisting is a hard requirement.** If the durable copy cannot be written, the run reports failure
— evidence on one machine only is evidence that can be lost. It can be switched off deliberately
([backup and recovery](../operations/backup-and-recovery.md#persisting-is-a-hard-requirement)).

Then the run releases what it created on the stand and records the techniques that produced confirmed
findings. While that cleanup can still be retried, it keeps the network path it raised and the services it kept
running; it releases both once the cleanup is verified, or when the run ends without that. On a `full` tier,
something it created that the access available to this run cannot remove (read-only access, or a
removal the provider refused for permission), cannot prove the state of, or finds carrying a run marker
missing or not this run's, is not removed and is handed to an operator, one action per resource; on its own that degrades the run rather
than failing it. On any other tier everything it created stays where it is, apart from the services the
host itself kept running for the run, which end on every tier — [what the run cleans
up](../operations/run-a-scan.md#what-the-run-cleans-up-and-what-it-hands-to-you).
