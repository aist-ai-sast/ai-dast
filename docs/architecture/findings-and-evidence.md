# Findings and evidence

A security report is only useful if somebody who was not there can reproduce it. Everything in this
part of the system exists to make that possible — and to make an unsupported claim fail loudly
instead of quietly becoming a finding.

![From a logged command to a finding report](../assets/findings-and-evidence.svg)

## The four verdicts

Every check a run performs ends in exactly one of four states, and each carries the commands that
produced it.

| Verdict | Meaning |
|---|---|
| Vulnerable | it reproduces, and the evidence shows it |
| Safe | it was actually probed, including by whatever alternate route might reach it, and it did not reproduce |
| Inconclusive | there is a worked-out hypothesis that could not be settled either way this run |
| Not tested | there was no worked hypothesis and no namable next step |

"Safe" is a claim, not a default. Concluding that something is safe because the code appeared to
handle it, or because one route to it was blocked, is not a test — the verdict has to cite probes
that were really run.

## How a result is kept apart from every other result

The engine gives each result its own identity **before** the work is handed out, so two sessions
cannot land on the same place:

```
verdict_id    one result slot — reserved up front, this check on this asset
finding_key   the same registered question, followed across runs
item          "Admin login bruteforce" — a label for the reader
inputs        where the investigation started
```

Only the first two identify anything. `item` and `inputs` do not, which is why two jobs can
investigate the same account or artifact without overwriting each other. And `finding_key` relates a
question across runs — it is not a judgement that two similar descriptions are the same
vulnerability.

What that buys:

- A verdict and the reasoning behind it are written **together**, in one record. One is never
  published without the other.
- An authorised update — verification, for instance — addresses the exact source result and the
  revision it expects. The earlier verdict and reasoning stay in that record's history. Another job
  cannot silently replace them.
- The history database and the decision views are **derived** from that record. Neither is an
  independent authority.

An accepted answer that has not been filed yet shows as `publication_pending`. The host retries the
filing from the saved answer — it never buys a second investigation to get the same answer again.
Repeated failures back off and then fail that one job, keeping the accepted answer on record. A finished
verdict-bearing job whose required result is missing is an **audit failure**, never evidence of a
clean check.

Reports bind to their exact source result, and new report files carry an identity suffix. The triage
board matches on the stable finding key where there is one, rather than merging independent findings
because their titles look alike. Where an older human disposition could belong to several findings it
stays unassigned, for a person to resolve.

A primary report needs a CWE or CVE classification and an affected location: endpoints, or both a
service and a component. The agent's output schema and the write, repair and export checks use the
same requirements. Older stored findings remain readable. An authored answer that fails these checks
returns to the existing session with the refusal explained before its job can fail.

## Why "inconclusive" is a first-class result

Most testing systems have only two useful outcomes, and everything ambiguous quietly becomes
nothing. Here it becomes a report.

If a lead is blocked only on something namable — an account nobody provisioned, a host to receive a
callback, an inbox, a session type the run did not hold — it is recorded as inconclusive, and it is
written up like any other finding: what the impact would be if confirmed, why it could not be
settled during the run, what a person needs in order to settle it, and the reasoning so far.

Whoever settles the verdict names what was missing in its `blocking_precondition`. The queue shows it on the
check's card, and the engine puts the same text in the report.

That gating artifact *is* the manual-testing instruction. It is why there is no separate document of
things somebody should look at one day: those leads sit in the same place as everything else, on the
same board, findable.

Not tested is the opposite case and is deliberately narrow. Recording a blocked lead as "not tested"
would hide it, so the boundary between the two matters more than it looks.

## What the audit checks

Before anything is published, the run is held against its own record. Each of these fails the run:

- a required check with no verdict
- a verdict whose evidence does not appear in the command log
- a confirmed finding with no step-by-step trace of how it was reached
- an inconclusive lead that owes a written report and has none
- a finding a re-test was asked about and did not answer
- no evidenced search for newly published vulnerabilities against the deployed build (not asked of a re-test)
- a target specification that changed after the run began

The reason this is mechanical rather than a matter of judgement is that judgement is exactly what
gets tired at the end of a long run. A verdict the log does not support is downgraded; the run
reports failure rather than rendering a clean result.

## What a report contains

A finding report is written for the developer who owns the service and did not see the scan:

- what and where — the asset and the component
- a short description: what is broken, who can use it and what causes it, and what was not checked where
  the reader would otherwise assume it was
- the concrete impact: what an attacker can do, to whom, and what follows
- a severity, scored on the standard CVSS base metrics, and not inflated
- the shortest reproduction that works, step by step: a command to paste, what the target answered, and what
  that answer means
- for a finding not verified in full, what was missing to verify it
- the proof: requests, responses, what was actually achieved
- the changes to make, the one that closes the hole first

Each reproduction step is linked back to the exact recorded command it came from. That is the
difference between a report a reader has to believe and one they can check.

The verdict's full reasoning is for a reviewer. The HTML report keeps it in a collapsed section, and the
report delivered to the integrator does not carry it.

A defect should be written up once. When a verdict [left part of what it
examined](check-lifecycle.md#why-the-same-thing-is-not-tested-twice--and-not-wrongly-skipped) to
another verdict of the run, the session writing its report is told which parts another report owns,
and is directed to refer to that finding instead of writing them up again. A part is passed on to the
report that carries its owning verdict's finding: the owner's own, or, when the owner's findings were
all left to others, theirs. When no report carries it — the owner was downgraded since, for instance —
or when the owner refutes the part, it stays with the verdict that examined it.

That verdict may not be reported itself: a check that leaves a part to another verdict sets its own
status by the parts it kept. When neither is reported, no report covers the part.

Severity is assessed from the perspective of the programme receiving it. A finding that reads
dramatically but cannot be exploited to any real effect is worth less than an unglamorous
cross-tenant read, and the report should say so.

## Where findings end up

Reports are static files, one per finding, grouped by the programme they belong to. Alongside them,
a hub lists every finding across every run with its severity, its programme and the run that found
it, and the [triage board](triage-board.md) is where a person works through them — assigning a
status, adding notes, linking a tracker issue, marking duplicates.

Nothing reaches the hub that the audit did not pass. A run whose evidence could not be copied off the
machine does not publish either, unless that requirement was deliberately switched off — see
[Backup and recovery](../operations/backup-and-recovery.md#persisting-is-a-hard-requirement).
