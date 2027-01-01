# One check, from handout to verdict

A run works through a target one question at a time. Each question is a **check** — "can this login
be bypassed?", "does this upload accept a shell?". The **engine** is the program that keeps the run:
it decides which checks exist, hands them out and owns every file the run leaves behind. It does no
testing itself. For that it starts an **agent session**: one short-lived AI process, given one check,
which investigates the asset, returns one answer and exits. The answer is a **verdict** —
`vulnerable`, `safe`, `inconclusive` or `not-tested`.

This page follows one check through, and then covers what happens when no answer comes back.

![Who does what while one security check runs](../assets/check-lifecycle.svg)

## One check, start to finish

The run's plan requires check `AUTH-7` against `https://qa.example`.

**1. The engine books the answer's place.** Before anything starts, it writes down that a verdict on
`AUTH-7 · https://qa.example` is expected, and notes which revision of *that place* it expects —
`0`, because nothing has answered it yet. (The queue has a version of its own; they are different
counters.)

**2. An agent session is handed the check.** Its brief says which asset, what to look for, what it is
allowed to touch — and the booked place, which it must quote back.

**3. The session investigates and answers.** It probes the login, finds a bypass, and returns
`vulnerable` on `AUTH-7 · https://qa.example` with its evidence. Then it exits.

**4. The engine checks the answer before writing.** It must name the booked place, at the revision
that was booked. Refused either way, rather than overwriting what is there — but the two refusals are
not the same failure. If the answer names something else, that is the answer's own fault. If the place
moved underneath it — an operator cancelled the check, a late answer from an earlier attempt arrived
first — the session did nothing wrong.

**5. The verdict is written down.** The engine stores the accepted answer first, then files it. Two
sessions can never land on the same place, so no result is silently lost.

If step 3 needs a command that runs for hours, the session hands it to the **host** and exits. The
host runs it, keeps the output as evidence, and the check is queued again with the result — so a long
measurement does not hold an agent open. What the host may run this way, and what it refuses, is in
[the system overview](system-overview.md#a-long-measurement-is-handed-to-the-host).

## When no answer arrives

A model backend at its usage or capacity limit (HTTP 429 or 529) is not one of these failures. The session waits
for the backend and continues, on any configured backend, and the wait costs the job no attempt; the run's log says
when it starts and ends. A run stop ends such a wait at once, and a session started after the stop waits only as
long as the client's own retries; either is then an ordinary failed attempt. A refusal the client does not wait out, such as a spending cap, ends the session like any
other error.

Four different failures, deliberately handled differently:

| What happened | What the engine does |
|---|---|
| The answer was refused for its own fault — it named a place that was not booked | The session is first [asked to correct it](system-overview.md#a-rejected-answer-earns-a-correction-turn-not-a-new-attempt) rather than replaced. If that does not repair it, asking again gives the same answer, so it stops after 3 tries |
| The answer was refused because the place moved underneath it | Nothing the session could have done differently, so it does not count toward those 3 |
| The session died with no answer at all | Retries until 8 attempts have ended without an answer, refused ones included. Each failure waits longer — 30s, 60s, 120s — before the next try |
| The answer was fine, but writing it down failed | The answer was already stored, so only the write repeats; no second session is paid for. The write is tried up to 8 times, waiting longer each time; after that the job fails with its answer kept |

A check that reaches any of these limits stops being handed out and is left to a person: the engine
records an operator action for it — at the write limit too — and a failure to record that action is
logged as a rejected event on the run's ledger rather than undoing the stop. An attempt that did produce an answer counts toward neither session limit — [what a job's
limits count](system-overview.md#what-a-jobs-limits-count).

## A session can raise a new question

When a check proves a separate question worth asking, the session hands it back rather than chasing
it itself:

```json
{"objective": "Does MFA survive a password change?", "skill": "auth", "asset": "web",
 "scope": ["https://qa.example"], "inputs": ["AUTH-7", "account:admin@qa"]}
```

The new work's id is a digest of the question *and of the check that raised it*, so one check
raising the same lead twice makes one piece of work — two checks arriving at the same lead each keep
their own.

Every agent session's brief lists the repositories the target declares. On a target whose source is
split across several, a new check whose methodology requires the source checkout names the one it
reads — `"repository": "<repository>"`, spelled as the target declares it. A question spanning two
repositories is two checks. The new check reads that repository's checkout, and a finding it produces
is filed under that repository in the report delivered to the integrator.

### How proposed checks reach the queue

A check a session proposes in its result does not run at once; one added with `workflow-add-job` does, within the check
limit. The proposed check waits, and when a phase from 6 up to, but not including, the closing one has no work left, one
*queue review* session reads the questions and verdicts no earlier review has read. It contacts no target. It answers three things:

- which questions repeat another one or are already settled by a recorded verdict; those get no check of their own;
- what is known about each remaining question: whether the defect itself was seen, something pointed to it, or nothing
  did, and what would stop the check in this run;
- which single finding of one verdict another verdict states better or refutes. The first is then written up once; the
  second goes to independent verification, which settles it.

The engine places the questions from those facts, not from an opinion of their value: what can be settled now comes
first, then a seen defect, then a lead, then untouched coverage. The run's check limit decides how many are admitted.
What does not fit joins the waiting questions of the next run with the same authority that can perform it, a grade higher
for each run that left it, and is reviewed there with that run's own. When a review fails, its new questions are
admitted in the order they arrived; a carried one is placed by its earlier review, if it had one, and by how many runs
left it; and every finding keeps its own report. A run that ends before it had a plan leaves every proposed check to
the next run.

A relation can be recorded, or fall away, after the work it concerns was done. The verification or report it bears on is
then done again, once for each such change, if it is still owed. A report the run no longer stands behind is taken out
of the report tree: that of a finding a ruling cleared, that of a finding left to other reports, once those are written
with it, and the earlier one of a verdict whose report changed between confirmed and inconclusive. Every confirmed
finding keeps its own production re-test, whichever report carries it. A report's production status is the worst of the
places whose findings it states: its own, and those it states in another verdict's stead.

### Which new checks are admitted

One rule applies to every route by which an agent adds check work — a finished check's follow-up, a
discovery lead, work added with `workflow-add-job`, and work carried over from an earlier run's
backlog. The engine refuses work this run could never perform, by the same test that
settles a plan row nobody can run:

- the check names no methodology, or one the engine does not have;
- the methodology requires an input this run cannot supply. For a methodology that requires the source
  checkout, that is a check naming no repository on a target declaring several, or naming one the
  target does not declare.

A methodology file whose header cannot be read is not judged here. That defect is reported when the
check's brief is built, as it is for a plan row, and it does not fail the result that proposed the
check.

A lead can also be refused for reasons outside this rule, such as an asset outside the engagement.
Either way, a refused lead from a result or from the backlog is kept with the reason, and the parent
check still publishes its own verdict; `workflow-add-job` answers with the refusal instead.

An operator can correct a kept lead through [the work queue](work-queue.md), from the command line or
the gateway, and it becomes real work. A correction is held to the test above, against the same values
the run's plan was built with, so one this run could still never perform is refused with the reason.
The repository is one of the fields the queue edits, so a lead refused for its repository is corrected
by naming one the target declares.

## Why the same thing is not tested twice — and not wrongly skipped

Each session is shown what the run already found on the same assets, including `safe` and
`not-tested`. If its exact question is already settled, it answers `not-tested` and names the check
that settled it.

Those are hints for the agent, not a filter the engine applies. A shared account, file or label does
not make two investigations the same question, and a missing hint does not prove nothing is there.
The engine never drops work because it looks similar — only when it is the same question.

If only part of a session's question is already settled, it investigates the rest. It lists each part another recorded
verdict already owns, naming that verdict, and its own verdict answers only for what is left. An
answer that names as owner a verdict the run has not recorded, or names itself, is refused. How the
reports then divide the write-up is in [what a report
contains](findings-and-evidence.md#what-a-report-contains).
