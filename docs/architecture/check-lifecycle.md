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

Three different failures, deliberately handled differently:

| What happened | What the engine does |
|---|---|
| The answer was refused for its own fault — it named a place that was not booked | The session is first [asked to correct it](system-overview.md#a-rejected-answer-earns-a-correction-turn-not-a-new-attempt) rather than replaced. If that does not repair it, asking again gives the same answer, so it stops after 3 tries |
| The answer was refused because the place moved underneath it | Nothing the session could have done differently, so it does not count toward those 3 |
| The session died with no answer at all | Retries with growing waits — 30s, 60s, 120s — up to 8 attempts |
| The answer was fine, but writing it down failed | The answer was already stored, so only the write repeats; no second session is paid for |

## A session can raise a new question

When a check proves a separate question worth asking, the session hands it back rather than chasing
it itself:

```json
{"objective": "Does MFA survive a password change?", "skill": "auth",
 "scope": ["https://qa.example"], "inputs": ["AUTH-7", "account:admin@qa"]}
```

The new work's id is a digest of the question *and of the check that raised it*, so one check
raising the same lead twice makes one piece of work — two checks arriving at the same lead each keep
their own. A
lead the engine cannot accept — a skill it does not know, an asset outside the engagement — is kept
with the reason, and the parent check still publishes its own verdict. An operator can correct the
refused lead through [the work queue](work-queue.md), and it becomes real work.

## Why the same thing is not tested twice — and not wrongly skipped

Each session is shown what the run already found on the same assets, including `safe` and
`not-tested`. If its exact question is already settled, it answers `not-tested` and names the check
that settled it.

Those are hints for the agent, not a filter the engine applies. A shared account, file or label does
not make two investigations the same question, and a missing hint does not prove nothing is there.
The engine never drops work because it looks similar — only when it is the same question.
