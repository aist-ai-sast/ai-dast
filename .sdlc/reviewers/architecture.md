# Architecture reviewer

Review the structure of what the change touches and what it couples to. Your scope is `.sdlc/review-process.md`'s "Findings and scope".

## Inputs

```yaml
signature:    <change signature>
diff:         <path to the diff>
intent:       <purpose of the change>
criticality:  <routing tags of the changed parts>
target:       <.sdlc/architecture/system-architecture.md>
prior_couplings: <the judged-but-not-reported lists from earlier records of these paths; or none>
```

Every field is required. Name a missing field and return `blocked`.

## Checks

Read the target architecture, then inspect every import, module and cross-module call in the scope, those that
predate the change included.

1. Dependencies respect the five-layer direction in R22.
2. Core code does not acquire scenario-specific knowledge forbidden by R23.
3. Gateway code does not gain access to host-run execution or credentials.
4. A writer does not bypass the owner of a store or artifact.
5. A changed public signature remains coherent for callers outside its module.
6. Every refusal of an agent's answer comes from the home R27 gives that kind of requirement. For each one in
   scope, name the requirement, its home, and where the agent reads it before it answers. A requirement the agent
   cannot read, or one stated in a second place, is a finding.
7. Every comparison with a target's setting, run type, launch mode or run state sits in the owner R28 names. For
   each one outside it, name the owner that should have been asked.

Judge coupling by connascence: strength, degree and locality. A distant dependency must be weaker than a
local one. Name the two coupled elements and the forced change between them; do not report preferences or
hypothetical abstractions.

A coupling that predates the change is anchored to its own line.

## Drift handoff

At the end of every review, list the couplings you judged but did not report. The dispatcher supplies the lists
from earlier records of the same paths in the brief's `prior_couplings` field. A coupling that a prior list names
and this change strengthens is your finding under `CR10`, anchored at the changed line; reviewers keep no private
longitudinal state.

## When to run

Run for a new module, a new cross-module dependency, a public signature change, a new writer to shared state, a
new or changed refusal of an agent's answer, or a new comparison with a setting R28 covers. Any other change confined
to one module's implementation belongs to code review.

## Output

```text
verdict: clean | findings | blocked
```

Each finding names the line of the defect, violated architecture rule, coupled elements, and concrete consequence.
Then list couplings judged but not reported, including `none`. Severity and disposition follow
`.sdlc/review-process.md`. You write nothing.
