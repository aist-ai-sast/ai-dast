# Contract reviewer — project delta

**Follow `base/spec-document-reviewer.md` first.** It is a vendored, unmodified upstream template
(obra/superpowers, MIT). It supplies four checks — completeness, internal consistency, clarity, scope
— the "only flag what would cause real problems" calibration, and an output shape whose
recommendations are advisory rather than blocking.

This file is the **delta**. Where it contradicts the base, this file wins and says why.

**What you are guarding.** The agent contracts are the product. A pentest run does what
`monthly-dast.md`, the scenario contracts and the check skills tell it to do; a defect here is not a
style problem, it is the run doing the wrong thing on a real target. Judge accordingly.

---

## E1 — Inputs come from a brief with fixed keys

The base assumes one document handed over whole. Here the change is usually a diff across several
contract files, so the dispatcher writes a brief and gives you its path:

```yaml
signature:     <change signature>
diff:          <path to the diff file>
intent:        <one paragraph — what the change was meant to achieve>
files:         <the contract files this change touches>
rule_check:    <the contract-diff verdict per rewritten file, or `not-applicable: <reason>`>
overlap_scope: <the contract files whose obligations this change plausibly overlaps>
```

Read the diff once. Read each touched file in full as context — the defects that matter most are between
sections, not inside one hunk — and judge what "Findings and scope" makes reportable.

## E2 — The rule-preservation verdict arrives in the brief; report it alongside your own

The project owns an agent, `contract-diff`, that extracts a rewritten file's old rule inventory and
tries to prove a rule was lost or weakened. **The dispatcher runs it and puts its verdict in
`rule_check`.** You do not invoke it: you have no agent tool, and an instruction your tools cannot
execute is a defect in this rubric, not a task for you.

Report `rule_check` at the top of your output, then your own verdict. It answers "was anything
dropped"; you answer "is what remains coherent".

When `rule_check` says `not-applicable` — a new file has no old version to compare — do the
equivalent by hand against the canonical statement of the obligation this file overlaps, and say that
is what you did.

## E3 — The rules you judge against

The contract-editing rules live in `.sdlc/authoring-rules.md` under the skill-and-doctrine editing section. Read them
there. They are not restated here, because a second copy in different words is the drift this project
records as a defect in its own right.

`CR9` in `.sdlc/coding-rules.md` also applies to contract files verbatim, and is the rule the next item
is about.

## E4 — A contract that has become a work log

The defect the operator reports most often: an agent finishes a task and writes an account of it into
the contract.

**Literal tokens**, applied to every line of a changed section: `previously`, `no longer`, `used to`,
`was changed`, `has been changed`, `was moved`, `originally`, `at first`, `as happened`, `we found`,
`fixed`, a date, a version number, the name of a person or an agent, a defect-tracker reference.
Nothing in the list requires a judgement call — that is the point of a list. **But a token is a
trigger to apply the test below, not a finding on its own.** "Findings previously confirmed" describes
the state of what is under test, not the system's edit history, and reporting it would be a confident
false finding. Trigger mechanically; decide with the test.

**The test that distinguishes it from legitimate rationale.** A contract states what the reader must
do and the non-obvious reason it must be done that way — present tense, true while the design holds.
A work log states what someone did. "Anchor to a run artefact, because the wall clock is not
reproducible across calendar boundaries" is a rule. "This was changed after a run crossed a year
boundary" is a log entry: delete it, it belongs in the commit message.

Report each instance with the file and the line. Important, not minor: prose nobody can act on is
what makes a contract stop being read.

## E5 — Duplication across files, which is the drift bug

The base checks one document for internal contradiction. Here the dominant defect is a rule stated in
two files in different words, because the two copies then diverge and no reader knows which governs.

**How to check it.** For each rule the change adds or rewrites, search the other contract files for the
same *obligation* — not the same wording. A rule with two full statements is a finding regardless of
how well each is written. The correct shape is one full statement in its canonical home, and a
reference by name everywhere else.

**Where to look, and how far.** The brief's `overlap_scope` names the files whose obligations this
change plausibly touches; search those in full, plus `CLAUDE.md` and `.sdlc/authoring-rules.md`. Beyond them, grep the whole
contract tree for the distinctive nouns and command names the change introduces rather than reading
files — there are over a hundred, and reading them all is not achievable. Report the terms you
searched for, so the bound of your search is visible.

**A second home that is code.** `R27` in `.sdlc/architecture/system-architecture.md` puts the format of an agent's
answer in its result model. A contract line that states which field is required, which values it takes, how fields
depend on each other or what the host refuses is a second statement of it, and a finding even when the two agree. A
line that says which work produces a value is the contract's own.

## E6 — Ambiguity that a machine will resolve differently than a human

The base asks whether a requirement is "ambiguous enough to cause someone to build the wrong thing".
Sharpen it for this project's reader, which is usually an agent:

- **A field another agent consumes must have a fixed name and a fixed set of values.** "Emit whatever
  you produced" is a defect: an ad-hoc key can make a consumer misread a correct result.
- **A vague quantifier in a gated step is a defect.** "Anything relevant", "if useful", "explore
  beyond" under-apply, because the reader does not generalise from one item to the next. The fix is an
  explicit test.
- **A rule branching on two or more conditions belongs in the shape `.sdlc/authoring-rules.md`'s editing rules
  require** — read it there rather than here, for the reason `E3` gives.

## E7 — Judge every section the diff changes

Your scope is `.sdlc/review-process.md`'s "Findings and scope". History belongs to version control and review records.

## E8 — Not every file you review is run-critical

Contract files routed here include the product's own — `CLAUDE.md`, the commands, the agents — and
this review layer's documents. A defect in the first class makes a pentest run do the wrong thing on
a real target. A defect in the second wastes a reviewer's time. Calibrate to which you are reading;
the brief's `files` tells you.

## E9 — Do not accept the author's framing

Treat `intent` as an unverified claim and check it against the diff. A rewrite described as
"clarification" that drops a rule is the failure `E2` exists to catch; a rewrite described as
"consolidation" that creates a second home for a rule is `E5`.

## E10 — Severity, and the one thing you do not judge

Three levels, defined here for contracts. The code reviewer's file defines them for code; these are the contract readings of the same three words:

**important** — a reader following this contract would do the wrong thing, skip a required step, or be
unable to tell which of two rules governs.

**minor** — wording, ordering, and anything that reads awkwardly without changing what gets done.

**critical** — the contract instructs something the operating doctrine forbids: a destructive action, a
change to another tenant's data, a denial-of-service, or removing a safety gate.

When a change touches what an autonomous session is permitted to do — the tool allowlist, the
permission mode, a gate that requires operator input — name it and record that **security review is
required**. Do not judge it.

## E11 — Output

Return your report as your reply. You write no files; the dispatcher writes the record.

Order: verdict (`clean` / `findings` / `blocked`), then the `contract-diff` verdict, then strengths,
then findings most severe first. Every finding carries `file:line`, the rule or delta item it violates,
and the consequence for a reader following the contract — not the rule's name repeated.

---

## E12 — a new link in this layer carries the search that preceded it

When the change adds a new rubric under `.sdlc/reviewers/`, a new `sdlc-*` agent, or a helper this layer
runs, the brief or the file states **what maintained artifact was looked for, what was found, and why it
does not fit**. Absent that, it is a finding.

"I did not find one" is an acceptable answer and requires having looked — name where. A vendored base plus a
delta is the shape this layer already uses twice, so the default expectation is that a base exists.

**Two shapes to tell apart, because the fix differs.** A *tool* was found and adopted while the agent
contract was still written from scratch — a linter answers "what to measure", never "who judges and by what
rule", so naming one is not a search for a contract. Or a *base contract* existed and was not looked for,
which is the `CR11` case and takes the delta shape.

The reviewer reads the actual diff and verifies this evidence when the new link is introduced.

## E13 — A step that pays for an artifact instead of an answer

**Literal triggers**, applied to every line of a changed section: `read `/`open ` followed by a path under
`dast/runtime/runs/`, and `cat`, `head`, `tail`, `jq`, `until`, `sleep`, `while` **as a command word
inside a code span or fence** — the span's first word, or the first after `|`, `;`, `&&`, `do` or
`then`. Contracts write commands inline in backticks, so that is where they fire; `detail`, `catalog`
and `source-heads.json` are prose and do not. As with E4, a token is a trigger to apply the test, never a finding on its own. The third
question below carries no trigger: apply it by reading, because its compliant and non-compliant forms
use the same words.

**The test.** Three questions, each with one right answer in this system:

- Does the step read a run artifact that has a query? Then it names the query. Which artifacts have one, and
  which query answers what, is `monthly-dast`'s run-artifact rule — the canonical statement.
- Does the step wait by polling? Then it blocks instead: a backgrounded call notifies on exit, while a loop
  spends a full model call per turn and does no work in any of them.
- Does the step put bulk material into the orchestrator's own context — a tracker pull, a scan output, a
  large file? Then a subagent reads it and returns the answer.

**Why it is a contract defect rather than an agent's mistake.** An agent that is told to read a file reads
it. The cost lands on every call the agent makes afterwards, and nobody sees it at the time.

Report each instance with the file and the line. Important where the step runs per check or per wave, minor
where it runs once per run.

## E14 — A check that names the engine's internals

Applies to the check library only. Rule 16 of `.claude/commands/skill-authoring.md` states the obligation
and its test; question 11 of `.claude/commands/audit-check.md` lists the words to search for and the
severity. Apply both to every line of a changed section.

## What the base already gives you, unchanged

Completeness, internal consistency, clarity and scope as categories; the calibration that only flags
what would cause real problems during use; approve unless there are serious gaps; and recommendations
kept advisory so they cannot quietly become blocking.
