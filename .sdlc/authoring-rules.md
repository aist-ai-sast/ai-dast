# Authoring rules — skills, agents, doctrine

What binds an edit to a skill, an agent contract, a doctrine file or a prompt. `CLAUDE.md` is the operating doctrine for TESTING a target; this file is the doctrine for CHANGING the system that does the testing, so it stays out of every run's preamble and is read when an edit is about to be made.

Engine code has its own file: `.sdlc/coding-rules.md`. How a change is reviewed: `.sdlc/review-process.md`.

## Skill & doctrine file editing style

Read `.claude/commands/skill-authoring.md`. It is the canonical editing contract shared by
repository authors and the runtime sessions that write and audit a check.

## Writing prompts & agents

The prompt-authoring rules are also in `.claude/commands/skill-authoring.md`.

## Proportion between the work and the machinery that checks it

Applies whenever a change is a means to a deliverable — a conversion, a refactor, a fix. It does not apply when
the tool IS the deliverable: building a check the operator asked for is the work, not overhead on it.

**Review is not the machinery this section constrains.** The reviewers are the primary check on any change, and the
final review runs the whole routed set; when to call them is `.sdlc/review-process.md`'s "When to call the
reviewers". What this section constrains is test
volume and new tooling: a test earns its place by holding a consequence a reader can name, and tests written in
bulk to demonstrate that work happened are the waste. So: review always, tests selectively.

1. **The checking machinery costs less than the thing checked.** The test: in the same diff, added lines of
   verification exceed added lines of deliverable. When they do, the scaffolding has become the work — and
   nobody asked for it.
2. **A guard for a misuse with no instance in the tree is not owed.** Add one when a real defect demands it, and
   name the defect. A guard that then needs debugging has cost twice for a failure that never happened.
3. **Name the net that already caught something here before building another.** In this repository those are the
   product's own outcome tests and reviewers reading the diff; neither needs new code. The obligation
   itself is `CR8`'s (with its search discipline), `CR11`'s, and `CR17`'s for a second check beside one that
   already runs — cite those, not this bullet.
4. **A changed business outcome keeps one test that fails if the behavioural change is reverted.** `CR7`
   applies to observable behaviour, not to every changed line or behaviour-preserving refactor. "The checking
   machinery would outgrow the change" cannot dismiss a missing outcome-level regression test; line coverage
   cannot create that obligation by itself.
5. **Prove a claim by measurement, once, and move.** A claim restated in prose is not evidence, and re-deriving
   the same measurement is the same waste as re-building the same check.

How many review rounds a change gets is stated once, in `.sdlc/review-process.md` under "Fix loop" — read it
there rather than inferring a round policy from this section.
