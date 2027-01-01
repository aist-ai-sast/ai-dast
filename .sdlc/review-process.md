# Review process

Reviewers judge one fixed change, return findings, and never modify the reviewed files.

For a checkout with repository dependencies, `.sdlc/repository-layout.md` defines
the review roots, shared rules and dependency review order. Each repository keeps
its own signature and records; a parent review never covers a child's uncommitted changes.

## Before and after the code

**Before code,** agree the design with the project owner: what is there now, what it becomes, and why it is not
a duplicate, shown on real data. Real data goes to the owner directly and stays out of the public repository.

**Before release** — before the change is deployed to a host that runs engagements — a change to the engine or to an
agent contract shows that:

- no agent job is issued again without something having changed, beyond the retries `RetryPolicy` allows;
- its tokens per agent job are compared with the previous run of the same target, or of a similar one when there is
  none, and an increase is explained to the owner;
- every phase completes on every target type;
- a changed agent contract gives an accepted answer on a live model.

**Check CI before and after the work,** and fix whatever is red, whoever broke it.

## When to call the reviewers

Ideally every finished logical patch is reviewed. A full review is expensive, so the recommended moment is the
end: code, tests and live checks are done. Drafts are not reviewed.

What is reviewed is the local diff, before it is committed and pushed to any branch.

**The final review is mandatory.** Nothing is released until every routed reviewer that did not stand down has
answered and no release blocker remains.

**No release blocker remains** when, for each of those reviewers, the verdict is `clean` or each of its findings is
fixed, or is `rejected` with an `upheld` ruling. A `blocked` verdict is always a release blocker.

After fixes, call again the reviewers that had findings and those whose subject the fixes touch, and ask whether a
release blocker remains.

## How a change reaches main

The project owner pushes to `main` directly. Every other contributor opens a pull request, and the owner approves
and merges it.

The pull request states:

- what was before, what is after, and why it is not a duplicate;
- which reviewers ran, and their answer on release blockers;
- which live checks ran, and their result.

It names no target, host or finding, by `.sdlc/repository-layout.md`'s rule on private data.

CI is green before the owner is asked to review.

## Artifacts and dispatch

Transient artifacts are git-ignored:

- `.sdlc/work/diffs/` — complete diffs and reviewer briefs;
- `.sdlc/work/raw/` — unedited reviewer replies;
- `.sdlc/work/records/<signature>.md` — the consolidated result for one working-tree signature;
- `.sdlc/decisions/` — temporary analysis behind a decision.

The complete artifact set is fixed before the first dispatch and remains unchanged until all reviewers
answer. One signature has one named artifact set; when content changes, create a new set and delete the
superseded one. The diff covers every file in the brief. A rename, new file, or rewritten file without an
ordinary hunk is included in full and identified as such.

A brief contains the fields required by its rubric, including intent, the fixed diff, relevant contracts,
and checks. Beyond the rubric's required work, the dispatcher may
add at most one independent investigation to a brief. Do not redispatch merely because time elapsed: keep the
raw reply and termination metadata, then decide from the actual response. A valid response begins with the
rubric's `verdict:` field; transport completion is not a review verdict.

## Gate and signature

The gate reads `covers_signature` and `verdict` from record front matter. A record covers only the exact
working-tree content it names. Any subsequent edit, including a formatting fix, requires a new signature and
review record. Machine-consumed state stays in front matter; prose in the body is never parsed as state.

A satisfied review is followed by a commit before unrelated work begins. Combining unrelated uncommitted
changes invalidates the earlier signature and its review record.

## Findings and scope

This section is the one statement of what a reviewer judges. Rubrics and rules point here and do not restate it.

A reviewer reports two kinds of defect, each one its rubric covers:

- **every defect in a changed unit**, whether the diff introduced it or it predates the change;
- **every defect the diff introduces or worsens outside the changed units** — a caller broken by a changed
  signature, a consumer of a renamed key, a document that now states something false — anchored at the changed
  line that causes it and naming the line it affects.

The unit that contains a changed line is:

- in code, the innermost function, method or class around it; a changed line outside any of them belongs to its
  module; a rule about a module as a whole — its responsibilities, its imports — is judged for the module;
- in a contract or document, the section under the nearest heading above it; front matter is a unit of its own;
- in a configuration or data file, the innermost mapping entry or list item around it.

A unit the diff removes is judged for what its removal breaks. Anything else is read only as context: the
dispatcher passes no unrelated area, and no list of known defects is ever an input to a review. Git and the issue
tracker keep resolved history; the repository keeps no archive of closed defects.

Every verified finding is fixed in this change. There is no known-debt suppression and no deferral. A finding
that is not fixed has exactly one of two other dispositions, and both go to `.sdlc/reviewers/adjudicator.md`:

- `rejected` — the finding is wrong: the code was misread, the rule does not apply, the defect cannot occur or
  needs a situation that practically never arises, or its anchor is outside what this section makes reportable;
- `escalated` — the finding is real and fixing it collides with a named rule, or needs a decision only the
  operator can make. The record becomes `blocked`, names the decision in `waiting_on`, and the change is not
  committed until the operator rules.

## Merging findings that share an anchor

When two or more findings that each cite a rule of `.sdlc/coding-rules.md` share a `file:line` anchor, the
dispatcher merges them into one:

- the merged finding cites the rule that comes first in that file's tie-break order; a cited rule absent from
  the order ranks after every rule in it, and among absent rules the lower CR number ranks first;
- it carries the highest severity among the findings merged into it, so a merge never lowers one;
- the other findings are kept in it as evidence, each with its reviewer and rule.

A finding that cites no rule of that file — the security, architecture, regression, deploy, invocation and
contract rubrics' own — is never merged, and is never folded into one that does.

## Fix loop

Before fixing, the author collects the findings of every reviewer, confirms that each one is real, and groups them
by root cause. The author then fixes the causes, each in its owner. A finding that proves wrong is `rejected` as "Findings and scope" says.

Every finding, whatever its severity, goes back verbatim to the original author. The scoped re-review receives the original findings and the fix diff;
for every finding it returns `addressed` or `not addressed`, and it judges the units the fix diff changes under
"Findings and scope", as the first reading judged the change.

Fix ownership depends on the roles involved:

- when author and dispatcher are different agents, the author fixes and the dispatcher does not;
- when they are the same agent, that agent fixes, and independence comes from the scoped re-review.

The fixes for all findings of one review are made together and re-reviewed once, before the commit, by the reviewers
"When to call the reviewers" names.

The retry limit is deterministic: three fix rounds with the author, followed by at most two higher-capability
takeover rounds. Five rounds is the cap. Every round records which findings were addressed, which remain, and
what the fix changed.

Every `rejected` or `escalated` disposition is sent with its written ruling to `.sdlc/reviewers/adjudicator.md`.
Open findings are not adjudicated merely to end a round early. An `overturned` ruling returns the finding to the
author; an `escalate` verdict makes the record `blocked` as `escalated` does. A finding still open at the cap
makes the record `blocked` the same way: it is never closed by a ruling, and a change with a `blocked` record is
not committed.

## Quality reviewers that stand down on a condition

`reuse`, `structure`, `test-value` and `comment` are routed like every other reviewer. Two of them stand down
when the diff gives them nothing to read, and each condition is read off the diff's added lines, not judged:

- `reuse` — always runs on a routed change, because a parallel mechanism or a hand-written library job is
  added inside an existing function as often as in a new one;
- `structure` — always runs on a routed change, because a function grows without any new definition;
- `comment` — runs when the diff adds or changes a comment or docstring, or changes any line of a unit that
  carries one;
- `test-value` — runs when the diff adds or changes a test.

A reviewer that stood down is named in the record's `## Checks run` with the condition that was not met. One
that is missing from both `reviewers_run` and that list was skipped, not stood down.

The dispatcher supplies what those rubrics name. For `structure` that is the complexity report and module
sizes, which run only on a change that touches Python; on any other routed path the field carries that reason,
and the reviewer does not block on it.

For `reuse` it is the read set and the clone report, both derived under "The reuse read set" below.

## The reuse read set

This section is the one statement of what the `reuse` reviewer reads. `.sdlc/reviewers/reuse.md` names it and
states only what a pass does with what it is given; the derivation is the dispatcher's and is never the
reviewer's judgement.

1. **Membership.** The read set is every file claimed in `.sdlc/architecture/scope.yaml` by a part whose
   reviewers include `reuse`, less the exclusions in rule 2, and nothing else. A file no such part claims is
   never in a read set: the dispatcher builds the set from claimed paths rather than by walking directories,
   and part membership is defined over `git ls-files`, so it never places untracked or unrouted material — a
   credential file at the repository root, the evidence tree, downloaded target source — in a read set or in
   the artifacts a reply lands in.
2. **Vendored and generated files are out.** A file under a `vendor/` directory, and a file a `scope.yaml`
   note says a generator in this repository writes, is not in the read set. An upstream file this project does
   not author and a file rewritten by its generator both produce findings nobody can act on — `scope.yaml`'s
   `vendored-upstream` note states that for `.sdlc/reviewers/base/**`, and the read set would otherwise admit
   it by the back door.
3. **Coverage is whole.** Every change reads the whole set. A duplicate of what a change adds sits as often in
   a part the change does not touch as in one it does, so reading only the touched parts leaves exactly the
   cross-part copy this reviewer exists to find.
4. **Slices.** The set is cut into slices of at most 409,600 bytes on disk, in sorted path order. A file is
   never split across slices, and a file larger than that is a slice of its own. A file's immediate parent
   directory is kept in one slice where its files fit within the size; where they do not, that directory's
   files are packed in sorted order across consecutive slices. The size is a property of what one pass can
   hold, not of this repository, and no slice is dropped for being awkward to cut.
5. **The first slice** carries the changed files together with every other file of the read set in their
   directories, whichever part claims it — a same-directory neighbour under a different part is exactly the
   cross-part copy rule 3 is about. It carries those directories whole even when that puts it over the slice
   size, because the alternative is cutting a changed file away from the neighbour that holds its duplicate.
   Its files are then excluded from the sorted packing in rule 4, so no file is in two slices.
6. **Every pass carries the changed files, the diff and the clone report**, beside its own slice. A pass whose
   slice holds no changed file still rules each definition the change adds against its slice, which is what
   makes whole coverage worth paying for; without them, sixteen of seventeen passes could report nothing.
7. **Identity and dispatch.** A slice's id is the lowest-sorting path it contains. Every slice is dispatched as
   its own pass, each told the other ids as `unread`. A review holding a slice that was never dispatched, or
   that returned nothing, is an incomplete review and not a `clean` one — the record names every slice id and
   the verdict that came back for it.
8. **Merging the passes.** One definition collects one ruling per pass. The merged ruling is the strongest
   evidence any pass returned — `duplicate` over `extends` over `new` — and the record carries it with the
   slice id and the `nearest` that produced it. A single pass finding an existing implementation settles the
   definition; sixteen passes not finding one does not outvote it.
9. **The clone report** is `pylint --exit-zero --disable=all --enable=duplicate-code --min-similarity-lines=4 <package>`
   over each package the diff touches, cut to the entries that name a changed file. It is navigation: it finds
   copied text, which the reading would otherwise have to catch by attention alone, and it rules nothing. It
   goes to every pass, because an entry names a file that may sit in any slice. On a change that touches no
   Python the field carries that reason, and no pass blocks on it.

The blind second reading under "Independent reading" is one further pass over the slice holding the changed
units, read without the first report. The rulings are made there; the other slices supply candidates for
`nearest`, and re-reading them yields the same inventory at seventeen times the price.

## Reader documentation

Two conditions on a change's routed parts decide whether the documentation agents run, and both are
read off the gate's own output rather than judged:

- the parts include `reader-documentation`, `reader-documentation-security` or
  `reader-documentation-autonomy` → run `docs-verifier` over the changed pages before the record is
  written, and record its verdict among the reviewers;
- the parts include `host-session`, `gateway-stack`, `triage-stack`, `deployment` or `engine-cli`, and
  the change alters something one of those pages describes → run `docs-maintainer` in update mode, and
  the pages it changes then meet the first condition.

The second is the only judgement in this, and it is the author's: a change to an internal helper alters
nothing a page describes, a change to what a gate refuses does. Getting it wrong leaves a page
asserting something that stopped being true, which is the failure this documentation is most exposed
to and the one no reviewer of the code change would catch.

## Independent reading

Reviewers use read-only tools and do not review their own rubric. Rubric changes go to the contract reviewer
and a human-readable diff review. Seeded defects and tests that inspect rubric prose are not proxies for
reviewer quality.

A `clean` verdict covering more than one file receives a blind second reading by the same reviewer without the
first report. If the readings disagree, treat the union as findings and run the normal fix loop.

## `in-review`

`verdict: in-review` is temporary state for a dispatched review that has not returned or a named dependency
that prevents dispatch. The record names exactly what it is waiting for and why.

It grants one turn of grace for one combination of signature and reviewed path set. A second stand-down for the
same combination becomes `blocked`. A content or path change creates a new combination; merely rewriting the
record does not. An `in-review` record must never be committed because it does not represent a completed review.

## Record format

```markdown
---
covers_signature: <signature>
covers:
  - <path>
reviewers_run: [<name>]
verdict: clean | findings | blocked | in-review
dispositions: [fixed | rejected | escalated]
waiting_on: <required for in-review>
---

## Findings

### <title>

- reviewer: <name>
- severity: critical | important | minor
- anchor: <file:line>
- disposition: fixed | rejected | escalated
- ruling: <required unless fixed: why the finding is wrong, the conditions that have to coincide and the evidence that they do not, or the rule collision or operator decision>
- adjudication: <required for every ruling: upheld | overturned | escalate, with reason>

## Rounds

- <round, addressed/open findings, and fix scope>

## Checks run

- <command and result>

## Reuse slices

- <slice id, and the verdict that pass returned; the section is present when `reuse` ran and absent otherwise>
```

`verdict: clean` means all required readings were clean. `findings` means findings were returned and each is
fixed, or rejected with an upheld adjudication. A record with any `escalated` finding, `escalate` verdict or
finding open at the cap is `blocked`. `blocked` names the missing fact or decision. A rationale never lowers a
severity; it belongs in the ruling and is independently adjudicated.
