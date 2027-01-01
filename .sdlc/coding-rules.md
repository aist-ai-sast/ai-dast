# Coding rules

Rules for judging one change to code. Each states a **test to apply to a diff**, not a principle.

**Two audiences, marked per rule.** Most rules are read at *review* time, against a diff. A few carry
a **tripwire** — a check applied at *write* time, on the text being produced.

A tripwire fires on literal tokens and the firing carries no judgement, because a trigger with a
judgement inside it is not a trigger. What the firing obliges is applying the rule's test — not
reporting a finding. A token can appear in a sentence that is perfectly correct.

**How much verification a change owes** is `.sdlc/authoring-rules.md`'s, under the proportion section;
`CR7` is untouched by it.

**Severity is defined once**, in `.sdlc/reviewers/code.md`. Rules here do not restate it; each says
only whether it is normally important or normally minor, and why.

**Where a rule has a name in the literature, the name is given.** A named smell activates far more
precise knowledge than a paraphrase, and it means the same thing to any reviewer, human or machine.

**Scope is not stated here.** Every test below is applied to what `.sdlc/review-process.md`'s "Findings and
scope" makes reportable: the changed units, defects that predate the change included, and defects the diff causes
outside them. Where a test says "the change" or "this diff", it means that scope.

**Counts are not written here.** A number embedded in prose goes stale and, by `CR9`'s own logic,
becomes the defect it warns about. Where a rule references the state of this codebase, it gives the
command that measures it.

## Which reviewer owns which rule

Each rule has exactly one owning reviewer, and a reviewer cites only the rules it owns. A defect under a rule
another reviewer owns is left to that reviewer, so one defect produces one finding.

- `code` (`.sdlc/reviewers/code.md`) — CR1, CR3, CR4, CR7, CR10, CR12, CR13, CR14, CR15, CR16,
  CR20, CR21, CR22.
- `reuse` (`.sdlc/reviewers/reuse.md`) — CR8, CR11, CR17.
- `structure` (`.sdlc/reviewers/structure.md`) — CR2, CR5, CR18, CR19, CR23.
- `test-value` (`.sdlc/reviewers/test-value.md`) — CR6.
- `comment` (`.sdlc/reviewers/comment.md`) — CR9.

The list covers reviewers of code. On a contract file `CR9` is also the contract reviewer's, by
`.sdlc/reviewers/contract.md`'s `E3`.

When the owner is not routed for the changed path, or stood down under `.sdlc/review-process.md`, the
reviewer that sees the defect reports it under the owner's rule and says which of the two applied. An
unrouted owner is a `scope.yaml` gap, not a reason to stay silent.

Findings that share an anchor are merged by the dispatcher, under
`.sdlc/review-process.md`'s "Merging findings that share an anchor".

## Which rule to cite when several could apply

Cite exactly one, by this order — first match wins. This exists so two reviewers reach the same
citation and a score can be counted.

1. The code does not do what it says, or cannot run → **CR15**.
2. The value crosses a component boundary and is not in a structured field → **CR14**.
3. Meaning is read out of text by a regular expression or string slicing, **or a bulk rename/renumber was
   applied by substitution** → **CR1**.
4. Something maintained already does this → **CR11**.
5. The code runs a second mechanism beside one this codebase already runs → **CR17**.
6. Something in *this* codebase already does this, or holds this data → **CR8**.
7. The code keeps an old format or an old path alive → **CR21**.
8. The change handles the one case that failed and leaves its cause → **CR20**.
9. The behaviour is spread across units, or one unit changes for unrelated reasons → **CR2**.
10. One unit is too large to read in a pass → **CR5**.
11. A structured value travels as a raw dict → **CR18**.
12. A fact is derived from a position, a name's spelling or a list kept beside its model → **CR23**.
13. A closed set of values travels as bare strings → **CR19**.
14. A new number bounds time, steps, attempts or size → **CR22**.
15. A literal encodes a policy, threshold, environment, host, account, path or limit → **CR4**.
16. A comment states something the code beside it does not do → **CR9**.
17. A handler prints the artifact where the caller asked about one thing → **CR16**.

`CR15` is about code that misbehaves against its own name or contract. Correct code under a comment that
misdescribes it is `CR9`; the code is not the defect.

`CR15` goes first because a defect that stops the code working is the finding; that the same code
also reads YAML by pattern-matching is secondary to it not running at all.

`CR1` is not a special case of `CR11`; the two answer different questions. A regex over YAML is
`CR1` even though a parser library exists.

---

## CR15 — The code does not do what it says, or cannot run
*review time · important, and critical when it cannot complete or inverts a signal*

**Test.** Trace the change's own execution against the artifacts and interfaces it names. For every
name it depends on, confirm the name exists and holds what the code assumes:

- an attribute or key it reads — does any writer produce it, under that spelling?
- a file it opens — does anything write that path?
- a function it calls — does the signature match, and can the return be what it assumes?
- a collection it operates on — is it the collection it means, or one that merely resembles it?
- a comparison against a literal — does the value it compares to ever take that form?

**Instead.** Name the writer, the producer, the caller. If nothing produces the name, that is the
finding, not a style question.

**Why this is a rule at all.** Every other rule here describes a *shape* that is a defect. This one
covers code that is simply wrong. Without it, a reviewer finding a crash has nowhere to put it and
can file it under a rule that does not describe the defect.

**Severity.** Important as a floor. Critical when the code cannot complete its stated purpose, or
when it inverts an operator-facing signal — reporting "no findings" where the truth is "could not
read the findings" is worse than failing.

**Overrule.** "It is obviously a typo." A name that no writer produces is not a typo, it is a
dependency on something that does not exist, and it survives review precisely because it looks
trivial.

## CR1 — Reading meaning out of text with a pattern
*review time and write time · normally important*

**Write-time trigger: a bulk rename or renumber.** A cascading substitution leaves nothing in the
diff — the throwaway script is not committed, and what a reviewer receives is renumbered prose in
which every citation looks deliberate. So the author is the only party who can apply the edit clause
below; the reviewer's half is the meaning-preserving assertion over the result.

**Test.** Does the input have a defined format — YAML, JSON, TOML, front matter, HTML, XML, a URL, a
path, a version string, the output of a tool that also offers structured output? If a regular
expression, string slicing or `split` is reading it, that is the finding. Does the change add or extend a regular
expression over any other text? That is the finding too, unless it is justified as below.

**A regular expression is undesirable anywhere, and is always a source of regressions.** Take the value from
its owner: a typed field, the format's parser, a library type, an enum, an exact key. This holds for free
text, commands, hosts, format checks and markdown alike. A new or extended pattern is justified only when
the change's `intent` names the structured source that was looked for and why none exists.

**Patterns already in the code are debt.** Replace them when you change the unit that holds them, and never
copy or share one as an example. `git grep -nE '^import re$' -- '*.py'` lists the modules that hold them.

**Instead.** The value's owner, or the format's own parser.

**Why.** Both failure modes are silent. Over a structured format the pattern breaks on any valid form
it did not anticipate, and the breakage looks like no matches rather than an error. Over prose it
matches text that merely *mentions* what it seeks, so the check reads as working and does nothing.

**The same rule covers a pattern used to EDIT rather than to read**, which is the harder case to see
because there is no parser to reach for. Renumbering a token across a corpus with a substitution
cascades: a replacement produces text that a later pass matches again, so `IN6→IN7` becomes `IN10`
and nothing errors. Instead, derive the mapping from structure — positions, headings, an explicit
old→new table — and apply each substitution exactly once through a single pass keyed on that map.

**Assert meaning, not existence.** "Every citation resolves to something that exists" passes on the
cascade: a shifted citation names a real section, just the wrong one. Check each citation against the
map you built — a citation of a renumbered item must appear in the new column — or key citations on
heading text so the number is not load-bearing.

**And where a tool already computes the answer, ask the tool.** A patch's paths are what `git apply
--numstat` reports, not what a `+++` line looks like; a commit is what `git cat-file` resolves, not
what matches `[0-9a-f]{7,40}` — which admits `deadbeef` and rejects a valid uppercase hash. If the
data is ambiguous for the tool too, change the data rather than adding a pattern to guess it; `CR14`
states the shape that change takes.

**Overrule.** "It is only a small pattern." "The format is simple here." "It is a one-off edit, not
production code." The pattern is small until the input takes an unexpected form; the format is simple
until someone adds a comment; a one-off edit lands in the repository exactly like any other.

## CR2 — Behaviour spread across units, or one unit changing for unrelated reasons
*review time · normally important*

**Test.** Would the next change of this kind have to edit several modules (**Shotgun Surgery**)? Does
this module change for two unrelated reasons (**Divergent Change**)? Does the code work
mostly on another object's data rather than its own (**Feature Envy**)? Fowler's catalogue; SRP and
GRASP's High Cohesion underneath.

**When `CR5` also applies**, cite `CR2` and use the size as evidence. The structural problem is the
finding; the size is a symptom of it.

**Instead.** Move the behaviour to the data it works on, or split the unit along the two reasons.

**Overrule.** "It is only a few lines in each place." The number of places is the defect.

## CR3 — Reaching past an interface
*review time · normally important*

**Test.** Does the code read or write another object's private members, or chain through more than one dot
to reach data (**Inappropriate Intimacy**, **Message Chains**, Law of Demeter)?

**Overrule.** "The surrounding code already does it." Then the surrounding code in the unit is fixed too.

## CR4 — Values hardcoded where they will need to differ
*review time · important if it would differ per organisation, environment or target; minor for a
genuine constant of the algorithm*

**Test.** A literal encoding a policy, a threshold, an environment, a host, an account, a path or a
limit (**Magic Number / Magic String**, **Primitive Obsession**).

**Instead.** Organisation-specific facts in the organisation config; per-target facts in that
target's spec; algorithmic constants named in place.

**Overrule.** "It is the same everywhere today." The test is whether it would change for another
organisation or environment, not whether it has yet.

## CR5 — A unit too large to read in one pass
*review time · normally important*

**Test.** **Long Method** / **Large Class**: branch count, statement count, cyclomatic complexity, of the
unit as it stands after the change. If the behaviour is also spread, cite `CR2` instead.

**Measure with.** `ruff check --select C90,PLR0911,PLR0912,PLR0913,PLR0915 <paths>`

## CR6 — A test that would pass regardless of behaviour
*review time · normally important*

**Test.** Does each new or changed test perform a real action on the system under test and assert on
its observable result? A test that reads a source file and asserts a string appears in it checks that
a word exists, not that behaviour holds. Test the port, not the internals — Beck's and Cooper's
formulation.

**No exception by test label.** A test marked `contract` still has to exercise a product operation and assert
its consequence. Reading source, prose, or a directory and asserting strings or file presence is the same
non-behavioural shape here as it is in a unit test. Architecture constraints are reviewed against changed
imports; they are not product tests.

**Three test shapes are not written at all**, whatever they assert:

- a test that reads a contract, skill, doc or config file and asserts on its text, keys or structure —
  it pins the file's current wording, fails on every legitimate edit, and passes while the behaviour
  the file drives is wrong;
- a test whose subject is the test suite's own machinery — its helpers, fixtures, factories, fakes or
  conftest — because it protects the harness, including a wrong one, rather than the product;
- a test that loads data recorded from a real run — the data is whatever the product produced that
  day, so the test pins that output, right or wrong, and carries target data into the suite. Inputs
  are built by the product's own constructors or factories from values the test states.

A config file's effect is tested by loading it through the product's loader and asserting what the
product then does, not by asserting what the file says.

## CR7 — No test or check would fail if this change were reverted
*review time · important for behaviour; minor for refactoring where existing tests already pin it*

**Test.** Name the business outcome this change introduces or alters, then name the test that performs its
operation and asserts the consumer-visible result. If no such evidence exists, that is the finding. A changed
line, branch or private implementation detail creates no test obligation without a changed observable outcome.
Distinct from `CR6`: that rule is about a test's shape, this one about protection of changed behaviour.

**Instead.** One outcome-level test that fails when the behavioural change is reverted. A behaviour-preserving
refactor relies on retained evidence and does not owe a new test merely because code moved.

**Overrule.** "It is covered indirectly." Then name the indirect test and say which assertion would
fail.

**Every case the check claims, not one representative.** Where a check's name or docstring claims a set —
every table, every pin, every read shape — reverting *one* member is not the check. A check of this shape reads
as protection whichever member is reverted, which is why it survives review. The discipline is
`.sdlc/reviewers/base/verification-before-completion.md`'s red-green cycle applied per claimed member.

**A reintroduction case asserts that its own edit landed, before it asserts anything about the check.** A case
that silently fails to modify anything reports a pass, and a pass is indistinguishable from the check working —
so the case reads as red-green evidence while having measured nothing. The cheap form is an anchor assertion:
require the text being replaced to occur exactly once, and fail the case if it does not.

**The obligation follows the property, not the medium, and it is one case per claimed outcome.** A CI step
added to close a finding earns a case for every outcome its own branches claim — including the outcome it
exists to certify, which is the one an author testing "does it catch the bad state?" skips. A check whose
subject is text belongs in CI rather than in a test (`CR6`), and it arrives there with those cases. One
negative case is not the bar: every claimed branch needs its own outcome check.

## CR8 — Reimplementing something this codebase already has
*review time · normally important*

**Test.** Does the code contain a function, class, structure, field, constant or block of lines whose job
already exists elsewhere in this codebase (**Duplicated Code**, including its semantic form)? Identical text is the rare case. The
usual case does the same job under a different name and shape:

- a function that computes what an existing one computes — same inputs, same answer — however it is
  written;
- a structure (dataclass, model, TypedDict, dict schema) that carries the same facts as an existing one,
  or a subset of them;
- a field that stores a fact another field of the same entity, or of an entity it references, already
  stores — two places to write one truth;
- a helper whose equivalent is defined in several other modules already, which the change makes one more.

**Required first step.** For each definition or block, write one sentence saying what it does without
using its name. Then search for the existing implementation by **at least three different plausible
names and by its behaviour** — the calls it makes, the keys it reads, the literals it compares
against — and report what you searched for. A duplication finding without that search is a false
finding, and a reviewer that produces them stops being trusted.

The searches are the floor, for anyone citing this rule while reading only the change. The `reuse` reviewer
performs this step by the reading `.sdlc/reviewers/reuse.md` defines, and reports against that reading's
inventory rather than against a search log.

**Instead.** Call, extend or reuse the existing thing. Where several copies already exist, the change
uses one of them and replaces the others with it in this change — it does not add one more. If the existing thing is close
but not right, extend it, or say specifically why it cannot be extended.

**Overrule.** "Mine is slightly different." Name the difference and whether any caller depends on it;
a difference no caller needs is a parameter, not a reason for a second copy.

## CR17 — A second mechanism beside one this codebase already runs
*review time · normally important*

**Test.** Does the code run its own way of doing something the codebase already has an established
path for — its own store or cache beside the one that owns the data, its own registry beside the
existing one, its own retry, locking, config loading, path resolution, serialization or CLI dispatch?
The owner is established **from the code**: the module that writes this data, the function every other
caller goes through, the base class the siblings extend. Documentation is not evidence of an owner,
in either direction.

**Required first step.** Name the existing mechanism with its `file:line` and show at least two callers
that already go through it. Without them the finding is an impression.

**Instead.** Go through the existing mechanism, or extend it. If it cannot serve the new case, the change
says specifically why, and changes the mechanism rather than growing a parallel one.

**Why distinct from `CR8`.** `CR8` is a duplicated job; this is a duplicated route. A parallel route
splits every future fix in two, and the copy that is not fixed keeps working just well enough to hide.

## CR18 — A structured value carried as a raw dict
*review time · normally important*

**Test.** Is a dict with known keys created, passed through more than one function, stored, or read by
key in a place other than where it was built? Then it is a structure, and it belongs in a `dataclass`
or a pydantic model — the latter where it is validated at a boundary. The signs are `.get("key")`
spread over several functions, `dict[str, Any]` in a signature, and a docstring that lists the keys.

**Not this rule.** A one-shot JSON read or write at the edge — parsing a request body, building the final
serialized envelope — where the dict lives in one function. A value that crosses a component boundary
without a structured field at all is `CR14`.

**Instead.** Declare the type once and construct it where the data enters. A typo is then an
`AttributeError` or a validation error at construction, not a silent `None` three calls later.

## CR19 — A closed set of values carried as bare strings
*review time · normally important*

**Test.** Is a string literal used as one member of a closed set — compared with `==` or `in`, used as
a dispatch key, stored as a status, kind or mode, or passed as a `choices` value? If the same literal
appears in more than one place, or the set has more than one member, that is the finding
(**Primitive Obsession**).

**Instead.** An `Enum` or `StrEnum` defined once, used at every comparison, with the string form kept only
at the serialization edge. `typing.Literal` is acceptable when the set is local to one signature.

**Overrule.** "It is only two values." Two values compared in three places are three places to misspell
one of them, and nothing fails when they are.

## CR9 — A comment that narrates history instead of stating the contract
*review time and write time · normally important*

**Test.** Does the comment say what the entity does, guarantees and requires — plus the non-obvious
reason it must be that way — or does it narrate what happened to it?

**Test, at the same time: is it true?** Read every claim in the comment against the code it sits on — the
parameters, return, raised errors, side effects and callers it names. A comment that states a contract the
code does not keep is worse than none, because a reader trusts it instead of reading the code. A changed
function whose unchanged comment no longer holds is a finding of this change.

**The boundary.** A rationale in the present tense stays true while the design does. A narrative
about the past is stale at the next change. "Blocking is safer than passing, because a silent failure
is invisible" — keep. "The earlier version passed, which contradicted the rule, so it blocks
instead" — remove; that belongs in the commit message and the change log.

**Tripwire, write time.** These tokens are a trigger to apply the boundary test above, not a verdict
on their own — a sentence can legitimately contain one while describing the present. If the text you
are writing contains any of them, stop and apply the test: `earlier`, `previously`, `used to`, `no longer`, `was changed`, `has been changed`,
`originally`, `at first`, `turned out`, a date, a version number, or the name of a person or agent.

**On length.** A comment or docstring states the contract in one or a few sentences. One longer than
the code it describes, or one that walks through the implementation step by step, fails this. Put longer
rationale in the architecture documentation and let version control retain the work history.
Dates, anomaly ids, migration narratives and agent work reports do not belong in code comments.

**Scope.** Identical for code comments and for skill and prompt files. In a contract file the same
defect appears as a work report: past tense, a date, "fixed", an incident retold.

## CR10 — A local fix that worsens coupling or breaks another caller
*review time · normally important*

**Test.** What else consumes what this change touched, and does the change hold for those callers?
Judge the coupling introduced by **connascence** — its strength (by name, type, meaning, position,
algorithm, execution, timing, value, identity, in rising order), how many places share it, and how
far apart they are. A change should reduce strength or bring the coupled places closer together, not
the reverse.

**Overrule.** "It fixes the reported problem." That is the minimum, not the standard. "It can be
generalised later." Name what would have to change, and whether anything would then depend on the
narrow form.

## CR11 — Hand-written where a maintained solution exists
*review time · normally important*

**Test.** Is there a maintained library, or a facility of the standard library, that already does
what this code does? That is the whole test. NIST SSDF practice PW.4: *reuse existing, well-secured
software when feasible instead of duplicating functionality.*

**Where to look, not what to limit the rule to.** Parsing, matching, scheduling, retry and backoff,
diffing, templating, date and timezone arithmetic, cryptography, protocol clients, sorting and
searching, path manipulation, configuration merging, concurrency primitives. This list is a prompt
for where such code usually hides. **A reimplementation outside every category on it is still a
finding** — the test is the question above, not membership of the list.

**Instead.** The library. If it is genuinely unsuitable, the review says why, specifically.

**Overrule.** "A dependency is a cost." So is a subtly wrong reimplementation, and it is paid
silently and forever.

## CR12 — A failure path that produces no signal
*review time · normally important*

**Test.** Does the change swallow an exception, catch broadly without handling, continue past an
error, or return a success-shaped value on failure? An error path is a defect when its outcome is
indistinguishable from success.

**Instead.** Handle it, or re-raise. Where a component must keep running, it records the failure
somewhere a person or a check will see.

**Measure existing instances with.** `ruff check --select BLE,S110,S112 <paths>`

**Why important rather than minor.** A loud failure is a bug; a silent one is a false sense of
coverage, and nobody goes looking for it. This project's own doctrine agrees: the audit rejects a
verdict the command log does not support, because silence is not an answer.

## CR13 — The change touches a sensitive seam, so it is not yours to judge
*review time · routing rule, not a security rule*

**Test.** Does the change touch any of these?

- a path that captures command output, or the credential scrubber itself
- redaction, or any field added to an export
- the autonomous session's tool allowlist, or how the launch command is built
- the external gateway's request chain, its allowlists, or its rate limiting
- what is written into a report, a log, an HTTP response, or the durable backup
- the exclusion list for the durable backup

**What to do.** Name the seam, state which lines touch it, and record that security review is
required. **Do not assess exploitability, do not assign a CWE, do not cite a verification standard**
— that is the security reviewer's rubric and its calibration, and a code reviewer improvising it
produces confident nonsense in both directions.

**Why this is here at all.** Recognising that a diff reaches a sensitive seam is mechanical and
belongs with whoever reads the diff first. Judging what it means is not.

## CR14 — A machine-consumed value that is not in a structured field
*review time · normally important*

**Test.** Is a value produced by one component and read by another? Then it has a fixed key in a
structured field — front matter, a typed key, a column — not a sentence that must be pattern-matched.

**Why.** If a consumer cannot find a dependency host under its declared key, it can report a
successfully prepared dependency as untested. Structured fields keep that result unambiguous.

**Instead.** Declare the consumed keys. Free-form goes in a clearly marked extra field, never in the
consumed keys.

## CR16 — Output or a read whose size is set by the artifact, not by the question
*review time · normally important*

**Test.** Does a handler print more than the answer to the question that was asked — serializing a whole
artifact, or every row of one, where the caller named one thing? The same defect in a contract's prose is
`E13`'s, in `.sdlc/reviewers/contract.md`; this rule is the engine side of it.

**Why.** The reader is an agent, and everything that enters its context is re-read by every later call it
makes — so output is not paid once, it is paid times the number of turns that follow. What it costs a run is
measured rather than asserted: `dast audit <run_id>` prints the run's economy line, whose `hand-reads` counts
the passes agents wrote over the run's own artifacts that a query already answers for.

**Instead.** Print the answer plus the handle to the detail — `dast recorded` prints a row's status, asset
and a `ref`, and `dast verdict --ref` returns that row whole. Where an agent has a question this engine
answers with no query, the missing query is the defect: add it, rather than leaving the caller to parse the
artifact. A question an agent asks
about the run's own artifacts is closed and countable; a question about the target is not, and nothing here
narrows what may be asked of a target.

**Not this rule.** Output an operator reads at a terminal, and a report rendered for a human. The subject is
what an agent's context pays for.

## CR20 — A fix for the one case that failed
*review time · normally important*

**Test.** Does the change handle the one input, target, phase or backend that failed, while the cause stays?

**Instead.** Name the cause and its owner. Read the history of the mechanism to learn which defect it was added
for, so the fix does not bring that defect back. Then fix the cause where it is owned.

- *Bad:* `if phase == SKILL_AUDIT_PHASE` inside the loop that drives every phase.
- *Good:* a policy the phase declares and the loop asks for.

**Overrule.** "It fixes the reported problem." So does the next branch, for the next case.

## CR21 — An old format or an old path kept alive
*review time · normally important*

**Test.** Does the code read a format nothing writes any more, accept an old name beside the new one, or keep a
branch for records made before the change?

**Instead.** Migrate the stored data once and delete the old branch. One or two old records are corrected by
hand, with no conversion code and no test for it. An external API changes together with its consumer.

**Overrule.** "It is only a fallback." Every later change has to keep it working, and nobody knows when it may go.

## CR22 — A new limit that can cut the work short
*review time · important, because a run that was cut short looks like a run that found nothing*

**Test.** Does the change add a number that bounds time, steps, attempts, items or size, and can reaching it lose
a result or end an investigation early?

**Instead.** Use the bound the engine already owns (`RetryPolicy`, `kernel.HANG_BACKSTOP_SECONDS`), or stop a loop
by progress: repeat only after something changed. Reaching a backstop means "unknown", never a verdict.

- *Bad:* `COMMAND_SECONDS = 30`, after which a slow check counts as failed.
- *Good:* the engine's own backstop, and "unknown" when it is reached.

**Not this rule.** A limit the project owner asked for.

## CR23 — A fact derived from an indirect sign
*review time · normally important*

**Test.** Is a fact worked out from a position in a list, the spelling of a name, a file suffix, or a list of
fields kept beside the model that defines them?

**Instead.** The owner of the fact declares it, and everyone else reads the declaration.

- *Bad:* `PHASES.index(phase) >= PHASES.index(RunPhase.DEPTH)` to decide whether a phase admits new work.
- *Good:* an attribute of the phase that says so.

**Overrule.** "The order never changes." It changes with the next phase, and nothing fails when it does.

## Engine-specific rules (`dast/engine/dastlib/*.py`)

Cited by the file they govern rather than by a number, and ranked like any other rule when one is broken.

1. **Never hardcode a large external classification/mapping table inside this codebase's own code** (e.g. a full CWE→OWASP-Top-10 lookup, a CVE→severity table, a vendor's product-version matrix). Any such table is owned by an external authority that revises it independently of this repo, so a copy pasted into our code silently drifts stale the moment that authority updates and we don't. Reuse the authoritative source's own live computation (an API call, a field the upstream tool already populated) instead of re-deriving it here — check what the integration's own ecosystem already does before writing a mapping (e.g. `dojo/tools/*/parser.py` in the AIST repo only ever relay a category value the SCANNER itself computed; none of them derive one from a CWE).
2. **When no live authoritative source exists for a classification, make it an explicit judgment-call field an agent fills in (like severity or CWE), not a mechanical guess.** Validate the field against a small, genuinely-fixed enum (e.g. the ten unchanging OWASP Top 10 category codes) so a typo is caught — that allowlist is not the same thing as a classification table, since it never claims to derive the right answer from an input.
3. **A structured intermediate value is a `dataclass` or a pydantic model, not a raw dict.** Apply CR18.
4. **Keep comments and docstrings to the entity's current contract.** Apply CR9.
5. **Parse structured input with its maintained parser.** Apply CR1.
