# System architecture — the rules that must hold

Each rule states what must be true, what goes wrong if it stops being true, and how it is
checked. This is what the architecture and security reviewers judge a change against — not the
current state of the code, so that existing mess is never treated as the standard.

**Status of every rule here is `observed`** unless marked otherwise: it was derived from the code
and is awaiting the operator's word. `observed` means "the code behaves this way and it looks
deliberate", not "this is the intent". Nothing in this file claims to be intent until she says so.

`required` marks a rule the operator stated directly.

No agent-generated prose was used as a source. What is authoritative for these rules is module
docstrings and the operator.

The `docs/` tree is a *derived* telling of some of these rules for the person
using the product rather than a second authority. Two obligations follow.

Changing a rule here means checking the page that restates it — `units.md` names which part owns those
pages. The derived side is forbidden from citing upward, so this is the only place that pointer can
live.

Where the two disagree, find out which is true before deciding which to edit. A rule here is a claim
about what the implementation does, and the implementation settles it — this file is senior for
*intent*, not for fact. Reconcile both against the implementation.

---

## Rules about the autonomous run

**R1 — The network-facing side cannot decide what executes.** `observed`
The gateway publishes a run identity and a target name through a file drop and nothing else. The
host side builds the command itself and refuses any request whose run directory does not already
exist, so it can only act on runs that were properly admitted and recorded.
*If it breaks:* a compromised gateway chooses what runs on a machine holding cloud credentials,
git mirrors and an authenticated agent CLI.
*Checked by:* the gateway must not construct or accept a command line, and must not import the
host-side command builder.

**R2 — The autonomous session's tool allowlist is fixed in code and not derived from the
environment.** `observed`
It is the bound on what an agent session may do on the box. It is deliberately not overridable,
because anyone with shell access could otherwise widen it.
*If it breaks:* the allowlist stops being a boundary.
*Checked by:* the allowlist is a literal in source, read from no environment variable and no config
file. Any change to it, or any change making it env-derived, is a security change regardless of
size.

**R2b — A session is confined to what its run's scenario declares it may read, and a session that cannot be
confined does not launch.** `observed`
The scenario decides, because what its evidence may rest on is its own: a scenario whose findings must be
reproducible without code access hides target source, and one that reasons from source hides nothing. The
launcher applies it as a filesystem boundary at the one place a job session starts, so it holds whatever tool
the session reaches for rather than depending on the session remembering a rule.
*If it breaks:* a finding is grounded in code no external attacker can see and the programme cannot reproduce
it — or a boundary silently degrades to none and every published claim about it is false.
*Checked by:* one launch point for a job session; a declared path masked whether or not the host has populated
it; an unavailable boundary refusing the job and recording an infrastructure issue rather than launching.

**R2c — Every privileged action a run causes on the scanning host has one command form and happens outside
every session, once per package set.** `observed`
A job that meets a missing tool names the packages it needs; the host installs them between attempts. A
confined session cannot acquire privilege at all, and the grant permits one fixed word sequence with the
package names as its only variable part.
*If it breaks:* an agent-authored string reaches root with more than a package name in it, or the install
happens where a session can shape it.
*Checked by:* one argv builder in the engine, a sudoers grant anchored on that exact sequence, and a test that
matches the grant's own pattern against the argv the engine builds.

**R3 — Host-only resolution modules are never imported by the network-facing side.** `observed`
Environment resolution needs cloud credentials and git mirrors; the gateway has neither by design.
*If it breaks:* credentials and mirrors become reachable from the network-facing process.
*Checked by:* architecture and security review of gateway imports and calls changed by the diff.

## Rules about the external door

**R4 — Request handling is fail-closed, in a fixed order, and logs every rejection.** `observed`
Source-IP allowlist, then bearer token compared in constant time, then strict schema rejecting
unknown fields, then target allowlist, then rate limit. The readiness probe is the
single exemption from the IP check, and it starts nothing.
*If it breaks:* reordering or adding a path that skips a layer silently removes a control.
*Checked by:* the order in the request chain, and that any new endpoint runs the full chain.

**R5 — An integrator never declares its own authorisation.** `observed`
Permitted networks, permitted targets and policy are written by the operator at registration.
*If it breaks:* a caller widens its own access.
A re-test reaches the production its target declares without naming it, by operator ruling: the declaration is the
permission, and the request's note may leave production out. An address the request names joins the run. It widens
nothing else: the target's exclusions refuse an address, an off-limits environment refuses the run, and the run works
under the narrowest rules among the environments it prepares or joins. Production reached beside a prepared stand is
not counted: what a re-test may do there is stated in its contract.
*Checked by:* no request field may set or alter permissions; `run/retest_admission.py` refuses an excluded address and
an off-limits environment.

**R6 — Wire dictionaries cross the boundary only through explicit adapters.** `observed`
Everything past the boundary exchanges typed values.
*If it breaks:* untyped external data spreads inward and validation stops being one place.

**R7 — The published contract file and the endpoint schemas move together.** `observed`
The contract is generated from the schemas.
*If it breaks:* an external consumer breaks with no signal on our side.
*Checked by:* regenerate and diff; a difference is a defect.

## Rules about sensitive data

**R8 — Our own credentials are stripped when a value is written, not when a report is
rendered.** `observed`
The existing credentials store owns secret values; execution resolves only granted references.
**Every captured or agent-authored value destined for evidence, logs or published artifacts passes
`secret_scrub.ProjectRedactor` before it lands.** Private credential provisioning writes through the
credential owner, not through the evidence path. The deployment reads a single ref when it installs the log
shipper's ingest token, which is provisioning rather than a value on its way into an artifact.
*If it breaks:* a secret enters the evidence store and every artifact derived from it.
*Checked by:* every path that captures command output routes through the scrubber; the scrubber
emits nothing. A provisioning reader is admissible only on the same terms as the one that exists: a
single named ref, read under `no_log`, written only to a root-only file on the target.

**R9 — Redaction of *target* data in reports is a judgement call, not a regex pass.** `observed`
Mechanical scrubbing over-wipes; the report writer applies context-aware redaction per field.
*If it breaks:* either leaked customer data or reports too wiped to be useful.

**R10 — Evidence leaves the machine, so exclusions are a security control.** `observed`
The durable backup is a restic repository at the configured destination.
*If it breaks:* excluded material reaches third-party storage.
*Checked by:* one program writes and it passes the exclusion list — `sync_runtime` on every push, refusing
the push when the list is missing rather than widening it. The `dast_backup` ansible role installs tooling and
renders an environment; it writes no snapshot. A by-hand `restic backup` from that
environment, which passes no exclusions: warned off in the rendered file and otherwise unguarded.

**R11 — A verdict the command log does not support is not trusted.** `observed`
The audit downgrades unsupported verdicts. A confirmed finding fails the audit outright unless a
production verdict was recorded, when two things hold together: the target declares a production tier for
one to be recorded against, and the run's SCENARIO requires it. `scenarios.base.AuditRequirements` is the
authority for the second — a scenario whose asset pool has no production environment owes no such verdict
— and `findings/audit_runtime.prod_validation_applies` is where the two are combined. A recorded "not
tested with a reason" passes, silence does not.
*If it breaks:* findings become narrative.

**R12 — Evidence is attributed to the run that produced it.** `observed`
The armed-run pointer is per session, so concurrent sessions attribute commands independently.
*If it breaks:* evidence is attributed to the wrong run and the audit trail lies.

## Rules about where truth lives

**R13 — Run folders are the source of truth; the database is a derived index.** `observed`
It is rebuilt from the folders on demand.
*If it breaks:* a database defect becomes unrecoverable data loss instead of a rebuild.

**R14 — Triage edits and indexes the report tree; it does not produce reports.** `observed`

**R15 — Local reset clears local state and never touches the durable repository.** `observed`

**R16 — A target spec holds stable facts about a target, never run output.** `observed`

**R17 — Organisation-specific facts live in one config file, per-target facts in that target's
spec, and secrets in neither.** `observed`
Only the path to a credentials file appears in config.

**R18 — A fresh organisation can drive the engine with only a target spec.** `observed`
No source repositories, no cloud profile, no tracker, no schema endpoints.
*Checked by:* an existing integration test that runs the full pipeline offline against a synthetic
target. This is the one rule here that already has a machine proof.

## Rules about structure

**R19 — Mechanical work is a tested pure function in Python; judgement belongs to an agent; the
seam is named where it occurs.** `observed`
Followed independently in redaction, contract diffing, target scaffolding, perimeter discovery and
source pinning.
*If it breaks:* either untestable logic in prose, or an agent's judgement replaced by a regex that
gets it wrong.
*Checked by:* for any feature mixing both, the module states which half it is and the Python half
is pure and covered.

**R20 — One point of truth, everywhere.** `required`
For any fact there is exactly one place that holds it and one place it is defined. One deployment
entry point, one inventory, one config, one requirements set. One owning writer per store. One
canonical statement per rule.
*Why this one is stated as a requirement rather than observed:* the operator set it, and the reason
is not tidiness — a second place to put something is somewhere an agent will spread a concern
into.

**R21 — A fixed, order-dependent sequence of commands belongs in the engine, not in prose.**
`observed`
Rendering and re-linking belong to one operation so they cannot be called unpaired.
*If it breaks:* a reader executes the steps out of order and loses data silently.
*Known outstanding cases:* change analysis must run before plan building, or change-driven rows are
dropped. And `record-coverage` must run after the run's last verdict and before `export-findings`, or the
run reports a surface coverage that undercounts what it analysed, or none at all. Both are still enforced
only by prose.

**R22 — The engine is five layers and dependencies point downward.** `required`
Top to bottom:

1. entry points — the CLI and the gateway stack;
2. services — run, findings, reporting, triage, discovery;
3. data — the stores and the target registry;
4. foundation — domain types and helpers shared by the layers above; nothing here resolves a location or an
   organisation fact;
5. configuration resolution — where every store is, and which organisation this engine is running for.

The test for layer 4 is what a module *resolves*, not whether it touches the environment: `current_run` reads
a session id from it and `secret_scrub` loads organisation config inside a function, and both belong here.

Each layer is identified by responsibility, not by a roster of module names.

A layer may use its siblings and the layers below it; it may not use a layer above it. Configuration resolution
stays below foundation so shared helpers do not load organisation state as a side effect.

R1 governs the gateway-to-host execution boundary and R3 governs its host-resolution imports. Reading target
declarations for admission is its permitted dependency on the data layer.
*If it breaks:* understanding one module requires reading unrelated layers; R1 and R3 state the gateway
consequences.
*Checked by:* architecture review of new modules, imports and cross-module calls in the diff.

**R23 — What the engine grows by is a pentest scenario, and the core never names one.** `required`
A scenario owns its own target-spec shape, its phases, its gates, how its floor is built, what its stand
resolution is, and what its audit requires. The core owns the run, the evidence, the verdicts, the reports
and the stores, and knows nothing about any particular scenario. Adding one is adding a package.
*If it breaks:* adding a scenario requires edits across the engine core.
*Checked by:* architecture review rejects a core import of a concrete scenario package or a branch on a
scenario-specific value outside the scenario registry.

**R24 — The scenario axis has two dimensions and they compose freely.** `required`
`scenario_type` selects the scenario; `scenarios.registry.SPEC_MODELS` is the executable authority for the
accepted values and resolves each to that scenario's pydantic spec model. The launch mode, attended or
unattended, is a separate field, and the two combine: any
scenario under either mode. It does not change what a scenario tests.

**What the mode owns, which is what makes it composable.** Three things:
- how a scenario's operator-input gates resolve. A scenario declares each gate tagged operator-input or
  engine-enforced; the mode decides what an operator-input gate does when there is no operator.
- where the run's parameters come from — an unattended run's tier, depth, trigger, stand and policy have one
  declared source, where an attended run resolves depth from its invocation or the calendar.
- who supplies the run id.
*If it breaks:* "launch this scenario unattended" becomes a change to the core instead of a value in a field,
which is what collapsing the two dimensions into one registry produces. The registry is keyed on
`scenario_type` alone and `dastlib/dispatch.py` applies the mode to
whatever it resolved.

**Every pairing runs, because what a run tests never requires the person at launch.** A deployed product's
worklist is its spec: the assets each tier addresses and the floor and menu declared on each asset, under the
check budget and its rotation. The perimeter's is a slice the engine selects under declared caps against a
coverage ledger. Neither worklist leaves a choice to the mode. A person, or an integrator's scope parameter,
may name hosts: a named host confines the run to the assets it designates; on a tier of one asset, a single
named host no address serves is that asset at another place; any other host no asset serves joins the run
beside them, owed no asset's floor; a host the target excludes is refused, whoever names it. Neither has to
name anything. Naming a host is not an authorisation in R5's sense: the target a run is armed against, its
exclusions and the integrator's permitted targets stay what the operator registered, and no request field
changes them.
An operator-input gate is the one thing the mode
answers, and every such gate declares the policy key an unattended run reads, so an unattended run passes the
operator-confirmation gate from the approval its integrator registered (`stand_confirmation.mode`) — a
registration that omits it holds the run rather than granting it.
*Checked by:* `policy.refuse_unregistrable_gate` refuses, at import, a scenario gate whose policy key the
vocabulary cannot answer, and `dastlib/dispatch.py` states both modes for every scenario.
*Acceptance requirement:* exercise every scenario under both modes with its actual scope bounds.

**R25 — Every table in the history database has exactly one owning writer module.** `observed`
`R20`'s "one owning writer per store" at the granularity the store actually has. The re-granulation is an
agent's, not the operator's: what she stated is the per-store rule, so this is `observed` until she confirms
table granularity, and confirming it is what would make it `required`.

The assignment is `history_store.TABLE_OWNERS`, in code rather than in this rule, so it sits where the modules it
names sit and a reader of one finds the other. Nothing mechanical compares it to the schema — the prompt is a
pointer at the head of `sql/schema.sql`, where a migration author is already looking.

A module that is not a table's owner reaches the table through a named function on the owner, so the
decision stays where it is made and the write shape stays in one place.

**Which module owns a table — one line per case, because the architecture review makes every author of a table
write answer this:**
- **Default:** the module that builds the table's rows owns it. For a table `reindex` rebuilds, that is the
  module doing the rebuilding; for a run's own record, the module that records it.
- **Where the writers may not import each other:** the owner is a third module below both, which states in its
  own docstring why neither writer could own it. `integration_runs` is the instance and `history_store` is that
  module.

*If it breaks:* a column added to a table reaches whichever writer the author happened to edit, and the
other keeps writing the old shape.

*What this rule does NOT reach, stated because a reviewer finding nothing could be mistaken for the boundary
holding:* nothing PREVENTS a module executing SQL against a table it does not own — this is a rule someone
enforces, not a capability the language withholds. No runtime guard prevents it: every declared table has
exactly one writing module, so the misuse has no instance in the tree, and a runtime guard able to refuse a
legitimate write would trade a defect `R13` makes recoverable for one it does not. What holds this rule is the
architecture review below.

*Checked by:* the architecture reviewer, on every change in its scope, the way `R23` is checked and for the same reason — the
statements are Python string fragments, so anything mechanical here reads source text rather than behaviour, and it
costs more to keep true than the class of defect it catches. Two surfaces, and each has a stated limit.

**A change that writes a table** is read against the map. The surface:

```
grep -rnE "(INSERT( OR [A-Z]+)? INTO|UPDATE|DELETE FROM) *([a-z_]+|\{|%s)" dast/engine --include='*.py'
```

The alternation past the verb is there because one write in the engine names its table by interpolation —
`indexing`'s loop over `PROJECTION_TABLES` — and a pattern requiring a literal name hides it. That write is safe
because the module owns every table the loop can reach, which is the property a reviewer confirms rather than
assumes; a second write of that shape in a module that does not own the target is what this surface exists to show.

**A migration that adds a table** is read against the map too, and the prompt is where the author is: the head of
`sql/schema.sql` points at `TABLE_OWNERS`. `scope.yaml` routes `sql/**` to four reviewers, none of whose rubrics
asks about ownership on their own, so the pointer is what raises the question rather than any of them.

A declared table that nothing writes yet keeps its owner and passes, which is deliberate: an owner is a
decision about who may write, and it can be made before the first write exists.

**R26 — The workflow is closed in lifecycle and open in investigative content.** `required`
The engine owns phase order, durable state, safety boundaries, gates, retries, concurrency and the postconditions
that make a run complete. It may replace a fixed command sequence with code. It may not turn the agent's work into
a closed checklist: within the pre-authorised engagement boundary and its autonomy envelope an agent may add work,
follow a lead onto a related asset, choose another technique or tool, create follow-up validation and resolve an
automatable blocker without asking a person. The planned asset slice and the declared floor are minima, never the
set of assets or work the run is allowed to investigate.

An agent-created job is first-class run state. It is not an untracked aside: it has an objective, scope, parent,
required output and status, and phase completion waits for every required job the investigation created. A safety
boundary, expansion beyond the pre-authorised engagement boundary or authority only a person can grant may stop it;
moving from a planned seed to a related asset inside that boundary may not. Absence of a pre-written engine handler
may not stop it either: when safe generic agent execution can solve the step, the workflow emits an agent job.

This does not give the gateway a prompt-injection surface. An unattended request still comes only from its typed,
pre-authorised admission contract, and a target whose integration does not enable autonomous runs remains
unavailable there. The openness begins inside the admitted run, after its target, mode and policy are fixed.

*If it breaks:* the product still completes a schedule, but stops being an autonomous security researcher and
becomes a script that can find only what its author enumerated.
*Checked by:* behavioural acceptance cases in which an agent creates an unplanned child check, follows an evidenced
relationship from a selected perimeter seed to another authorised endpoint, adds several independent validation
requirements, changes technique after a failed first route and resolves a reproducible environment blocker without
operator input; all must survive restart and all required children must delay phase completion. Separate cases prove
that the same mechanism cannot leave the engagement boundary — a target's `exclude` included — or weaken tier rules.

**R27 — What the engine requires of an agent's answer is stated once, in that contract's result model.** `required`
This is `R20` for the border between an agent and the engine. The result model is the class
`workflow/agent_contracts.py` names as the contract's `result_model`, with the domain types it is built from. The
schema the agent is handed and the check of its answer both read it. Where each kind of requirement lives:

| The requirement | Its home | What the agent sees |
|---|---|---|
| the shape or the closed values of a field | the field's type | the schema |
| a condition between fields of the answer | a pydantic validator of the model; the description of the field or the model states it, and the refusal uses that same text | the text, in the schema |
| a comparison with a fact of this run | a pydantic validator of the model that reads the fact from the validation context; without a context, as when a stored artifact is read, it asks nothing | the text, and the fact in its packet |
| a value the engine already holds | the engine fills it | no such field |
| something that can change after the packet was built — a claim, a revision | the owner of that state, outside the model | nothing: no answer could have met it |

A refusal repeats the text the agent was given and names the value that broke it. A result applicator stores an accepted
answer and adds no requirement to it. A contract file says what work to do and never restates the answer's format.
*If it breaks:* the agent finishes its work, is refused for something it was never told, and spends another turn or a
whole attempt; the usual repair, one more sentence in a contract, adds the next copy to drift.
*Checked by:* the architecture reviewer on every new or changed refusal of an agent's answer, and the contract
reviewer on the contract files.

**R28 — What a run does when a condition holds is decided in one class, and the code that drives the run only asks it.**
`required`
A condition is a target's setting, a run type, a launch mode, or a state such as a dependency that stopped serving.
One class owns it: it reads the setting, tests the condition and states the consequence. A dispatcher, a phase, a
report or a gateway view asks that owner and does not compare the setting itself. A new situation is a new class in
the owner's table and leaves its callers unchanged. `domain/run_work.py` for run types and
`workflow/run_conditions.py` for what a run needs around it have this form.
*If it breaks:* a new setting means finding every branch, and the branch that was missed runs the old behaviour.
*Checked by:* the architecture reviewer, on every comparison with such a setting outside its owner.

**R29 — What a check is about is recorded by name when the work is created, and never derived from an address.**
`required`
A stand is rebuilt, a relay gets a new id, a port moves: the address says where the work was done, and only a name says
on what. The name has one meaning, where the defect is, never what led there: a part of the target, a dependency the
target itself declares, or the host of a service that is neither. `ResolvedTarget.asset_for` owns it. The plan row or
the job holds it, its verdict takes it from there, and the address of today is looked up by it: a part's in the
environment the run prepared, a dependency's among the prepared resources. The engine names the only candidate there
is; with several, the author of the work names one.
*If it breaks:* a recorded address is matched against today's declaration, and a re-test asks its question of whatever
is served there now, or refuses a finding it could have answered.
*Checked by:* the architecture reviewer, on every lookup that starts from a recorded address or scope.

---

## What is not here yet

The rules above cover the run path, the external door, sensitive data, truth-of-record and
structure. Unresolved product risks live in the project issue tracker and become architecture rules
only after the invariant and its enforcement are agreed.
