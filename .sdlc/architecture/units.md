# Parts of the system

What each part is responsible for, what it writes, and how critical it is.

The observable results used to decide whether these parts work are defined once in
`business-outcomes.md`.

**Which files belong to which part is in `scope.yaml`.** That file is the authority; this one does
not repeat the lists, so the two cannot drift apart.

Criticality drives which reviewer sees a change. A part can carry more than one value; the first two
below often go together. This file is where the four values are defined — every other file that needs
the vocabulary names it as a list of tags and points here for what they mean.

<!-- criticality-enum: the values below are held against `scope.yaml`'s `criticality_vocabulary` by `.sdlc/routing_invariants.py` -->
- `run-critical` — breakage means a run does not happen, or completes wrongly.
- `sensitive` — carries findings, evidence, credentials or tokens toward something outside the system.
- `build-and-deploy` — changes how the system is built, deployed, linted or configured for CI.
- `support` — everything else: breakage costs work, not a run.

---

## host-session — how a run actually executes
run-critical, sensitive

One module owns the run's lifecycle: the per-target lock,
launching it headless, status, logs, the stop sentinel, and recovery after a restart. A second owns
*what command runs and with which tools*, including the autonomous session's tool allowlist — rule
R2 in `system-architecture.md`. A third is the file drop between the gateway container and the
host. A fourth is the host service that consumes the drop, runs what was built, and escalates a
stop to SIGTERM after the grace period. A fifth resolves which environment is live and is host-only
by design (R3).

The runner runs as the operator's account on the Kali host, where cloud sessions,
the authenticated agent CLI, Git mirrors and network tooling are available.
Research sessions use the shared namespace boundary; preparation recipes execute
through the shared container executor. Onboarding has a separate host worker over
the same backend, result acceptance and preparation owners.

Writes: run folders, session output to a file, the drop, the database.

## gateway-stack — the HTTP door for external callers
run-critical, sensitive

The HTTP API admits runs, serves their status and queue, and stores onboarding
conversations. The generated OpenAPI contract owns the endpoint inventory. Requests
pass source-IP, bearer-token, schema and rate-limit checks; target admission and
onboarding capability checks apply to their respective operations. The readiness
probe is the documented exemption from the IP check and starts nothing.

An integrator's permissions — networks, targets, policy — are written by the operator at
registration. The integrator never declares its own. Approved onboarding publication
grants access to the resulting target through the existing integrator access store.

Runs as a hardened container: read-only root, all capabilities dropped, no new privileges, its own
TLS front end. It cannot read the host credential store or grant itself research
access. Private attachments are admitted through the resource boundary; the host
worker owns investigation, credential import and approved publication.

The published contract file is generated from the endpoint schemas. Change the schemas without
regenerating and an external consumer breaks with no signal.

Writes: the database — integration runs, events, integrator rows holding token hashes — and the
drop, onboarding conversations and admitted resources. It mounts published target
storage read-only; publication is the host worker's responsibility.

## triage-stack — reviewing findings
sensitive

A web UI over the rendered report tree: log in, browse, set status, add notes. It edits and
indexes; reports come from elsewhere. Served over HTTPS by a reverse proxy that obtains its
certificate from a private CA running beside it, so issuance needs no internet access.

One route serves the report tree by arbitrary path, and that tree holds findings, evidence and any
personal data testing recovered. Open security questions are tracked as project issues.

Writes: the database — triage state, statuses, users.

## activity-logging — the evidence trail
run-critical, sensitive

Records every command and its output into the armed run. Two hooks are needed because the
main-session hook does not fire for tool calls made inside a subagent.

This trail is what lets the audit reject unsupported verdicts. A logging failure therefore does not
degrade a run — it invalidates its verdicts.

Writes: the command log and the captured evidence files. Sole writer, verified.

## findings-and-audit — recording verdicts and refusing to trust unsupported ones
run-critical, sensitive

Records verdicts, and rejects the ones the command log does not support. A confirmed finding on a
target that has a production tier fails the audit outright if no production verdict exists —
silence is not an answer.

This part also holds the credential scrubber, which reads the existing external
credential store to remove secrets before persistence. Credential provisioning and
granted research access use that same store through their existing owner. Its entire
purpose is to read everything and emit nothing. A new path that captures command output must route
through it.

Writes: the database, run folders, the report tree.

## reporting — rendering
sensitive

The per-run bundle, the hub, the per-finding reports, and the projection into SQLite. Rendering and
re-linking are one command so they cannot be called unpaired.

Writes: the report tree, the database.

## persistence — the database and the durable backup
run-critical, sensitive

27 tables plus migrations, and a restic repository at the configured durable destination.
Run evidence can leave the machine, which makes exclusion rules and redaction security
matters here, not operational ones.

The database is a derived index rebuilt from run folders, not an authority. Local reset clears
local state and never touches the repository.

The engine is the only program that writes the backup; the deployment role installs its tooling.

Writes: the database, the durable repository, run archives.

## targets-and-config — what is being tested, and by whom
run-critical

A target spec is a registry of stable facts about one target, never run output. Anything specific
to the organisation running the DAST rather than to a single target lives in one config file: the
repository map, default schema endpoints, the backup repository, the issue tracker, perimeter
sources. Secrets live in neither — only the path to a credentials file appears in config.

Every artifact location resolves from an environment pin or from the project root, one place per store.
Nothing is probed for, so the same code resolves the same paths on any machine.

Writes: scaffolded specs only.

## engine — the command surface and the rest of the library
run-critical, sensitive

The subcommands `entry-points.md` enumerates, covering snapshot, plan, verdict, audit, report, reindex, triage, sync, integrator
management and perimeter discovery. Every other part is reached through them.

The entry module is a transitional facade re-exporting the extracted modules so dynamic lookups
keep working while the split proceeds; the lint config carries matching exemptions.

The library follows the dependency direction declared in `system-architecture.md`.

The workflow store is the sole writer of `work/jobs.json`. It owns atomic job claims, retry/recovery,
validated results and durable operator events. The gateway mirrors those events into the AIST v2 log page,
while the metrics collector reads the same ledger without putting free-form job content in labels. The
verify, prodval and report queues are jobs in that ledger and nowhere else: `run-state.json` and
`check-plan.json` declare no queue fields, so neither can hold a second, disagreeing copy. The
ledger's models live in `domain/workflow_models.py` with every other artifact model, so a reader of its
shape does not import its writer.

The same store is the sole writer of `work/scope-relations.json`, which `dast workflow-add-scope` appends
to: one asset an agent proved related to a seed asset, with how it was proved and why the run's scenario
accepted it as inside the engagement. The scenario answers the inside/outside question, so widening a run's
reach is not something a work order can do by asserting it.

The same store also projects a run's whole status, which is what `dast workflow-status` reads and the
second responsibility to know it by. That projection reads other parts' artifacts — `run-state.json`
(phase, step flags, gate degradations and the recorded coverage), `plan/check-plan.json`,
`check_results.json`, `token-usage.json`, `snapshot/baseline.json` for the target name,
`snapshot/target-spec.armed.json` for the scenario, and the report tree's finding sidecars — falling back
to the registry's spec for a run whose snapshot wrote no armed copy. It reaches each fact's owning model
rather than re-deriving it, so a change to any of those artifacts has a reader here.

`dast workflow-start` is the entry point that exists before a run does: it performs Phase 1's `restore`
and `snapshot` — the two steps no stage OF a run can hold, since one precedes the id and the other mints it
— and answers with the id every later call is addressed by. What it cannot resolve is the stand, which is
the answer to gates a policy or a person settles, so it takes one.

The dispatcher also declares the work no plan row does: the CVE sweep every audit gates on, the run's
teardown, and — derived from the verdicts the run recorded, through the one writer of a queue job — the
verify, prodval and report queues an orchestrator would otherwise have queued by hand. Which rows owe a
report is asked of the module that owns that question, so the queue cannot hold work no gate asks for.

`workflow/handlers.py` declares the run's mechanical stages — phases 2, 3, 4 and 8 — and
`workflow/engine.py` drives one phase at a time: `dast workflow-next` performs that phase's stages, hands
out the agent work it owes under the wave cap, and announces the next phase only once nothing required is
open. For agent work, `workflow-next` claims the job and returns its bounded typed input, fixed profile and
closed result schema to the host runner. The runner validates the single structured result and invokes the
registered applicator; artifact owners publish its effects before the workflow store settles the claim.
`workflow-job` remains the read surface for a job and its claim state, while `workflow-complete` /
`workflow-fail` / `workflow-add-job` remain public compatibility mutations. `workflow/facts.py` reads what
a stage's applicability and postcondition need from each artifact's own accessor. A stage is looked up by
`handler_id` against the handler registry and
its callable is injected by the CLI row that owns it, so no value a request carries selects a function and
no stage is a shell string. Each stage's outcome is a job in the same ledger with `executor: engine`, which
is also what makes a run this dispatcher drove distinguishable: a run that announced a later phase with no
such row was driven by the orchestrator contract, and the dispatcher refuses it rather than re-performing
effects that already happened. Which step of the plan is delivered, and why a step's part moved to a later
one, is reported in `monthly-dast-workflow-plan.md` and not restated here.

Writes: run folders, the database, the report tree.

## deployment — standing everything up
build-and-deploy

Provisions the tools VM, deploys the project layer, the gateway stack and the triage stack, and
configures the durable backup.

The deployment surface has one directory and entry point; tags distinguish provisioning from release.

Also renders the gateway's hardening, the TLS setup and the backup configuration, which is why
security reviews changes here and not only the deploy reviewer.

## agent-contracts — the product's business value
run-critical

The operational instructions: the monthly orchestrator over the phases `plan_models.PHASES` declares, the scenario contracts,
the product's subagents, the contract differ, and the doctrine file. Every artifact name and engine
command these files mention is a coupling to the engine.

The review and documentation agents in this part touch no target and no run. `docs-maintainer` writes and audits the
reader documentation; `docs-verifier` reads it adversarially against the implementation and reports
what it cannot support. They are what stands in for a test over that part, since what can go wrong
there is a page being untrue rather than a file being absent.

## check-library — how each vulnerability class is hunted
run-critical, sensitive

Topical methodologies invoked per check. `sensitive` because a check skill instructs an agent what to
do against a live target. The dictionary files the checks use are their own part,
`check-dictionaries`, which `scope.yaml` tags.

## tests — what proves the product still works
support

Unit, integration and contract evidence is kept separate. No test loads data recorded from a real run: a test
that needs a run builds it in its own temporary directory through the product. `tests/conftest.py`'s
`isolated_dast` workspace pins every engine location inside that directory; `add_target` makes a target spec
the test states loadable by the product's own loader, and `arm` creates the run with `snapshot` and
`plan-build`, after which the test records what it needs through the same commands and writers an operator's
run uses. One integration test is the machine proof that a fresh organisation can drive the engine with only a
target spec. Contract labels do not exempt a test from `CR6`.

## toolchain — lint, CI, harness configuration
build-and-deploy

The repository's CI jobs and the lint configuration they run. Repository lint holds the properties
of the tree's text that `CR6` keeps out of tests, including the routing invariants declared in `scope.yaml`.

## target-runbooks — how one target's preconditions get met
run-critical, sensitive

A target's own runbooks and fixture data, in that target's directory beside its spec. `sensitive` because
these tell an agent what to do against a live host. `scope.yaml` carries which files; what they instruct is
enumerated in `.sdlc/reviewers/security.md`'s `D1`.

## product-data — runbooks that belong to no target
run-critical, sensitive

What is left once every per-target runbook lives with its target: one shared provisioning procedure, which
registers an account against a live product and writes the resulting secret into the credentials store.
Same tags and same reviewers as `target-runbooks`; the split is about ownership, not about content.

## reader-documentation — what the product is, for the person using it
support

The reader-facing description of the product under `docs/`: what the parts are, how a run proceeds, how
the system is deployed and operated — plus the repository front door that routes into it.

It describes the product on its own terms and cites no code, no agent contract and no part of this
review layer, because a reader does not follow a pointer into source to read a declaration that may
already be stale. A page is judged on whether a reader can answer the one question it exists for.

Nothing here is generated and nothing is tested. The failure this part guards against is a page that
is wrong or stale, and no assertion settles that — a reading does. `docs-verifier` performs it against
the implementation, and review catches it in a diff.

Routed for review rather than left unreviewed; `scope.yaml`'s note on the part says why.

## reader-documentation-security — the published security model
sensitive

`docs/security/`, split from the part above because a page here states what each part is trusted
with, what crosses between them, and how credentials and evidence are handled — and states it as
fact. An operator sizes their own controls on it, so a claim the implementation does not support is
the defect, and catching that means reading the claim against the code rather than against the page.
`security` follows from the tag.

## retiring — the one page superseded but not yet removed
support

The standalone interactive internals page, kept until the operator decides whether that form is worth
having alongside the run-pipeline page that replaced it. Unreviewed, so nothing cites it.
