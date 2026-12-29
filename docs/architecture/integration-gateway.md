# Integration gateway

The gateway admits scan and target-onboarding requests and serves their progress. Host workers own
execution: scan requests select registered targets, while onboarding requests direct research with
the host account's access. Optional preparation recipes use operator-installed execution profiles.

![How the integration gateway admits a run](../assets/integration-gateway.svg)

## The five checks

Each fails closed.

| Check | What it establishes |
|---|---|
| Bearer token | the credential matches, compared in constant time so a wrong guess reveals nothing by timing |
| Source address | the caller is on the allowlist written for *that* caller, trusting exactly one proxy hop |
| Target name | this caller is permitted to scan this target. A re-test may name an address the target does not declare; its exclusions still refuse, and the run keeps to rules no wider than production's |
| Request shape | the payload is exactly what was expected; an unknown field is a rejection, not something ignored |
| Rate limit | this caller has not asked for more, faster, than it is allowed |

- **The order is forced, not chosen.** The token identifies which caller this is, and therefore which
  allowlist applies. Checking the address first would mean deciding whose ranges to enforce before
  knowing whose request it is.
- **Every refusal is counted and recorded.** Silence about rejected traffic would hide the one signal
  that matters: somebody probing the door.
- **One readiness probe is excused the address check**, so a caller can confirm the gateway is alive
  and its credentials load before it is on the allowlist. It still requires a token, starts nothing
  and discloses nothing about any run. The exemption covers that probe and nothing else — narrowing
  the allowlist makes the *functional* endpoints unreachable from elsewhere, not the gateway itself.

## What an integrator is

A registered external caller. The operator writes its permissions at registration: which networks it
may call from, which targets it may scan, what an unattended run of it may do.

Configured target permissions and publication grants are stored separately. Deployment reconciliation
updates the configured list without erasing publication grants. Grants belong to the stable integrator
row, so rotating its bearer token preserves them. Replacing target access with `integrator update
--targets` records explicit revocations: redeployment and a late publication retry cannot restore that
access. An operator can restore it by explicitly including the target in a subsequent update.
An empty configured list is valid and grants no target access by itself; `targets:onboard` is a separate,
opt-in capability. The onboarding publisher uses this grant operation after exact-proposal
approval, with activation and revocation serialized by the same authorization transaction.
Publication transport/storage failures remain recoverable. A policy, bundle-integrity or
active-revision conflict returns the conversation to an actionable failed state. A refusal of the
proposal itself, such as a target that changed since, needs a new proposal; after any other one the
operator can also resolve the reason and retry the unchanged approved proposal.

- **An integrator never declares its own authorisation.** What it sends is a request; authority stays
  on this side of the boundary. The one exception is a [re-test](how-a-run-works.md#a-re-test): naming
  production in the request is the permission to re-test there, within that environment's own rules.
- Registration produces a one-time bundle: the gateway address, the public certificate material
  needed to trust it, and the token. Nothing private to the certificate authority is in it.
- Tokens rotate as a deliberate action, never as a side effect of a deployment.

## What crosses the boundary

An admitted scan becomes a launch request on disk carrying exactly two facts: a run identity minted on
this side, and the target name the caller asked for. No command, no tool, no argument, no path — and
a request carrying any other field is refused rather than partly read. A host-side service picks it
up and builds the command from its own fixed rules.

The honest boundary is narrower than "nothing worth stealing":

| An attacker owning the gateway **cannot** | …but **can** |
|---|---|
| turn a scan spool entry into a caller-selected host command | read and alter stored evidence, command logs, rendered reports and the history index — the runtime tree is mounted writable |
| directly edit host execution profiles through its mounts | change onboarding inputs and request research with the host runner's access, including optional profile-based recipes |
| read the canonical host credential store or AWS cache through its mounts | read explicitly uploaded credential values while they await host import, and alter the shared conversation projection |
| write target bundles through its read-only mounts | rewrite database backups taken before migration, so those are **not** an independent recovery source |

That is what the read-only root, the dropped capabilities and the absent credentials buy: not
immunity. In particular, onboarding input can direct the privileged host researcher;
the gateway container's own mount restrictions do not restrict that agent. See
[onboarding research authority](../security/trust-boundaries.md#onboarding-research-and-preparation).

## What a caller can ask for

- start a run of a permitted target, idempotently — a retried request does not start a second run
- start a run that [re-tests findings](how-a-run-works.md#a-re-test) reported earlier, naming each by the
  identifier it was published under; the answers arrive in the report's `retests`, and its `findings` list is
  empty
- preview such a request without starting it: where each finding would be checked, where else the target
  declares the same asset, which environments can be named, which of them the target declares production by
  its `controlled-write` rule, and what would be refused
- read a run's typed status
- read a run's activity as bounded, cursor-paged events rather than an unbounded log dump
- read a run's typed terminal result
- request a cooperative stop, idempotently
- inspect and control its run's queue, where that capability was explicitly granted
- list the targets this caller may scan
- fetch the machine-readable description of all of the above, behind the same authentication

The published contract and the running endpoints are generated from the same definitions, so a caller
validating against the contract is validating against what is actually served.

## Queue authority

Queue access needs **all three**: ownership of the run, continuing permission for its target, and
the capability the operation needs.

- `queue:read`, `queue:control` and `run:annotate` are granted separately with `--capability` at
  registration. None is granted by default, and a caller cannot grant itself one. Being allowed to
  start a scan implies nothing about altering its queue.
- All three — ownership, target permission and capability — are re-read on every request against
  the registration as it stands now, so a run that answered yesterday can answer `UNKNOWN_RUN` or
  `POLICY_DENIED` today — after the integrator
  re-registers under a new row, after its target leaves the allowlist, or after a capability is
  withdrawn. That is expected for an old run, not a fault: a consumer renders it as "this run's
  queue is no longer available".
- Reads of `/integrations/v2/runs/<run id>/queue` carry an ETag over the body as served. Changes use
  the required JSON `expected_revision` field — not an `If-Match` header — with `request_id` and
  `reason`.
- A stale revision, or a `request_id` reused incompatibly, is an explicit conflict.
- The authenticated actor, the before/after revisions and the outcome are kept in the queue history.
  Read responses never expose claim credentials.

### A caller holds no vocabulary of its own

`/integrations/v2/runs/<run id>/queue/descriptor` describes the queue. It names the run's current
`run_state`, and carries one closed vocabulary per value a row or the page can show, each entry
with its wording, an optional emphasis and a generic icon name: `status`, `wait`, `kind` and
`phase` for a row; `run_state` for the run's lifecycle; `subject_role` for what a verdict is to the
work that names it; `verdict_status` for what that verdict claims; `attempt_outcome` for how a job's
attempt ended; and `contract` for what kind of work a row is. It also carries what each action does, in the same sentences
[the work queue](work-queue.md) uses, and what the run can have in flight at once. Each queue row then carries its own actions, with the address and the
fields each one takes. A caller renders what it is sent and calls back the addresses it is given,
so a new status or a new editable field on this side is not a change on its side.

- The descriptor reports the capabilities **that caller** holds, and its run-level actions are only
  the ones those capabilities cover; the rows are filtered the same way, so a reader granted
  `queue:read` alone receives rows with no actions on them. The vocabulary and the action catalog
  are the same for everyone — they describe the queue, not the caller.
- A run's lifecycle narrows the actions further, independently of the caller: a finished run
  offers none beyond releasing a pause, whatever capabilities are held. The rule, and what a
  consumer does with it, are [the work queue](work-queue.md)'s.
- `descriptor_digest` is on the descriptor and on every queue page. Fetch the descriptor once and
  again when a page reports a different digest — which includes the moment the run ends, because
  the lifecycle is part of what the digest covers. It is a digest of the description, not of who is
  asking, so two callers of the same run see the same value.
- An icon name is a generic token — `clock`, `pause`, `ban` — resolved in the caller's own icon set,
  never a class name or a vendor's. An unknown token falls back to a neutral mark.
- Adding a value, an action, a field or an icon token is additive. One can also be removed or renamed
  under the same contract version, because engine and consumer are released together. The published
  contract states this rule.

### Reading on a timer

- `client_hints.poll_interval_seconds` is the cadence this side asks for, so it changes here rather
  than in each caller.
- A read that sends `If-None-Match` with the ETag of its previous read of the same URL is answered
  `304` with no body when nothing changed. The tag covers the body as served, not the ledger
  revision alone — the page also carries the handoff rows a *later* run moves, each job's accrued
  spend, and the descriptor digest itself, and a `304` that hid a changed digest would suppress the
  one signal this protocol asks a consumer to watch.
- A `RATE_LIMITED` answer carries `Retry-After`, so a caller asking too often is told the wait
  rather than left to guess it.
- Nothing here streams. There is no event feed, no long poll and no socket for the queue.

CLI and HTTP drive the same service, the descriptor included — though the CLI is an operator who
holds every capability, so its descriptor always reports all three and offers every run-level
control the run's lifecycle still allows. [The work queue](work-queue.md) owns what pause,
resume, edit, admit, cancel, delay and
annotate mean — including the difference between a stop being *accepted* and a process
having *stopped*; [Queue operations](../operations/run-a-scan.md#inspect-and-control-the-queue) owns
the commands that send them. The authenticated API description owns the schemas.

## Reading the selected stand

The terminal result says which stand was tested, how it stood against the version the request named,
and whether the mainline relaxation admitted it — or, for a scenario declaring no stands, a record
saying exactly that. A re-test sent to a tier other than the target's default has no stand selected by the
gateway; its record names that tier instead. The rules behind it are in
[Targets and scenarios](targets-and-scenarios.md#which-stand-a-run-tests).

| Endpoint | What it says about the stand |
|---|---|
| `/status`, while the run resolves the stand live | the placeholder written at admission: the resolver, the tier, and "settled by the run" — from entering selection until the run ends, success included |
| `/results` | the stand actually tested |
| `/results`, for a run that failed or was stopped before its report was audited | the placeholder again |

## An unattended run is the same run

Same working tree, same accumulated history, same durable repository as a run started by hand. It is
not a reduced mode. Two differences:

- **The gates.** Nobody is there to answer them, so each resolves from the policy that integrator was
  registered with — written on this side, at registration time, never taken from the triggering
  request.
- **How it is watched.** Progress and coverage appear on the metrics endpoint while it executes,
  where a hand-started run shows only movement in a progress timestamp; and its work is published
  into the caller's event stream, which a hand-started run has nowhere to send. See
  [Logs and metrics](../operations/telemetry.md#metrics).

## What the caller's event stream carries

| | |
|---|---|
| Workflow transitions | jobs claimed, requeued, completed, failed — labelled with the job and the named agent profile |
| A session's own account of its work | published event by event while the process runs, so a multi-hour check is watchable rather than silent |
| Terminal outcome | per one-shot process |
| Each verdict | with the asset and the question it settled — published once the store has taken it, so a line here is a decision the run durably holds |
| Each finding report | as it is stored, with its severity; with the production verdict when only one is new; titled for two or three; summarised by grade beyond that |
| Progress | milestones, recorded coverage, and what each step spent at the model |
| Why something did not happen | a step's failure output, a refused tool call with the platform's own denial message, a gate degraded with its reason, a session waiting out a rate limit |
| Liveness | an immediate warning for a failed shell action, one for a process killed for memory once an activity record shows it, and a five-minute heartbeat naming the active assignment, phase-job completion, durable action and evidence counters, and settled verdicts |
| One closing line | how the run ended, what it decided, how many findings or re-test answers reached the integrator report |

**It does not carry** one line per probe call, or a model's hidden reasoning. A run makes thousands of
probe calls; the evidence-bearing ones live in the run's activity log.

### Reading the closing line

- A **failed** run (`failed`) delivers no findings, whatever it stored along the way. One that failed with a
  report already written ends as `failed_with_partial_results` and delivers it: the findings, or for a
  re-test the answers in `retests`, when a check answered at least one. The run did not pass, so read
  them as unconfirmed.
- A **stopped** run delivers its report if it wound down far enough to write one. The report's `audit_state`
  says whether its audit passed. A stop asks the scan to finish its current work; a stop whose grace period
  expires is escalated to a signal that ends the session where it stands, and a run cut that way
  leaves no audited report. The envelope names which reason applied rather than going quiet.
- `source_verified: false` is a **separate** signal and does not mean the report is empty. A stopped
  run whose stand moved under it, and one whose live-resolved report names no commits, are both
  delivered in full with that flag false. Read the finding count, or a re-test's answer count, for what arrived; read the flag for
  whether its attribution was checked.

### Redaction: what is removed, and what is not

| Removed | By what |
|---|---|
| a token this system minted — an integrator's own bearer | matched by stored digest, truncated to its public id (needs the token database readable) |
| a JWT or a bearer matching an instance's `redaction.token_prefixes` | truncated by shape, wherever it appears |
| a value the credentials store knows | the host runner applies the store's redactor to every event of a job's stream, at the point the output is captured |

**Not removed:** a credential the run obtained from the target that no store knows. It can surface in
an agent's own sentence or an item text. That is an accepted risk — the run contract requires
secret-free structured results — and this stream's sensitivity is sized on the run's evidence. Note
its readership is the integrator platform's, not the triage server's. The gateway deliberately does
not carry the credentials store, because this is the process exposed to the network.

### After a restart, the stream is gone

A run the gateway reconciled after a restart has no event sink. The supervisor keeps reading and
mapping the session, but those lines stay in the process. It is also finalised without its terminal
callback, so no terminal result is stored and its recorded status is the supervisor's own word:

| Recorded status | What the caller sees |
|---|---|
| `stopped` | in the typed vocabulary, so `/results` answers the retryable `RUN_NOT_TERMINAL` indefinitely |
| `finished`, `error` | not in the vocabulary — `/status` and `/results` both fail with an internal error rather than a typed one |

Either way the run is finished and the caller cannot learn that from the API. Reconcile it from the
run tree.

Finally: because the history is shared, two runs contend for it exactly as any two runs would. The
gateway bounds how many runs it admits at once, and that bound does not know about a run an operator
started by hand — so the two should not be started together.
