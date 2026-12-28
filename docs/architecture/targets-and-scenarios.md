# Targets and scenarios

Everything a run knows about what it tests comes from **one specification per target**. Nothing about
a target is hard-coded, so adding a target is authoring a file, not changing the product.

![A target specification and the scenario it selects](../assets/targets-and-scenarios.svg)

## Instance-owned target data

`DAST_PROJ` names the engine tree. `DAST_INSTANCE_ROOT` optionally selects a separate installation
workspace; without it, both roots are the same. The instance owns `dast/config/org.yaml`, the optional
supplemental `dast/schema`, `dast/targets`, `source-target`, `dast/operator-workspace` and the default
`dast/runtime`. SQL migrations, agent contracts, report templates and shared runbooks stay with the
engine, including the mandatory `dast/config/backup-excludes.txt` used to keep raw secrets out of
backups. Existing explicit overrides such as `DAST_ORG_CONFIG`, `DAST_HIST` and `DAST_TARGETS_ROOT`
continue to select their respective locations.

Source pinning, mirror claims and agent source arguments read the instance's source tree. Black-box
and network scenarios mask that tree as well as legacy checkouts left beside the engine. Moving an
existing installation therefore requires moving
its source checkouts as well as its configuration; changing the setting alone is not a migration.
The deployment roles still need a separate migration before installations use this layout.

`DAST_TARGETS_ROOT` selects the active target catalog for an installation. It names the directory
containing `<target>/target.yaml`, for example `/var/lib/dast/targets/active`. Without this setting,
the engine uses `dast/targets` under its instance root. Selecting an external catalog does not merge
in the repository's targets.

A managed bundle contains the spec, its runbooks and a manifest covering every file. Preparation
validates the spec through the caller's engine validator and stores the bundle under
`revisions/<target>/<content-digest>`. Activation compares the expected active revision and atomically
replaces its link in `active`. Repeating an activation is idempotent; rollback activates a retained
revision through the same operation. Updating a spec and its runbooks therefore does not require an
engine release or a process restart.

With `target_publication: {storage: git}` in `org.yaml`, activation writes the revision as an
ordinary directory `<target>/` in the active catalog instead of a link, without the manifest and the
bundle's snapshot directories. The result is a hand-written target in every respect: it reads shared
runbooks and sibling targets live, and a run holds it through the live-spec drift checks rather than
a bundle reference, so the next paragraph applies to linked bundles only. The onboarding worker then
commits only that directory in the checkout that holds the catalog and pushes it to the checked-out
branch's upstream with the host's own git identity and credentials. Uncommitted changes under that
directory which the approved version was not made from, unpushed commits of the operator's own, or an
upstream that moved ahead refuse the publication; the integrator's grant follows the push, and a
transport fault leaves the task publishing and retries. The default, `storage: local`, keeps the link and stores nothing outside the
instance.

At workflow launch the engine records the bundle reference beside the spec's authority seal. Later
phases read that revision, including its repository mappings and runbooks, even if a new revision is
activated. A missing or modified bundle is refused. Target-specific references in a managed bundle
must remain inside that bundle. Legacy targets retain their existing live-spec drift checks and
shared target-runbook references.

For an existing `depends_on[].setup` such as `../service/setup.md`, onboarding checks
the integrator's research capability and resolves the target from the instance catalog.
The same bundle builder retains that
target's setup tree and helpers under `.dependencies/service`, recording its source
revision/content digest in the manifest. The runbook resolver resolves the original
reference against that retained tree. Missing setup documents are refused before a
proposal is accepted. Phase 3 and the existing dependency/fixture ledger keep their
roles; updating the live dependency cannot change this target's approved procedures.
Retaining setup files does not expand a subsequent scan's credential or source scope.

This pins target data and retained runbooks, not the engine release or all organization settings.
Deployment changes and those broader runtime dependencies need their own coordination with live runs.

## What a specification declares

| Section | What it fixes |
|---|---|
| Identity | the name, the kind of target, the product family |
| Assets | the product's components, each with its own floor and menu |
| Environments | the tiers, the stands within each tier, each asset's address on a tier, and what a run may write there |
| Exclusions | the hosts this engagement keeps out, including whole zones by `*.domain` |
| Authentication | which login methods to exercise, and which accounts — named, never spelled out |
| Source and build | which repository, and how to pin the revision actually deployed |
| Dependencies | what must be running before certain checks mean anything |
| Required checks | the floor, per asset: an identifier, the technique, the scope |
| Exploration menu | candidate surfaces worth working beyond the floor, per asset |

## Tiers, and what a run may do on each

What a run may do is decided by the rule the tier **declares**, not by what it is called:

| Rule | What it permits |
|---|---|
| `full` | build, launch, install, fix and write, within the testing doctrine |
| `controlled-write` | harmless additive writes only, on accounts and resources we own, reverted where possible |
| `read-only` | read and enumerate |

`controlled-write` exists so a finding that can only be proven by writing is not missed because of
where it lives.

**Read the rule, never the name.** A production tier commonly declares `controlled-write` and a test
stand commonly declares `full` — but the perimeter target's live, internet-facing tier declares
`read-only`. Calling it production and therefore write-capable would be exactly wrong.

Whatever the tier: never another tenant's data, never destruction, never denial of service, never a
backdoor or malware.

## Which stand a run tests

**An operator picks**, and each candidate is shown with its deployed version and deployment date —
marked unavailable where those cannot be read. Nothing is picked for them.

**A run no commit caused** — a black-box target launched by its integrator — takes the eligible stand its
inventory ranks first by `priority`.

**An external trigger has nobody to ask**, so the system ranks the stands itself:

![Which stand gets tested](../assets/stand-selection.svg)

Three things the picture cannot carry:

- A tag, a commit hash and any branch other than the repository's default branch each name **one
  exact version**. Only the default branch means "whatever is deployed now".
- `integration.autonomous.eligibility` labels are matched against **each stand's own labels**, so a
  hand-listed inventory can take out one stand and leave the rest. Where the inventory is resolved
  dynamically every candidate carries the target's default labels, and the same rule then gates the
  target as a whole. The integrator's registered `stand_confirmation` authorisation stands in for the
  approval an attended run gets from a person.
- The mainline relaxation needs the mirror to name its own default branch; where it cannot, the
  exact-version rule applies instead. It reaches only stands that share the branch's history, and the
  winner may sit ahead of the head **or on a release line cut off it** — so a verdict from a mainline
  trigger is not by itself a statement about mainline, and the result's own `relation` and `fallback`
  say which stand answered. A tier the run **builds locally** has no deployed stand to rank at all:
  the one local instance is the requested version, so any ref the target advertises is taken — and its
  eligibility labels still exclude it exactly as they would a deployed stand.

### Which source the run then reads

| The specification pins | The run reads |
|---|---|
| source from the running deployment | the chosen stand's own deployed revision — under the mainline fallback this differs from the ref that triggered the run, by design |
| a branch tip | that branch, not the stand's revision |
| nothing resolvable | the source-pin gate opens |

At that gate an attended run asks its operator. An unattended run stops — unless its registered
policy says `source_pin.on_failure: continue-caveat`, in which case it continues and every
source-supported conclusion carries the caveat. The default is `abort`.

## The scenarios

The kind of target selects a scenario, and the scenario decides what the run gains on top of its
common phases. Adding one is adding a package, so treat these as what ships today rather than a
closed set.

| Scenario | The target | What it adds |
|---|---|---|
| **Source-driven** | a known product with source and a pinnable build | pin the build and refuse to proceed silently if the pin fails; read the diff since the last run; re-test confirmed findings against production |
| **Black box** | a deployed target described only by operator- or recon-supplied facts — one URL or a set of hosts, subdomains and addresses per tier | no source, no build, no diff — version identification becomes fingerprinting, and the attack surface beyond the declared assets comes from reconnaissance |
| **Network perimeter** | an organisation's internet-facing estate, not one product | discover the asset pool afresh, measure it from outside rather than from this machine, slice it by what has been covered least recently; the floor is generated from the selected assets |

The black-box and perimeter scenarios also **hide the target-source directory from their own
sessions** — a verdict about what an outsider can reach has to be reproducible without the code. See
[Trust boundaries](../security/trust-boundaries.md#the-boundary-inside-the-trusted-account).

Its slice also stands down from any host another target already tests in its own runs, so it spends
itself on surface nothing else covers. "Already tested" comes from that target's own autonomous
inventory, not from what a tier is called: a production tier its runs are dispatched against counts; a
production tier that only ever receives a cross-validation of a confirmed finding does not, because
nothing there exercised that host's service surface. One file per run — the perimeter coverage ledger
— names the hosts stood down from and the target each was left to.

Where a scenario has source, it lives under one directory: `source-target/` — the clones and their
out-of-tree build directories. One root rather than one name per repository is what lets a single rule
cover target source: what is never committed, and what a session may not read. A repository location
that is absolute, or that climbs out of that root, is refused rather than resolved.

## The floor and the menu

- **The floor** — every required check the run was budgeted for must end it with a verdict; a missing one
  fails the run. The budget outranks the floor (below). This is the only mandatory part of testing. It is
  declared on each asset, so a run tests each address only with the checks that apply to that component; a
  check that reads an artifact rather than a host is declared once for the whole target.
- **The menu** — not audited, but not optional: a deep run works all of it, a light run a rotating
  slice, so coverage moves over time instead of repeating.

Rows past the run's check budget are deferred, and the next run starts with the ones tested least
recently. Both exist to guarantee a minimum, and both are surpassed on a good run. The checks a target declares
are the ones somebody already thought of; the interesting findings are usually the ones nobody listed.

## The specification is not a scratchpad

**No secrets.** An account is named in the spec; its password or token lives only in the credentials
store on the machine. The spec can therefore be read, reviewed and diffed freely.

`auth.accounts[].credential_ref` binds an account to an exact existing key in that
store, including a key returned by onboarding registration. It contains no credential
value. The shared account resolver uses this key for launch readiness and authenticated
checks; it neither copies nor renames the stored record. The account's `tier` still
selects its environment. Without this optional binding, existing `ref@environment`
and target-scoped `ref` resolution remain in effect. Onboarding accepts explicit
bindings only to credentials present in the external store.

**A run does not edit it.** If a run hits a problem because the spec says something wrong, that is a
finding to report, not a file to adjust — a run that can edit its own definition of what to test can
always be made to pass. The one exception: the non-secret descriptor (`description`, `provisioned`,
`role`) on an account row **that already exists**. Adding a row is refused like any other edit.

### What the engine enforces by itself

A closed set of spec facts authorises a run, and is frozen at launch:

- where it may reach — including the `schema_urls` a target declares for arming — and how hard
- whether it may run unattended
- which credentials it resolves, and where it presents them
- which source it reads, at which commit, by which build commands
- which scenario answers for it, and which checks the audit holds it to

Change one and the run stops before source is prepared and before the snapshot is armed, and fails at
the audit — whichever it reaches first. A protected path covers everything under it; adding or
removing a list item counts, and so does declaring one of those keys empty where it was absent.

Two limits, because neither is visible from the set itself:

- **It compares specs, not configuration.** `schema_urls` and `repos` are overrides. A target
  declaring neither inherits the organisation's from `dast/config/org.yaml`, which this comparison
  never sees — so the URLs actually fetched, and which clone a repository name resolves to, are
  covered only where the target names them itself.
- **The rest of the spec is not compared at all.** That is why the rule above is written for a person
  to follow: `depends_on[].setup` names a runbook an agent executes end to end, and `tracker` decides
  which findings are suppressed as already known.

The set has three sources and no single listing, so read it from the machine rather than from prose:

```
dast targets authorising-paths <target>
```

Name the target — the bare form prints every scenario's fields at once.

## Build and runtime preparation

### Research and mechanical execution

The onboarding agent owns application research: interpreting sources and responses,
finding authentication flows and dependencies, deriving fixture requirements and check
applicability, authoring target-specific recipes, and explaining gaps. The engine owns
authorization, isolated execution of those recipes, durable operation identities,
credential/artifact storage, conflict handling, formal validation and publication.

Onboarding agrees the account roles, environments and tenant relationships with the
operator while the conversation is available. It may register and verify basic
research accounts, storing their real credential references. Deferred acquisition
uses `auth.setup`, delivered with the existing shared account procedure to Phase 1.
An essential account is marked `required: true`; missing required operator-supplied
access refuses launch, while self-service accounts retain the existing Phase 1 gate.
Metadata-only records or empty secret values do not satisfy credential availability.
The shared credential-field vocabulary belongs to the credential store and is also
used by redaction. Availability is not proof of successful login or the expected role.

Fixture population is performed by the scan. Onboarding authors and obtains approval
for its preparation contract: inputs, reuse/create procedure, outputs, identity and
ownership postconditions, and cleanup. It does not execute that population merely
to make the onboarding proposal appear ready. Unresolved account requirements are
questions for the operator; planned fixture creation is work for scan Phase 3.

An agent researches through the host tools and can optionally request a typed operation
with resource references and a versioned recipe.
It does not implement locking, whole-store JSON edits, process supervision, publication
or retry bookkeeping in its prompt. The engine returns observations and receipts;
when interpretation or a changed recipe is needed, the agent reasons about those
results. The engine does not infer business roles or select adequate test coverage
from an HTTP status or a successful build exit. Formal validity and research quality
are different requirements. `dast onboarding work` drives durable research turns,
questions, typed preparation requests and validated proposals. Its lease covers the
whole turn, including host research and optional preparation execution. Cancellation, deletion
and withdrawn access end that authority at once.

A message the operator sends during a turn reaches the running session after its current
command. `run/session_messages.py` carries it for any job and any model backend: the job's
owner supplies an inbox, the transport writes its messages to the session's stdin and
reports back when the client takes each one up. Onboarding's inbox is the conversation
itself, and `claimed_input_revision` records how much of it research has read. Attachments
and settings are fixed when a turn starts, so the session is asked to save its work and
return `continue`, and the next turn starts with them. An answer given before everything was
read is kept in the conversation; it neither becomes the proposal nor starts a preparation,
and the next turn takes up the rest. Such a message does not stop a preparation that has
started. The operator's stop does, ending the task does, and so does stopping the worker; the next worker recovers
its recorded outcome, or stops it for good when an attachment it needs is gone. Scan jobs supply no inbox.

The operator can also stop the work under way without ending the task. The same inbox tells the transport, which
sends the client its own interrupt request and reports the turn as interrupted rather than answered; a client that
does not end the turn within the grace is stopped. The task then waits for the operator, with no time limit and
without holding the worker; a message they have already sent starts the next turn at once. That turn continues the
stopped session (`run/stopped_session.py`, for any job) with the current packet and the messages since the stop. It
starts a new session from the notes and drafts when there is none to continue: the client no longer has the
conversation, the stop found a preparation running or no turn at all, or the worker died before the stop settled.
A preparation that was running is stopped too: its
receipt says so, and what it already changed outside stays changed. An answer that was complete before the stop
reached the session stands.

The researcher receives the current scenario's
schema from the same Pydantic model the engine validates, rather than a separately
maintained schema file.

Research and scan sessions share process supervision, terminal receipts and exit
accounting. The research transport also shares `OneShotStream`, `parse_structured_result` and
`result_correction.correct_in_session` with the check runner. A schema or proposal
refusal resumes the same Claude session with the existing `build_correction_input`:
correct the refused output while retaining the investigation and its evidence.
Research keeps each target as an ordinary target directory in the task's private draft
directory, which survives between turns; its answer names the directory and carries no file
contents. Two more files live beside them: `proposal.yaml`, what the operator
reads (the target, its components and checks in plain words, and the coverage gaps), without which
no proposal is accepted, and `notes.md`, what research hands to its next turn.
While research writes these files the worker keeps their outline with the task, so the
operator reads the description, components, checks and limitations as they appear, marked
as a draft. It comes from the code that builds the proposal, only without requiring
completeness; a file caught in the middle of an edit leaves the previous outline in place.
Files, launch settings and the approval exist for a finished proposal only, and an earlier
finished proposal stays in view until the next one replaces it.
`onboarding/admission.py` is the one judgement of those drafts. It reports
together the problems of the specification, accounts, tracker transport, file contents,
name ownership and access; source repositories, dependencies and the project binding are
judged through the specification, so theirs follow once it is valid.
A `PreToolUse` hook on the session's hand-in runs it (`dast onboarding check-hand-in`), so
the session edits the refused lines and hands in again without ending its turn. The worker
runs the same judgement on the result it receives, and only that acceptance makes a
proposal available for operator approval. A session that ends without handing in reports the
hook's last refusal.
If the correction is also refused, the task reports failure through its existing
retry action. Broken transport is not interpreted as an output-format correction.
The durable operator conversation remains the authority across worker restarts;
CLI session state is needed only for the correction of that research turn.

A change to an existing target starts with `dast onboarding start-draft`, which writes an
editable copy and records the revision it was taken from. A directory written or edited by
hand is kept as a revision first, so its content, committed or not, is carried into the draft and
published with it. Accounts and source archives the draft keeps unchanged stay approved. A proposal
replaces only the revision its draft was made from: when the target has changed since, the
hand-in is refused, and publication compares it again. The operator sees "new" or
"replaces" before approving.

The request explicitly selects whether publication includes a project binding.
The engine returns an incomplete or unwanted binding to research for correction.
The operator can update the request settings in the existing conversation, including
account registration and the target type. This uses the same request model as creation.
Settings compare the operator-input revision, so research progress cannot reject an
otherwise current edit. Append-only messages and new attachments accept an earlier
observed revision without overwriting concurrent input. Every new input withdraws an
earlier approval; replacements and proposal approval retain their revision
fences. DAST publishes the form and action address through
its descriptor, so AIST does not duplicate these fields or their defaults.

Initial files and credential documents can accompany the creation request. The
consumer keeps them with its unsent form fields and submits one multipart command.
The existing resource store persists their bytes and records them in the task's
creation transaction before the task becomes available to the research worker.
Retry identity covers both the input and the resource content, so a repeated
delivery returns the existing task; changed content with the same identity is
refused. Later uploads append to that same conversation and resource store; the text sent
with a file and the file are one message.

An attachment that is not what its type promises does not stop the research. A source that
cannot be extracted is given to research as received, credentials that are not a mapping of
records are not stored, and the reason is kept with the attachment for research and for the
operator. Content whose checksum changed still ends the turn, and an unreadable archive
cannot become a target's source. The operator can remove an attachment: research no longer
receives it, what it had replaced does not return, no turn starts, and the host worker deletes
the file. Every turn reads its own copies of the attachments. They are
deleted when it ends, or once a preparation that still uses them has settled; the worker's
next pass deletes what an interrupted turn left.

Credential persistence already has one host operation, `dast credentials apply`:
private stdin carries `updates` and optional `expected` mappings to the existing
installation store. The engine locks and merges records, refuses stale replacement,
and prints only a changed count. Onboarding uses this same store and host interface.
Research has the host runner's tools, inherited environment, home, project settings,
network access and existing credentials. It reads the organisation's issues, pages and
discussions through `dast lookup`, which works on every model backend, and starts without MCP servers. No task-specific grant
store or separate tool allowlist is involved. Git checkouts remain under the normal
instance source root; research can inspect their metadata and working trees.
Publication checks referenced repositories for readable commits and retains ordinary
`repos`/`sources` declarations. Sources are not copied into target bundles. A subsequent
scan performs its normal synchronization and revision pinning.

For uploaded sources, a draft maps `sources[].artifact` to an active SOURCE
attachment through `source_archives`. The engine assigns its typed `archive`
identity (SHA-256 and provenance) and retains the verified bytes under the existing
`source-target/.archives` root. No Git commit is inferred.
Approved descriptions, snapshots and change intelligence carry that identity.
Archive-only targets do not require a Git trigger or source-pin gate; the archive
alone does not establish correspondence to a deployed build or Git change history.
Source files remain instance-local, outside the history/report backup, like the
existing source checkouts. Operators migrating an instance must preserve its
source root; Git persistence of a target description does not persist its sources.

Uploaded credential JSON is consumed into task-owned records in the same
secret store; its temporary resource file is removed after the import is durable,
and it is not included among the research attachments: research is told only the references
its records are stored under. The worker also removes
cancelled or superseded credential uploads and retries interrupted post-import cleanup.
Active unconsumed inputs remain available for their intended handoff. Long-lived
host redactors notice credential-file changes and retain replaced values for late
session output. Saved credentials do not establish login or role verification;
research must verify those through the application.

Credential-import references remain with the existing resource and preparation
receipts. Replacing or removing an attachment does not delete credentials from the installation
store or alter existing runs. Secret values remain in the external `creds_path` store.
Container input and credential-output files are temporary transfers: after credential
import and durable completion, the executor removes them. An interrupted operation retains uncommitted
output for recovery rather than losing access to an account it may already have created.
After durable completion the executor also retires its stopped container and scratch
directory. BuildKit history is labelled with the operation and intent identity, then
removed with the standard history command after its scrubbed evidence is saved; raw
daemon logs are not the retained evidence. An interrupted retirement is retried from
the same receipt without repeating the external operation.

Research workspaces and preparation state are private to the host runner. Attachments
are opened as regular files without following shared-directory or file symlinks,
copied into the private workspace, and verified there before research or recipe execution.
Credential attachments are imported from verified bytes into the host store that research
can access. Preparation namespaces include both the integrator and conversation identity.

Research uses the same CLI launch policy, backend configuration and process namespace
as host scan sessions, without onboarding-specific filesystem masks. PID isolation
and the shared stop supervisor terminate detached descendants when the session ends.
Optional recipe profiles remain available for work that needs their toolchain.

The conversation belongs to no job in particular: `domain/conversation.py` keeps the messages, what was
read and what a turn reports, `run/session_messages.py` carries messages to the running session, `run/session_progress.py` reads
what that session says and does from its stream, and `gateway/conversation_view.py` describes the
conversation to a consumer. A job adds its own storage and wording.

Nonfinal text and the description of each tool call pass through the existing stream redactor into
a progress block in the conversation document. It keeps every step: what the session said, how many tool calls
followed and the description of the latest. A turn that reads an operator message
goes on in a new block below it (a block with no steps yet moves there instead), so its steps and its answer
follow what they take up; messages it has not read stay last and are marked `unread`. The session is the same
one. A message that changes the attachments or settings, and any after it, stays `unread` until the next turn,
although the running session is told of it. A new session is given a turn's answer without its steps, or all the
steps of a turn that was cut short without an answer. A stopped session that is continued is given only the
operator's messages since.

The document's `activity` has three keys. `state` is `working` or `needs_you`. `since` is when the turn
under way began, and null while none is. `detail` is the last thing the turn's session reported, or what the
operator is asked to do; it is empty when there is nothing to name. `activity` itself is null once the task is published,
cancelled or being deleted. Progress
updates do not change the action revision. The full redacted transport stream remains
in the runner's private session log; AIST presents the excerpt inline in the chat.

`DELETE /integrations/v2/onboarding/tasks/<task_id>` records an idempotent deletion
request. The task stays `deleting` until the host has stopped research, settled any
pending recipe, and removed its inputs, workspaces and DAST session logs. The existing
task lock serializes research, publication and cleanup; interrupted cleanup retries
in the worker. Already-started publication settles under that lock before cleanup.
Published targets, bindings, shared source archives and external credentials remain.
A minimal `deleted` identity and command digests prevent delayed retries from
recreating the conversation; its stored task messages and inputs are erased. Native
CLI session history remains under the CLI's configured retention policy and is not
purged by task deletion.

### Execution environments

DAST deployment targets Kali Linux exclusively: gateway, engine, host worker and
environment orchestration. Build-image userland and the application's output OS/ABI
are separate choices. The current scope is a Kali executor with OCI/BuildKit and
compatible Android emulator/device support, plus imported artifacts. A general
Windows/macOS worker framework or deployment on other operating systems is not
part of this work.

Onboarding accepts an application description without a hosted address: a desktop
client or mobile package may have no URL. This describes request intake, not a
claim that artifact-only scan launch or device readiness is implemented. Container
recipe execution is available; those complete scan and device paths remain work in progress.

AWS access is optional throughout onboarding. Research can use the host's existing AWS CLI
profiles and SSO session. Missing or expired cloud access affects only the steps and
checks that depend on it; independent source, HTTP, build and fixture work
continues. A proposal may be approved with explicit cloud-coverage limitations when
its other prerequisites are satisfied. This does not remove an existing target's
AWS binding or change an existing scan's session gate. A `discover-aws` research
decision uses existing snapshot collectors with an existing host profile. Credentials remain
in the normal host configuration. The publication boundary does not require a live AWS session.

Preparation separates source acquisition, build, application launch, account
provisioning and fixture population. An existing `build.setup` can prepare data
without compiling anything; it must not automatically become a container build.
Source-driven and black-box investigations can both consume a supplied artifact;
source provenance and correspondence to the running application are separate facts.

The onboarding handoff uses the existing scan preparation path: bundle-relative
`build.setup` and `depends_on[].setup` select the documents for Phase 3's
`environment-preparation` job. The proposal retains researched fixture procedures,
operator choices and non-secret observed identities in those documents. A later scan
rechecks the resources and returns its own `RunbookArtifact` delta through the normal
agent-result acceptance and correction path. Onboarding-created resources are
pre-existing for that scan, with `created_this_run: false`; they are not copied into
its cleanup ownership. A `full` run can complete preparation using only existing
resources with exact identities. Newly created resources still require ownership
markers and reviewed cleanup instructions.

The execution boundary has three independent inputs: a versioned recipe,
an installation-owned execution profile, and authorized task resources. Recipes
reuse Dockerfile/Compose/build-system scripts and lockfiles. Profiles declare the
executor, host OS/architecture, isolation, network/device capabilities and capacity.
An operation pins the resolved profile and toolchain/template identity; build-host
architecture, output ABI and test-runtime architecture are separate requirements.

Installed `preparation.profiles` select the image, network and optional device/capacity
settings. The OCI executor resolves the image ID, records the recipe and input
identities, creates a named container before starting it, and recovers that same
container after a lost worker result. An uncertain outcome remains distinct from a
failed or completed process. Build deadlines are optional profile/request policy,
not an inherited scan-experiment ceiling. Container roots and input mounts are
read-only; recipes use `/work` and `/output`. Selected secrets are mounted separately
at `/run/secrets/credentials.json`. `/output/credentials.json` is imported into the
existing secret store and excluded from exported artifacts. A receipt exposes
artifact hashes and scrubbed process evidence, not credential values.

Linux builds use disposable OCI environments. An optional operation `build` supplies a
standard Dockerfile, an authorized directory context, a stage and non-secret arguments.
The profile names an already configured BuildKit builder; the executor uses `docker buildx`
and does not create or weaken builders implicitly. Build networking is `none` by default;
`default` uses the operator-configured builder's namespace and egress policy. Rootless
builder deployment and network acceptance remain installation work. Credentials use
[BuildKit secret mounts](https://docs.docker.com/build/building/secrets/), never build arguments.
The image carries the operation identity and is pinned before its container is started.
A lost build response is reconciled against that image; absent proof of completion,
the same operation is uncertain and does not automatically issue another build.
The trusted executor owns
the container API; target code does not receive the host Docker socket or home
directory. Native desktop, driver, GPU and device workloads require a compatible
profile or an explicitly connected test environment; unsupported platforms remain
unavailable rather than implying another DAST deployment platform. An Android runtime must
prove ABI compatibility, boot, installation and application launch, independently
of whether APK compilation succeeded. Missing capabilities remain explicit
blockers for the affected checks. A narrower proposal needs fresh approval.

Artifacts carry immutable hashes and provenance, with resource identities and
relative output paths rather than producer-host paths. Their inputs include source
revisions, recipe/toolchain identity and build options. A new source revision cannot
reuse an onboarding artifact merely because it has the same target name. Signing
or instrumentation creates a derived artifact whose differences remain visible.
Garbage collection must retain artifacts referenced by active targets and runs.

Credentials remain owned by the installation's existing credentials store and AWS
session mechanisms. Steps receive only their authorized access; secret values do
not enter bundles, Git, display documents or cache. Shared runbooks and helpers
need an authorized, pinned dependency closure inside a managed bundle. Resolving a
sibling target's latest runbook during an existing run would break its immutability.

Preparation uses the existing task lease/revision ownership and runbook result
contract. Executor receipts reconcile external jobs after a lost connection before
retrying creation. Fixture IDs, dependency endpoints and account evidence flow
through `RunbookArtifact`; persistent onboarding resources need explicit ownership
and lifetime so a later scan cannot clean up a reused account or tenant. Onboarding
and scan preparation must share this execution boundary rather than acquire separate
build implementations. These guarantees require executor and integration tests;
request/schema tests alone do not establish them.

Ordinary scan jobs delegate recipes through their existing `waiting` result and
owned operations ledger. The host freezes the recipe, profile, admitted account
keys and resource identities, then invokes the same `PreparationExecutor` as
onboarding. Recovery adopts its receipt without minting another operation. The
managed target is exposed as the `target` resource; previous operation outputs are
addressable by operation identity. Private executor state stays outside recipe-container
and gateway mounts and runtime backups. Verified output artifacts enter the run tree.
Close jobs retain this execution path during a stop request so owned-resource
cleanup can finish. A receipt proves execution; the researcher still supplies
fixture readiness and ownership through the existing typed runbook and validation
requirements. A run never mutates its pinned target bundle.

## Source inputs for isolated run preparation

The ordinary source synchronization and snapshot phases still own repository
acquisition and revision selection. A preparation recipe can request
`source:<repository>` for a repository declared by the admitted target and recorded
in `snapshot/source-heads.json`. The engine exports that full commit and its
submodule commits into a private temporary directory, mounted read-only at
`/sources/<repository>`. It does not change the host checkout or import its dirty
and untracked files. The existing operation intent records the commit identity;
the same executor handles building, outputs and recovery.

The same typed source-input adapter exposes approved archives as
`source:<artifact>` at `/sources/<artifact>`. It verifies the archive checksum and
extracts a fresh temporary tree through the shared source extractor. Source-reading
checks and change analysis receive fresh trees in their ordinary private work
directories, so another job's edits cannot become their source input. Temporary
intake can be removed after publication without losing the approved source.

Source access remains subject to the scenario's existing read boundary. A missing
local commit or uninitialized submodule needs source preparation before the build
can proceed.
