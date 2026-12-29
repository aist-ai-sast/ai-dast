# Ship a new revision

Updating a host that is already running. Placeholders are resolved in
[Configuration](configuration.md#placeholders-used-in-these-pages).

Agent sessions run from the runner's own engine checkout, not from what a release ships, so move that
checkout first. With no unfinished run on the host, a stopped or paused one included, check out the revision
there and run `git submodule update --init` in it: a check library older or newer than its engine loses the
checks whose arguments the engine does not know. An instance that
[shares its checks](configuration.md#the-shared-checks) moves on from that commit by itself before its next run.
First run `git -C .claude/commands/checks fetch origin` there, then
`git -C .claude/commands/checks log --oneline HEAD --not --remotes=origin`: commits it lists exist only on that host, so
push them to a branch of the checks repository and offer them for review before the submodule moves.
Run no `dast` command from the moved checkout until the release
has finished: it would migrate the shared database before the release takes its backup.

```bash
deployment/deploy release --config <config> \
    --known-hosts <known-hosts> \
    --bundle-output <bundle>
```

This ships the code as it stands in your working tree, rebuilds and restarts the stacks, and leaves
the machine's own toolchain and Docker's settings alone — those are properties of the machine, not of the
revision. A `provision` that includes `os` sets them
([what happens to Docker](install.md#4-install)).

Onboarding on a compatible model backend needs an acceptance that covers messages sent while research works and
stopping it. When the backend was accepted by an engine without either probe, run `dast model-check --acceptance` as the runner account
after the release. Until then research turns stop with the name of the missing probe; scans keep the acceptance
they have.

Add `--only gateway`, `--only triage`, `--only backup` or `--only logs` to touch one component. Narrowing does not
weaken anything: every refusal below still applies.

## What a release refuses to do

Each of these stops the release rather than guessing.

**A dirty working tree.** The host records which revision it is running. Shipping uncommitted
changes would leave that marker naming a commit that is not what is actually deployed, and the
record would be wrong from then on.

**A scan running on the target.** The question is asked of the host, not of the controller, because
the controller cannot know. A release restarts the service that launches scans; the run itself
continues, but the restarted service ends every session in flight and hands its job out again
([how](../security/trust-boundaries.md#every-session-ends-with-its-processes)), so
the release declines to proceed. If the host cannot be asked at all, that is also a refusal — not an
assumption that nothing is running.

**Moving the host backwards.** A release whose revision does not descend from the host's current one
is refused, because that is far more often an accident than an intention. Deploying a revert is a
real thing to want, so it has its own flag:

```bash
deployment/deploy release --config <config> --known-hosts <known-hosts> \
    --bundle-output <bundle> --allow-rollback
```

**A session launcher older than the proven one.** Every session runs behind `firejail`, and the base role
names the oldest version it accepts. Where the host's APT source is pinned to a snapshot without it, move
`apt_snapshot_date`, reconcile the exact package pins with the new snapshot and run `provision` first: a
release does not change the host's sources.

## Checking before and after

```bash
deployment/deploy status --config <config>
```

Shows what revision the host is on and how the working tree differs from it. Run it before a release
to see what you are about to change, and after to confirm the change landed.

```bash
deployment/deploy check --config <config>
```

Validates the configuration and the playbook without touching the host at all. Worth running after
any configuration edit, and it is cheap.

## Rotating the integration token

Token rotation is opt-in and deliberate — it never happens as a side effect of a release. Turn the
rotation setting on, release the gateway component, import the new bundle into the consuming system
immediately, and turn the setting back off once that system reports itself connected.

To withdraw a caller's access without discarding its history, revoke its identity on the host and
disable the integration on the far side.

## Rolling back

Release the previous revision with `--allow-rollback`. Database migrations do not run backwards, so
if the previous build cannot read the current schema, leave the stack down and restore the database
from the backup taken before the migration — see
[Backup and recovery](../operations/backup-and-recovery.md).

An engine without the operator-message or operator-stop probe cannot read an acceptance recorded with it, and the release checks
the acceptance first. On a compatible backend accepted since those probes exist, move the runner checkout back, run
`dast model-check --acceptance` from it as the runner account, and then release. This is the one `dast` command to
run before the release: it does not migrate the database. An engine that predates `firejail` confines its probes
with `bubblewrap`, which a host first provisioned by a later one does not have: install that package first.

The deployed code revision and an approved target bundle are separate identities. Releasing or
rolling back the engine retains the runtime catalog, onboarding dialogue, grants and run data.
Compatibility with those persisted contracts still needs checking when choosing an older engine.

### Onboarding host research and chat progress

Install an AIST admin UI that supports inline research progress and task deletion
before enabling those features in the DAST worker. Remote task deletion appears only
when DAST advertises that action. Progress is optional conversation-message metadata;
deletion uses the existing document action contract.

Restart the host worker with the selected engine so research processes from the prior
deployment stop before another turn begins. Conversations with a retired task-access
projection remain readable; existing credential records, source checkouts and published
targets remain in their current owners. The obsolete
access database is no longer consulted.

Proposal checks persist their configuration once; their display columns are derived
on read. Existing proposal digests and approvals remain valid.

Release an integrator that renders the onboarding document before the engine that sends
it: a consumer without one of the block kinds in `required_renderers` disables the form.

An engine without support for this proposal representation (structured limitations,
explanations of components and checks, `withheld_files`, `proposal_refused`), a draft shown during research
(`outline`), what research has read of the conversation (`input_revision`, `changes_inputs`), an attachment's
`problem` or `removed` state, persisted progress steps, a turn reported in several messages (`continued`)
or cut short (`interrupted`), a stopped turn or task (`stopped`, `stopped_session`),
`deleting`/`deleted` task states or an unfinished publication's `activated_targets`
cannot read those records. The last one is gone once that publication completes or its
task is deleted, so settle unfinished publications before rolling back. Stop the worker and gateway before restoring a
compatible pre-upgrade onboarding database backup; account for publications made
after that backup separately. Do not start an older worker against newer task
records or remove progress fields by hand. Rolling back AIST's UI alone does not
change the DAST process or storage lifecycle.
