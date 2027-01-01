# The DAST integration gateway

The component AIST talks to. This document is the gateway's own detail — its runtime boundary, its
config keys, the onboarding bundle, the host-side scan runner, and recovery. How a deployment is run
at all is in `deployment/README.md`, and there is exactly one way:

```bash
deployment/deploy provision --config <cfg> --known-hosts <kh> --bundle-output <bundle.json>
deployment/deploy release   --config <cfg> --known-hosts <kh> --bundle-output <bundle.json>
```

A release ships the reviewed tree and runs the checksum-tracked SQL migrations. It does NOT run a data
migration over the durable reports tree, and this revision ships none: the tree that held them is
retired, and a release now removes it from hosts that still carry it
(`dast_gateway_retired_app_trees`). What that costs is measurable rather than asserted here: a stored
sidecar carrying the retired `prod_note` key validates with `prod_status == ""` — it states no production
verdict, which is what it always meant — and `tests/unit/test_finding_models.py` holds that as the
contract. Count what a given tree holds with

    grep -rlc '"prod_note"' "$DAST_REPORTS"/*/ | wc -l

and read any value it finds: a value no conversion would turn into one of the three production verdicts
is one the migration would not have recovered either. No count is kept in this file, because a measured
number here goes stale on the next run and the next reader cannot tell. Shipping one again means adding its tree back to
`dast_gateway_app_trees`, dropping it from the retired list, and documenting it in
this deployment guide — an operator then runs it by hand right after the release that
ships it. Right after, because it imports the engine beside it and so cannot run before the release,
and because until it has run the tree it migrates is read by everything in its old shape.

`provision` is the first install and any change to the machine itself; `release` ships a new revision
to a host already provisioned.

**A revision that adds a host-interpreter package needs nothing extra.** `apt_tools_required` is the
engine's own import graph, and its install task carries the stack tags, so a release installs it before the
gateway role's import check — which runs late, after the tree is synced and the stack rebuilt. The rule that
puts it on both cadences is stated at `site.yml`'s `roles:` block. Should that check ever fail anyway, the
revision marker is the play's last task, so `deploy status` still shows the host on the previous revision
until a release completes. Add `--only gateway` to either to touch just this component. There is
no shell installer, no host-Python fallback, and no separate release command — a host-local
`deploy-gateway-release` existed and was removed: it repeated this role's build → migrate → up →
restart → probe sequence, so the two could disagree, and running it skipped every refusal
`deploy release` performs.

## Runtime boundary

`dast-gateway`, Caddy, and (for `internal_ca`) step-ca run in one Docker Compose project. The
gateway runs as UID 10001, has a read-only root filesystem and application mount, drops all Linux
capabilities, and writes only its runtime, backup, and service-home mounts. It has no published
port. Caddy reaches `dast-gateway:8771` on the private bridge and is the only container publishing
`dast_gateway_bind_address:<dast_gateway_edge_port>` (443 by default). No service uses privileged
mode, host networking, or the Docker socket.

The service-home mount is the explicit boundary for Claude and AWS state. Bootstrap any required
Claude/AWS credentials as the configured service identity; never copy them into the image or
configuration. The pinned Kali image contains the gateway dependencies and approved baseline CLI
tools. A target-specific run still fails closed when a required credential or tool is absent.

`internal_ca` runs a private step-ca and lets Caddy obtain the leaf through ACME.
`provided_certificate` validates certificate lifetime, FQDN, and matching key before the edge is
started. An optional CA bundle supports a private provided chain. Private keys never enter the
AIST onboarding bundle.

## Prerequisites the playbook cannot create

- An x64 Kali or Debian-family target reachable by the configured SSH hostname.
- Non-interactive `sudo` for the approved bootstrap account.
- DNS for `dast_gateway_fqdn` and an assigned `dast_gateway_bind_address` on the named interface.
- Approved gateway CIDRs, targets, and autonomous policy.
- `dast_runner_user` already logged in once on the target as itself: `claude login` (or
  `ANTHROPIC_API_KEY` exported for that user) and, for every profile in
  `dast_gateway_aws_sso_profiles`, `aws sso login` against an `sso-session`-backed profile.
  Ansible cannot do either of these interactively, so the role checks them up front and refuses
  to proceed — not a warning, a hard stop — rather than finishing "successfully" with services
  that cannot actually authenticate.
- The restic repository password, for the `backup` component, for the same reason.

Provisioning installs Docker Engine and Compose v2 and rejects unsupported versions. Persistent
runtime/backup/service-home files belong to the non-interactive service identity; credential and
onboarding directories are root-only. Secret files and bundles are mode `0600`.

## Config keys

Copy `deployment/examples/deployment.yml` outside Git, or let `deployment/deploy init-config` author it.
The accepted keys are defined by `deployment/roles/dast_gateway/meta/argument_specs.yml`:

- `dast_gateway_host`, `dast_gateway_ssh_user`
- `dast_gateway_fqdn`, `dast_gateway_bind_interface`, `dast_gateway_bind_address`
- `dast_gateway_tls_mode`, `dast_gateway_port`
- `dast_gateway_edge_port`, normally `443` — the host-published TCP port for the HTTPS edge.
  Set a different port (e.g. `8443`) when `443` on the bind address is already taken by another
  TLS front end on the same host (a co-located triage server, for example). The container-internal
  port stays `443`, so the in-network health/ping probes are unaffected; import the gateway into
  AIST as `https://<fqdn>:<edge_port>` when it is not `443`
- `dast_gateway_install_root`, `dast_gateway_service_user`
- `dast_gateway_runtime_root` — where `history.db`, `runs/` and `reports/` live. One store: point it
  at the tree the scans actually use, and the role adopts what is there rather than taking ownership
- `dast_gateway_integrator_name`
- `dast_gateway_allowed_cidrs`, `dast_gateway_allowed_targets`
- `dast_gateway_autonomous_policy`
- `dast_gateway_rotate_token`, normally `false`
- `dast_gateway_aws_sso_profiles`, normally empty
- `dast_gateway_max_concurrent_runs`, normally `1` — shared SQLite history, git mirrors, and the
  AWS SSO session mean this bounds real contention, not just a nice-to-have; raise it only if the
  host can actually sustain that many scans at once
- `dast_runner_session_capacity`, normally `5` — maximum independent agent sessions within one run;
  it does not increase the number of independent DAST runs, and it does not let two investigating
  sessions overlap: the research reservation admits one session that works a target at a time, so
  this bound governs the contracts exempt from that reservation — reports, repairs and the two skill
  reviews — which run beside it and beside each other.
  The engine persists the same value in the run execution policy and still serializes jobs with a matching
  opaque concurrency key. Raise it only after sizing the scanning host; it is not a model time/turn limit.
- `dast_host_reserved_cpus`, `dast_host_reserved_memory_percent`, `dast_host_reserved_network_percent`,
  `dast_workload_cpu_weight` — optional; what the host keeps for itself while DAST works, and DAST's CPU weight
  against the host's other work, which weighs 100. By default the cores follow the host's size, memory and
  network are 15% and the weight 20; see
  [Host-side scan runner](#host-side-scan-runner).
- `dast_runner_user`, `dast_runner_home` — the operator's own, already-existing login account
  that runs scans on the host and its home directory. Must be distinct from
  `dast_gateway_service_user`: the scan needs an authenticated Claude Code CLI and the
  operator's own AWS SSO session, neither of which the locked-down, `nologin` service
  account can hold. See [Host-side scan runner](#host-side-scan-runner).
- `dast_runner_path` — `PATH` for the runner unit and every scan session it launches. A scan resolves
  its tools through `PATH` at run time, so the runner account's own bin directories have to be on it;
  the default adds `~/go/bin`, `~/.local/bin` and the nvm node bin directory to the system directories.
  Set it when the runner account keeps its tools elsewhere, and state every such directory — a value
  here replaces the default whole. Without them an autonomous run silently loses every per-user tool
  install that an interactive run of the same scenario has.
- `dast_runner_project_root` — the host engine checkout used by scan and onboarding workers.
- `dast_runner_instance_root` — optional data root for this installation's targets, sources and
  organisation configuration; defaults to `dast_runner_project_root`. Credentials still use the
  external `creds_path` configured by that organisation. Both workers load the same `runner.env`.
  The gateway mounts target descriptions, bundles, schema and non-secret organisation configuration
  read-only. It sees approved publications without a code release or restart.
  `dast-onboarding.service` is enabled when `dast_gateway_capabilities` includes `targets:onboard`.
- for `provided_certificate`: `dast_gateway_certificate_path`,
  `dast_gateway_private_key_path`, and optional `dast_gateway_ca_bundle_path`

Unknown keys, wildcard/unassigned addresses, missing interfaces, relative install paths, root
service identities, malformed CIDRs/target names, and invalid TLS combinations fail before target
mutation. Provider policy validation runs again before integrator creation.

## What a gateway provision does, in order

Run from a reviewed revision. The controller image may run on ARM for `deploy check`; the real target
remains x64.

1. validates config and target facts;
2. installs Docker and creates the persistent identity/directories;
3. installs the reviewed source with `rsync --delete` over a fixed set of subtrees, and builds the
   pinned gateway image;
4. runs backup-aware checksum migrations in a one-off gateway container;
5. validates TLS in a one-off container and starts the private Compose stack;
6. creates/reconciles the named integrator without implicit token rotation;
7. performs an authenticated exact `/integrations/v2/ping` TLS probe;
8. atomically writes and fetches the mode-0600 onboarding bundle.

The bundle contains only `bundle_version`, `gateway_url`, public `ca_bundle`, `contract_major`,
`integrator_public_id`, `server_fingerprint`, and the one-time `token`. Import it through AIST
Organization → Integrations. Never paste it into logs or tickets.

## Target definitions belong to the instance

The gateway mounts the instance's target declarations and published target bundles independently
of the engine application tree. Onboarding publishes approved revisions through the target catalog;
adding a target does not require releasing the engine. Instance storage may remain local or use the
configured optional Git persistence.

Application subtrees listed in `dast_gateway_app_trees` are installed with `rsync --delete`.
Edit those files in the reviewed engine checkout, because a release overwrites host edits inside
them. Instance target storage is prepared without replacing its existing contents.

## Inspecting the running stack

```bash
docker compose --project-directory <install_root>/deployment --profile gateway ps
docker compose --project-directory <install_root>/deployment --profile gateway \
    logs --tail=200 dast-gateway caddy-gateway
```

`--profile gateway` is not optional: every service in the merged compose template carries a
`profiles:` key, so an invocation naming none of them selects nothing and exits 0.

## An autonomous run is the same run as an interactive one

Why that is so, and what it means for a caller, is in
[docs/architecture/integration-gateway.md](../../docs/architecture/integration-gateway.md#an-unattended-run-is-the-same-run).
Two host-side consequences it does not carry:

- The gateway and the runner exchange files through the spool (`<runtime_root>/runs/<run_id>/`),
  while the session reads and writes `dast/runtime/runs/<run_id>/` in the working tree. The runner
  bridges the two — integration context in, cooperative-stop sentinel mirrored, AIST result back out
  — so the paths `scenario-autonomous.md` names are the paths that actually exist.
- `dast_gateway_max_concurrent_runs` bounds the gateway side only: do not start an interactive run
  while an autonomous one is live.

## Host-side scan runner

The gateway container never executes a scan — it is the network-facing component, read-only
root, no capabilities, no Docker socket. A scan needs the opposite: the operator's AWS SSO
session, an authenticated Claude Code CLI, git mirrors, and real network tooling. `dast-runner.service`
carries that half, running as `dast_runner_user` (never root, never the gateway's own
`dast_gateway_service_user`) directly on the host:

```bash
systemctl status dast-runner.service --no-pager
journalctl -u dast-runner.service -f
```

Both host services run in `dast.slice` with everything they start, detached processes included; the engine
also creates its preparation containers and builds there. The slice leaves the host two cores (one below
eight, none below four) and 15% of its memory, and yields CPU to the host's other work. It sets no CPU quota
and no ceiling per session or command.

`dast-network.service` keeps 15% of the line free, each way: the traffic of the interface that holds the host's
default route stays under the rest, and every connection gets its turn, so a login stays responsive while a
scanner fills the line. It covers containers too, in the slice or outside it. A deployment of the gateway measures
the line with `librespeed-cli`, which contacts a public LibreSpeed server; the limit then stays, across reboots
too, until the next one. While the runner drives a scan the line is not measured and the limit stays as it was;
end a scan started by hand before deploying. When the limit cannot be set, the deployment names the reason and
goes on without one. The limit is on speed: it does not bound how many connections a scan opens.

Outside the slice, and so without a reserve of cores and memory for the host:

- a container a session starts with `docker run` itself, and a package installation;
- a build on a BuildKit builder that is a container of its own, unless the operator created it with
  `--driver-opt cgroup-parent=dast.slice` (`/dast.slice` where Docker uses the `cgroupfs` driver);
- preparation where the runner account's Docker is rootless, or did not answer during the deployment: the
  deployment says so, and the next one asks again;
- any session an operator starts by hand.

When the kernel kills a tool for memory, the service keeps running and a scan session is told that the output
may be incomplete; so does the result of a delegated operation, a preparation container's only when it ran to
its end. Sessions share the count, so one may be told of a neighbour's kill. An onboarding session is told only
about its preparation containers. Nothing reports a kill inside an image build, a container a session starts
with `docker run` itself, or a package installation.

The gateway and the runner hand work off through files under `<runtime_root>/runs`
(`dastlib.host_run_spool`) — the gateway publishes a run identity and target name, the runner picks
it up, asks the workflow engine for atomically claimed work and supervises up to
`dast_runner_session_capacity` independent sessions before recording the exit status. Both sides run as different Linux users, so the role
creates a shared `dast-spool` group containing `dast_gateway_service_user` and `dast_runner_user`,
and the `runs/` directory is setgid with group read/write so either side can create files in a
directory the other one owns; `dastlib.host_run_spool` also `chmod`s each run directory explicitly
after creating it, so this does not depend on either process's umask happening to be permissive.
`dast_runner_user` must already exist on the target host — the role does not create it, since it
has to be a real, interactively-logged-in-at-least-once operator account, not a fresh system user.

The role only checks that this account is distinct from the gateway's own `dast_gateway_service_user`
— it cannot see the target host's group/sudoers state and does not verify that `dast_runner_user`
is unprivileged in any stronger sense. Pick an account that is **not** in the host's `docker` group
and has no passwordless `sudo`; either would be root-equivalent and defeat the isolation this split
is for.

## AWS-backed targets

List profile names in `dast_gateway_aws_sso_profiles`. The role installs a 20-minute timer that
runs `aws sts get-caller-identity` as `dast_runner_user` directly on the host — not inside the
gateway container, which has no `~/.aws` and cannot have one (its filesystem is read-only and it
never holds operator credentials). The interval stays under the one-hour SSO access-token lifetime
so the cached token is never left expired between ticks.

The unit's `ExecStart` needs an absolute path, and that path differs per install method — the AWS
CLI v2 bundle installs `/usr/local/bin/aws`, a distro package `/usr/bin/aws`. The role discovers it
on the host and stops the deploy if no AWS CLI is there; set `dast_gateway_aws_cli_path` only to pin
a specific one. Naming a path that does not exist on the host makes the unit fail `203/EXEC` on
every tick while the timer still reports as healthy, so the session quietly goes cold instead.

Log in as that same user once to seed the session:

```bash
sudo -u <dast_runner_user> aws sso login --profile <profile>
systemctl list-timers 'aws-sso-keepalive@*'
```

The timer can refresh an existing portal session, not extend its hard lifetime — and only because
the SSO refresh token lives under an `sso-session` block in that user's own `~/.aws/config`; a
plain profile without one cannot be kept warm this way (see the preflight check for this).
Autonomous runs fail closed when policy requires AWS and the cached session is unavailable.

## Rotate the integrator token

The procedure is in [docs/deployment/release.md](../../docs/deployment/release.md#rotating-the-integration-token).
The host-side detail it does not carry: the flag is `dast_gateway_rotate_token`, and the pass is
`deployment/deploy release --only gateway`.

To revoke access without deleting history, execute the provider CLI in a one-off container and
disable the AIST integration:

```bash
sudo docker compose --project-directory <install_root>/deployment --profile gateway \
    run --rm --no-deps dast-gateway \
    python /opt/dast/current/dast/engine/dast_engine.py integrator revoke <public-id>
```

## Database backup and recovery

Pending migrations create consistent SQLite online backups under
`<install_root>/backups/history.db.pre-migrate.<UTC>`. Checksum-tracked migrations are transactional
and forward-only.

For recovery, stop the stack, preserve the failed DB, restore a reviewed backup, then release again.
Never edit the migration ledger or place an older schema under a newer running container.

```bash
sudo docker compose --project-directory <install_root>/deployment --profile gateway down
sudo cp --preserve=all <runtime_root>/history.db <install_root>/backups/history.db.failed
sudo install -o 10001 -g dast-spool -m 0660 \
    <install_root>/backups/history.db.pre-migrate.<UTC> <runtime_root>/history.db
deployment/deploy release --config <cfg> --known-hosts <kh> --bundle-output <bundle.json> --only gateway
```

The restored file is group-owned by `dast-spool` at `0660`, not `0600` owned by the service uid: the
runner and the triage board reach the same database through that group, and a mode that excludes it
locks out the very processes sharing the store.

## Application rollback

Release the previous revision with `--allow-rollback` — that flag exists for this, since the drift
refusal otherwise stops a release that moves the host backwards. Migrations do not downgrade. If the
previous image cannot read the current schema, keep the stack disabled and perform the database
recovery above.

Let every unfinished run end first, a stopped or paused one included. A run continues on the engine that is installed, and an engine reads what
earlier ones wrote, not what later ones did: moved back mid-run, it finds none of the resources the run
recorded, so Phase 9 leaves them in place. Then move the runner's engine checkout back and run
`git submodule update --init` in it before the release: `git checkout` alone leaves the newer check library.

## CA rollover

Back up complete private-CA state and the protected onboarding bundle. Stop the Compose stack,
replace CA state through the approved secret procedure, provision again, and import the newly emitted
public CA/fingerprint before re-enabling launches. Never copy CA private material into the bundle.
For a provided certificate, replace the configured source certificate and key and release again;
hostname, key match, and at least 24 hours of validity are checked.

## ARM development verification

Do not build or converge the Kali/amd64 gateway image on an ARM Mac. Unit/contract tests run in
the normal ARM test container, and `deployment/deploy check` runs a native syntax check there. Actual
package installation, image build, TLS, health, and two-run idempotence evidence comes from the x64
target.
