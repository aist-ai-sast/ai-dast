# Deployment — what is in this directory

How to actually deploy, and why it works the way it does, is in **[docs/deployment](../docs/deployment/README.md)**:
[topology](../docs/deployment/topology.md), [installing a new host](../docs/deployment/install.md),
[shipping a revision](../docs/deployment/release.md),
[configuration](../docs/deployment/configuration.md) and
[verification](../docs/deployment/verify.md). This file is the directory's own inventory and the
exact names an operator needs at a shell.

```
deploy                        the entry point — init-config, setup-ssh, check, provision, release, status
site.yml                      the one playbook: config validation, scanning-host roles and public relay
bootstrap.yml                 the only other playbook: dast_backup against a WORKING tree on a box
                              that is not a deployment target (site.yml does the deployed tree)
inventory.yml                 the one inventory; ansible.cfg names it, nothing passes -i
ansible.cfg                   the controller's config, loaded via ANSIBLE_CONFIG in the container
group_vars/all.yml            every version pin for the os roles
group_vars/dast_gateway.yml   binds the typed config to the connection
group_vars/oob_relay.yml      binds the separate relay's SSH connection
examples/deployment.yml       the config shape init-config starts from
collect_target_facts.sh       read over ssh stdin by `deploy init-config --probe`
deployment_config.py          the typed config: unknown keys and bad values fail before the host is touched
deployment_prompts.py         the init-config question flow
ansible_result.py             parsing ansible's own output back into facts
requirements.txt              the one runtime dependency file, installed into both images
requirements.yml              the Ansible collections, pinned
requirements.lock             ansible-core and the engine import gateway_config.py needs, controller image only
execution-environment.Dockerfile   the pinned controller
gateway/                      Dockerfile, the host runner, the admin CLI the roles call
triage/                       Dockerfile and the edge's Caddyfile
roles/                        17 roles: 11 for `os`, plus dast_gateway, dast_triage, dast_backup,
                              dast_compose, dast_log_shipper, oob_relay
os-toolchain/                 why the os pins are what they are (evidence, not machinery)
```

`deploy` is the only thing meant to be run by hand. `site.yml`'s first play validates the typed
config and refuses a malformed one, but the release-safety refusals — dirty tree, scan in flight,
ancestry — live in `deploy`, so a hand-run `ansible-playbook site.yml` reaches every role without
them.

## Tags and what each selects

`site.yml` holds the scanning-host components and the separate relay; a tag selects which. `provision` runs
`os,gateway,triage,backup,logs`; `release` runs `gateway,triage,backup,logs`.

**`oob`** selects the separate public relay and is not part of either default selection. Its service
choices, organisation wiring and retention are described in [Out-of-band relay](../docs/deployment/oob-relay.md).

**`os`** — 11 roles. Strict mode uses exact APT package versions against a fixed snapshot; non-strict
mode keeps the package set but drops those version pins and uses the rolling mirror. Strict mode
defaults on for x86-64 and off for other architectures; `apt_pins_strict` can override that choice.
`group_vars/all.yml` holds the pins; `os-toolchain/` explains their provenance.

**`gateway`** — compose project `dast-integration-gateway`:

| Container | What it is | Port |
|---|---|---|
| `dast-gateway` | the API an integrator talks to (gunicorn), uid 10001, read-only root filesystem, all capabilities dropped | `8771` on the private bridge, **not published** |
| `step-ca` | private ACME CA, so the edge can hold a browser-trusted cert for an internal name | — |
| `caddy-gateway` | the HTTPS edge, the only container publishing a host port | `<bind_address>:<edge_port>` → 443 in-container |

Plus host-level units, because a scan cannot run inside the locked-down container:

- `dast-runner.service` — executes scans as `dast_runner_user`, the account holding the
  authenticated Claude Code CLI and the AWS SSO session.
- `dast-onboarding.service` — prepares target declarations, where `targets:onboard` is granted.
- `dast.slice` — holds both services and keeps cores and memory for the rest of the host.
- `dast-network.service` — keeps part of the line's speed free by limiting the host's traffic.
- `aws-sso-keepalive@<profile>.timer` — one per profile in `dast_gateway_aws_sso_profiles`, firing
  every 20 minutes, under the one-hour SSO token lifetime.

**`triage`** — compose project `dast-triage-tls`: `triage` (the findings board, `8770` internal),
`step-ca-triage` (a **separate** authority from the gateway's), `caddy-triage` (publishes
`<dast_triage_bind_address>:<dast_triage_edge_port>`). The whole role is skipped when the config sets
no `dast_triage_domain`.

**`backup`** — the restic repository password and `/etc/profile.d/dast-backup.sh`. Deliberately no
timer: the durable sync is driven by the engine, not by cron. Its two opt-in passes are in
[Backup and recovery](../docs/operations/backup-and-recovery.md#running-a-pass-as-part-of-a-deployment).

**`logs`** — Fluent Bit as a host service (`fluent-bit.service`, redirected by the drop-in
`/etc/systemd/system/fluent-bit.service.d/10-dast-log-shipping.conf`), reading the journal and pushing
this deployment's own records to the configured ingest. `dast_log_shipper_endpoint` decides which
branch the role takes: `tasks/install.yml` or `tasks/retract.yml`. What the two branches do, and what
retraction deliberately leaves behind, is in
[Logs and metrics](../docs/operations/telemetry.md#shipping-records-to-a-log-platform).

Every compose service carries a `profiles:` key, so an invocation naming no profile selects nothing
and exits 0.

## Component notes, and what owns what

These are host-side working notes, kept next to the code they describe. Where a fact is also a
reader's question, the page under `docs/` owns the explanation and these keep the exact host detail:

| Fact | Owned by | The other side keeps |
|---|---|---|
| what each gateway config key means | `gateway/README.md` | the page describes the surfaces, not the keys |
| provision order, the onboarding bundle | `gateway/README.md` | [install](../docs/deployment/install.md) links to it |
| token rotation, as a procedure | [release](../docs/deployment/release.md) | the flag name and the `--only` pass |
| an unattended run is the same run | [integration gateway](../docs/architecture/integration-gateway.md) | the spool paths and the concurrency bound |
| database recovery, CA rollover | `gateway/README.md` | [backup and recovery](../docs/operations/backup-and-recovery.md) covers the run tree, not the schema |
| board accounts, the server-less CLI | `triage/README.md` | [triage board](../docs/architecture/triage-board.md) says what the board is for |
| why an internal ACME CA | `triage/tls/README.md` | [topology](../docs/deployment/topology.md) says only that the two authorities are separate |
| the tool inventory and every `os` pin | `os-toolchain/` | — |
| where the ingest token lives, and what ships | [Logs and metrics](../docs/operations/telemetry.md#shipping-records-to-a-log-platform) | this file keeps the unit and drop-in paths |

The split is by fact, not by directory: the note keeps what an operator types on the host, the page
keeps what a reader needs to understand. Where a fact is not in this table and exists on both sides,
that is the defect — pick an owner and cut the other to a pointer rather than letting the two drift.
