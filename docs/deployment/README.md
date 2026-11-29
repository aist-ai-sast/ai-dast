# Deployment

One command installs and updates everything: a single entry point, a single configuration file
describing the whole deployment rather than one per component, and a single playbook behind it.

The entry point is the only thing meant to be run by hand. The playbook does refuse a malformed
configuration on its own, but the refusals that protect a *running* host — a dirty working tree, a
scan in flight, a revision that would move the host backwards — live only in the entry point, so
reaching past it skips them.

| I want to | Read |
|---|---|
| understand what ends up on the host | [Topology](topology.md) |
| set up a machine that has nothing on it yet | [Install a new host](install.md) |
| ship the current code to a host that is already running | [Ship a new revision](release.md) |
| know what a setting does and where it lives | [Configuration](configuration.md) |
| confirm a deployment actually worked | [Verify a deployment](verify.md) |
| deploy the separate public callback host | [Out-of-band relay](oob-relay.md) |

Alongside these, each component keeps a working note next to its own code, holding the exact host
detail an operator types — container and unit names, recovery sequences, the provenance of each
pinned tool version. [The deployment directory's own README](../../deployment/README.md) indexes them
and says which side owns what.

## The five scanning-host components

A deployment installs five things, and any of them can be targeted on its own.

| Component | Selector | What it is |
|---|---|---|
| Toolchain | `os` | security tooling pinned to exact versions against a fixed snapshot in strict mode; non-strict mode uses the rolling package set |
| Gateway | `gateway` | the external HTTPS door, its certificate authority and edge, plus the two host units that execute scans and keep the cloud session warm |
| Triage | `triage` | the findings board, with its own separate certificate authority and its own edge |
| Backup | `backup` | what the durable off-machine copy needs in order to work |
| Log shipping | `logs` | the agent that reads this deployment's journal records and pushes them to the log platform |

The selector is what `--only` takes: `--only gateway` narrows an install or an update to that one
component, and keeps every refusal.

A first install covers all five. An update covers the last four: the toolchain is a property of the
machine, not of the code, and does not change when a new revision ships.

The separate public [out-of-band relay](oob-relay.md) uses `--only oob` and is not included in
either default selection.

The triage component installs nothing at all when the configuration names no hostname for the board.
A host that is only serving the gateway therefore needs no flag to skip it — leaving the setting
empty is the instruction.

Log shipping reads the same way, with one difference worth knowing: on a host that was already
shipping, emptying the ingest setting actively retracts rather than just skipping — see
[Logs and metrics](../operations/telemetry.md#shipping-records-to-a-log-platform).

## Two cadences

**Provision** is the first install on a machine, and anything that changes the machine itself.

**Release** ships a new revision of the code to a host already provisioned. It refuses rather than
guesses in three situations, described in [Ship a new revision](release.md).

Both take the same configuration file and the same flags. Both can be narrowed to one component
without losing any of the refusals.

## What is deliberately not automated

Some things cannot be created by a deployment, and it stops rather than reporting success without
them:

- a reachable host with non-interactive administrative access
- DNS for the names the edges will serve, and an address on the host to bind to
- the account that will run scans, already logged in once as itself — both to the agent CLI and to
  any cloud session it needs, neither of which can be done non-interactively
- the password for the durable backup repository

Each is checked up front. A deployment that finished "successfully" while leaving services that
cannot authenticate is worse than one that stopped.
