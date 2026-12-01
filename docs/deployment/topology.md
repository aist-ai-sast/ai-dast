# Topology

What a deployment actually puts on the machine, and why it is split that way.

![What a deployment puts on the host](../assets/deployment-topology.svg)

## The machine you deploy from

Five things must already be present — the controller installs none of them:

- Docker
- git
- Python 3 with PyYAML, at the version `deployment/deploy` checks for first and names when it refuses
- Ansible on the path, with the collections from `deployment/requirements.yml`
- a live SSH agent holding the deploy key

The playbook runs inside a container built on the controller each time, with its own pinned Ansible.
The copy on your path resolves the role's configured paths and asks the host whether a scan is
running and which revision is deployed. Install its collections with
`ansible-galaxy collection install -r deployment/requirements.yml`; role loading also resolves
the modules used by its handlers.

The engine runs on system Python with the dependencies installed by the deployment roles.
The test and review toolchain uses the environment described in
[Container tests](../development/testing.md).

## What runs on the host

### Two container stacks, and only two published ports

Each stack — gateway and triage — is the service, a private certificate authority, and a TLS edge.
Within a stack only the edge is bound to a host port; the service is reachable only on the stack's
own private network.

Where both run with internal authorities they are separate on purpose:

- own compose project, own network, no container in both
- own state directory, own pinned images
- either can be rolled on its own with `--only`

What keeps them apart is the network and the root each edge pins — **not the name**. Both authorities
answer to `step-ca`, because that is the name each edge dials for renewal.

**They are not equal in blast radius.** Each edge pins only its own root, so neither accepts the
other's. But the board's root is also installed into the host trust store and, by hand, into the
operator's browser — so on that host and in that browser it is trusted for **any** name, the
gateway's included. Compromising the board's authority reaches further than the board; compromising
the gateway's reaches only what pins it.

### Host services

| Unit | Why it is outside a container |
|---|---|
| the scan runner | a scan needs a live cloud session, an authenticated agent CLI and real network tooling — none of which the locked-down gateway container has or should have. It runs as the operator's own account |
| the onboarding worker, when enabled | researches target proposals with the same model backend and confined execution owners; performs approved preparation operations through the engine |
| a cloud-session timer | keeps that session from going cold |
| the log shipper | reads the journal and pushes this deployment's records to the configured platform |

That account must be a real, previously logged-in operator account, not a fresh system user — and it
should have **no** passwordless administrative access and **no** membership of the container group.
Either would equal full control of the host and defeat the split this arrangement exists for.

## Two areas on disk, with different owners

**The shared store** — the run history, the run folders, the rendered reports. One copy, read and
written by the gateway, the board and any scan. That is what makes a scan started over the network
the same scan, against the same history, as one started by hand.

Three identities use it, so they share a group with group write on the directory. Where the tree
already exists — typically because it is also the operator's own working tree — the deployment
**adopts** it: adds the shared group and the access mode, leaves the owner alone. Taking ownership
would lock the operator out of their own reports.

**The deployed code** — a separate tree, owned by root, mounted read-only. It and the shared store are
siblings under one install root, which also holds the compose files, the secrets, the backups and the
service account's home. "The install root" is the whole layout, not the code inside it.

**Editing the code tree by hand is pointless.** Each release re-syncs a fixed set of subtrees and
deletes what they no longer carry, so an edit there disappears without warning. The deletion is
bounded to that set — a directory outside it is not seen and can survive a release, which is how a
stale copy of an earlier layout lingers on a live host.

Repository-managed target declarations belong to the instance checkout. Approved onboarding
proposals become immutable bundles in the shared runtime store and are activated there without
an engine release. Optional Git publication records the approved description in the configured
instance repository. Engine releases replace deployed code while retaining instance configuration,
target bundles, onboarding conversations, access grants and run data.
