# Install a new host

Standing up a machine that has nothing on it yet. Placeholders in these commands are resolved in
[Configuration](configuration.md#placeholders-used-in-these-pages).

## Before you start

Have these in place, because the deployment checks for them and stops rather than working around
them:

- a reachable host, x64, Kali or another Debian-family system, with non-interactive administrative
  access for the account you connect as
- DNS pointing at the host for each name an edge will serve, and an address on a named interface to
  bind to
- the account that will run scans already present on the host and already logged in once as itself —
  to the agent CLI, and to any cloud session it needs
- the password for the durable backup repository
- where the system disk is small, a data disk mounted at its own mount point (for example
  `/srv/dast-data`, by an fstab line on the disk's UUID). Name it as `dast_data_root` in the
  configuration: the deployment then bind-mounts `/opt` and the runner home from it, points Docker's
  data at `<data root>/docker`, and fails if any of them ends up anywhere else. The toolchain under those two takes tens of gigabytes.

  On a host where `/opt` or the runner home already holds data, the deployment does not move it. It
  stops and prints the copy step for that path instead; the same holds for the data of a Docker already
  running there. Do that copy once, with the runner stopped
  and the runner account logged out:

  ```bash
  systemctl stop dast-runner.service
  mkdir -p <data root>/opt && rsync -aHAX --numeric-ids /opt/ <data root>/opt/
  mv /opt /opt.pre-data-disk && mkdir /opt
  ```

  For the runner home, do the same with `<data root>/runner-home`. Then provision again. Delete the
  `.pre-data-disk` copy once the provision has passed.

## 1. Write the configuration

```bash
deployment/deploy init-config --output <config> --probe <user>@<host>
```

This asks what it needs and writes one file describing the whole deployment. `--probe` reads facts
from the target over SSH — its interfaces, its addresses — so the answers can be checked rather than
typed blind.

Keep the file outside the repository. It names hosts and addresses, and it holds no secret: the
certificate authority password, the session-signing key and the integration token are all generated
on the host and never leave it.

## 2. Have the SSH agent ready

```bash
eval "$(ssh-agent -s)"
ssh-add <deploy key>
```

The playbook runs in a container and authenticates through the agent socket, so an agent must be
running in the shell you deploy from.

If the target is the same machine you are deploying from, it still needs to be reachable over SSH,
because inside the container `localhost` means the container:

```bash
deployment/deploy setup-ssh --bind-address <the host's routable address>
```

## 3. Check without touching anything

```bash
deployment/deploy check --config <config>
```

This validates the configuration and the playbook. Unknown settings, unassigned or wildcard
addresses, missing interfaces, relative paths, malformed allowlists and impossible TLS combinations
all fail here — before the host has been modified at all.

## 4. Install

```bash
deployment/deploy provision --config <config> \
    --known-hosts <known-hosts> \
    --bundle-output <bundle>
```

Where this changes Docker's settings, it restarts Docker. Run on the host it provisions, the command itself runs in a
Docker container and ends at that restart: run it again.

This installs all five components. In order, it validates the configuration and the facts it read
from the host, installs the container runtime and creates the persistent identities and directories,
installs the reviewed source and builds the pinned images, applies any pending database migrations
after taking a consistent backup, validates the TLS material and starts the stacks, creates the
integration identity without rotating any existing token, proves the result by making an
authenticated request against the running edge, and finally writes the onboarding bundle.

## 5. Hand over the bundle

The bundle is written with owner-only permissions and carries a one-time token, the gateway's
address, and the public certificate material needed to trust it. Nothing private to the certificate
authority is in it.

Import it into the system that will be starting runs. Do not paste it into a ticket, a chat or a
log.

## 6. Confirm

```bash
deployment/deploy status --config <config>
```

Then work through [Verify a deployment](verify.md), which checks each part in turn and explains the
one healthy-looking failure that is easy to misread.
