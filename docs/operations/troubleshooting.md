# Troubleshooting

Failures that look like something other than what they are, ordered by how often they cost an hour.

## The stack looks down, but is fine

**Compose prints nothing and exits successfully.** Every service carries a profile, so an invocation
naming none selects nothing. Name the profile:

```bash
docker compose --project-directory <install root>/deployment --profile gateway ps
```

**The edge returns a TLS alert.** It answers only on the name its certificate was issued for.
Probing by IP address or short hostname fails at the handshake, which reads as a dead stack. Use the
fully qualified name, with `--resolve` if DNS does not point there yet.

**The gateway returns 401.** That is the door working. An unauthenticated request is supposed to be
refused; a connection error is the bad outcome, not this.

**The gateway keeps restarting and its log says `organisation config … cannot be read`.** The file was
replaced or its mode changed, which removed the gateway account's access. Run the release again: it restores
the access and restarts the gateway. [What the file is](../deployment/configuration.md#the-organisation-configuration).

**`docker compose logs` returns nothing.** The containers log through the journal driver, so Compose
has nothing to show. Read the journal instead, or `docker logs` against the container name — see
[Logs and metrics](telemetry.md#reading-the-records).

## Nothing is being recorded, apparently

**An empty journal query is ambiguous.** It means either no records or no access. The command line
writes to the operator's own journal; the containers and the runner write to the system journal,
which needs elevated access or membership of the journal group. Confirm you can read that journal at
all before concluding a process is silent.

**A `jq` query aborts on the first line.** These journals also carry plain-text start-up lines and
result objects of a different shape. Read with `-Rr` and the tolerant `fromjson?` so those are
skipped instead of fatal.

## Cloud access fails during a run

**The timer is healthy and the session is still cold.** A timer reports itself healthy whether or
not the command it fires succeeds. Check the unit, not the timer:

```bash
systemctl status 'aws-sso-keepalive@<profile>.service' --no-pager
```

**The profile cannot be kept warm at all.** Refreshing depends on the account's own cloud
configuration having a session block behind the profile. A plain profile without one goes cold no
matter how often the timer fires.

**A run refuses to start over a profile name.** A profile referenced but never declared is refused
rather than treated as "no cloud here". Declare it in the organisation configuration — see
[AWS access](aws-access.md).

## A release refuses

Each refusal is deliberate and named: a dirty working tree, a scan in flight on the target, or a
revision the host's current one does not descend from. See [Ship a new
revision](../deployment/release.md) for what each one is protecting and how to proceed when you mean
it.

If the host cannot be asked whether a scan is running, that is also a refusal — not an assumption
that nothing is.

A deployment also refuses, before it changes the gateway stack, while an earlier runner start still has processes
outside `dast.slice`. It names them: wait for a running scan, stop what an ended one left behind.

## A run says a process was killed for memory

The kernel ended a process that had no memory left to use. The run goes on; the session was told not to trust
an output that ends early. If it recurs, find the tool and the limit it met in `journalctl -k | grep -i oom`:

- `dast.slice` — give the host more memory or lower `dast_runner_session_capacity`;
- a preparation container — raise `memory` in its execution profile.

## The host is slow to answer over the network during a scan

`systemctl status dast-network.service` shows the limit the last deployment set. Once the scan has ended, deploy
again if the line has become slower since, or if the service is absent or failed: the deployment measures the line,
and names what went wrong when it sets no limit. It skips the measurement while the runner drives a scan, and does
not see one started by hand. To run without the limit until the next boot or deployment, stop the service.

## A change on the host disappeared

Each release re-syncs a fixed set of subtrees in the deployed code tree and deletes what those
subtrees no longer carry, so an edit made there is discarded silently. What that set covers, and what
it therefore cannot clean up, is in [Topology](../deployment/topology.md#two-areas-on-disk-with-different-owners).

This includes target specifications. Change those in the repository and deliver them with a release.

## A job is refused before it runs

**The read boundary could not be built.** A scenario that hides part of the machine from its own
sessions does not fall back to running them wide open — the job is refused and recorded as an
infrastructure failure, naming the boundary as the cause. The usual reason is a host without the
confinement mechanism, which a deployment installs but a hand-built machine may not have. The recorded error
may instead say that the command is too long, or that the instance lies under `/tmp` or `/var/tmp`, which a
session cannot reach: provisioning the host again fixes neither.

**No boundary was stated for the work.** Recorded as an engine mismatch rather than as a missing
mechanism: it means the host-side runner is newer than the engine it drives, so ship the two together.
An absent boundary is refused instead of being read as "this scenario hides nothing".

What the boundary is, and why a refusal is the intended outcome in both cases, is in
[Trust boundaries](../security/trust-boundaries.md#the-boundary-inside-the-trusted-account).

## A job keeps failing on a missing tool

How it is supposed to go, whether an operator drives the run or the gateway admitted it:

1. The attempt ends naming what it needs, stored with that job's binary, purpose and evidence.
2. The install happens between agent processes.
3. The next attempt receives that history, and its contract tells it to record the installed version
   — or, for a verdict-bearing job whose tool is still unavailable, settle the affected surface as
   **inconclusive**.

The host does not derive that verdict. It does enforce one thing: a job may make only **one** host
request per package or binary. A repeated request is a contract error and triggers no second install.

**Repair jobs are the exception** — they cannot request host packages at all. A missing repair tool is
recorded and ends that repair instead of entering this path.

The runner's journal separates the likely causes because it logs the packages it installs, the text
of an install that returned non-zero, and an install it had to cut short — see
[Logs and metrics](telemetry.md#reading-the-records).

- **No repository this host is configured with carries the package.** The journal shows the install
  failing. Nothing on the host will change until the package is available or a different one is named.
- **The install itself failed** — the host's grant to the scanning account absent or not matching, or
  the package manager refusing. The journal shows it, with the reason.
- **The retry simply ran ahead of the install.** The journal shows that sequence. The retry's
  contract requires it to record that surface as inconclusive, naming the package
  rather than claiming it was tested. Nothing is wrong with the host; the next run over that surface
  has the tool.
- **The job requested the same package again.** The stored tool history makes this a refused result,
  not a second install. Inspect why the attempt ignored its prepared history; if the first install did
  not supply the binary, leave the surface inconclusive and repair the host separately.
- **The install never ran, because the request was malformed.** Anything other than a short list of
  package names is refused, and the journal carries no install line at all. The run records it as a
  contract defect against the job that asked, which is where the fix belongs.
- **The install started and did not finish.** A package fetch that hangs is cut by the run's
  long-operation backstop after a day, and the journal says it did not finish rather than that it
  failed. Check the host can reach its package repositories before installing it separately or
  starting another run.

Where the tool is genuinely missing, install it by hand in the one form the grant permits:

```bash
sudo /usr/bin/systemd-run --pipe --wait --collect --quiet \
  /usr/bin/apt-get -o DPkg::Lock::Timeout=-1 install -y -- <package...>
```

That is one fixed command form, spelled exactly: every word before the package names is what the grant
allows, so an altered flag or order is refused rather than run.

## A source-driven run refuses with "not a git checkout"

The message names a path under `source-target/`, and the clone is not there: after an upgrade, a host
whose target clones still sit at the project root hits this on every source-driven run. The engine
resolves every clone under that one directory, so move each one into it — the clone keeps its own
remote and history:

```bash
mkdir -p <project root>/source-target
mv <project root>/<clone> <project root>/source-target/
mv <project root>/<clone>-build <project root>/source-target/
```

An out-of-tree build directory is a *sibling* of its clone rather than a child, so it needs the second
move of its own; skip that line where the clone has no build tree. Left at the project root it is no
longer ignored, which makes the working tree dirty and the next release refuse.

## A run fails its audit

That is the audit working. It names which of its conditions did not hold; the conditions themselves
are listed in [Findings and evidence](../architecture/findings-and-evidence.md#what-the-audit-checks).

The fix is to supply what is missing — re-test the check, record an honest "not tested" with its
reason, write the missing report. Do not publish around it: a clean-looking result from a failing
audit is worse than no result.

## The run could not be persisted

The evidence never left the machine, so the run is not finished. Install what is missing, make the
repository reachable and its password readable, and run the sync again. See [Backup and
recovery](backup-and-recovery.md).
