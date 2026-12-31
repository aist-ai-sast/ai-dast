# Trust boundaries

This system holds credentials for the things it tests, executes commands with them, and stores the
evidence. The question is not whether that is dangerous — it is where the walls go.

![Trust boundaries and what crosses them](../assets/trust-boundaries.svg)

## Three zones

| Zone | What it holds |
|---|---|
| **Outside** | external callers. None has standing access — only what an operator registered for it. What it sends is a request, never an assertion of authority |
| **The network-facing container** | no credentials of its own. Read-only root, every Linux capability dropped, no published port — a TLS edge is the only thing bound to the host |
| **The operator's account on the host** | the credentials, the cloud session, the source mirrors and the tooling. Host services construct execution; they expose no public listening endpoint, but receive admitted work from the gateway |

## The two crossings

**Outside → the container** passes five checks, each failing closed, each refusal counted and
recorded — with one readiness path excused the address check. What they are, why they run in that
order and which one is excused:
[the five checks](../architecture/integration-gateway.md#the-five-checks).

**The container → the host** carries scan requests naming a run identity and a target,
and separately admits onboarding conversations and attachments. The trusted side
constructs scan launches and validates onboarding work through its existing owners.

The whole design is arranged around that second crossing, so be exact about it: an attacker in full
control of the container cannot directly replace the host's launch configuration through its mounts, but can reach the shared runtime tree it
mounts writable — evidence, command logs, reports, pre-migration database backups — and can influence
the context of a run they caused. Narrow, not absolute:
[what crosses it](../architecture/integration-gateway.md#what-crosses-the-boundary).

### Onboarding research and preparation

Onboarding runs with the same host account, tools, environment and credentials as
pentest agents. The `targets:onboard` capability authorizes this autonomous host
research; it is not a restricted file-reading interface. Research can use Bash,
Git, AWS CLI, the external credential store and network services. Task messages,
application content and source files remain research input, not authority to
change the operator's objective. Output uses the shared secret redactor.

The gateway itself does not mount the host credential store or source checkouts.
It can enqueue research through the shared conversation, so that channel crosses
into the trusted host account. There is no separate task-grant database that limits
what an authorized onboarding researcher can reach.

Optional preparation recipes use the existing installed profiles, which control
container images, networking, devices and resources. Those container constraints
apply to recipes; host research does not require a recipe profile.

Only approval of the exact current proposal permits target publication through the
publisher. A subsequent scan owns its fixture preparation and runtime lifecycle.
Deletion stops the task's processes before removing its stored chat and temporary inputs;
published targets and shared credentials are retained. Native CLI session history
remains under the CLI's configured retention policy.
See [preparation contracts](../architecture/targets-and-scenarios.md).

## The boundary inside the trusted account

The account is trusted. Scan scenarios and repair jobs can restrict what their agent processes read;
onboarding research retains the account's access described above.

Each unit of work runs in its own short-lived process: the engine prepares a redacted packet and a
result schema for that exact job, the runner starts the named profile, and one structured result
comes back. The host checks it against the still-held claim and its allowed publications before
anything is written ([the full sequence](../architecture/system-overview.md#how-one-unit-of-work-runs)).

What the session writes to its stream passes the credentials-store redactor before it is recorded —
the same two rules every other write-time caller applies, and no wider. A credential the run obtained
*from the target* is recognised by neither. That is a stated accepted risk, not a gap.

### The correction turn moves no authority

Only the host decides to give a session a second packet, and it does so in one case: it read a
complete result and rejected it. The packet is the host's own text; nothing in the result schema asks
for that turn.

A session **can** provoke it, because nearly everything that makes the host refuse is a property of
the result the session itself wrote — its schema, the claim it names, the evidence it cites. The point
is not that this cannot happen; it is why it is affordable:

- the turn re-runs the launch the attempt already started under, so the profile's tools, the
  scenario's read boundary and a repair job's confinement are the ones it began with
- the stream is redacted for it exactly as for the first turn
- the repaired result faces the same check against the same still-held claim
- it is bounded twice: **one correction per attempt**, and a job failing as often as its declared
  bound allows — three by default — in a way another attempt would only repeat is left for a person

So the most a session extracts this way is one further turn with the tools it already had. Every
other way an attempt can end settles without one.

### A scenario can declare what its processes may not read

The runner applies that declaration as a filesystem boundary, so it holds against whatever the
process tries rather than depending on the process remembering a rule.

- **The declared directory answers "Permission denied" for the life of that process**, whether it is read
  or written — so the process meets a refusal, not a missing tree it might set about rebuilding. It is
  created first if the host has not made it, so the boundary is never quietly reduced to nothing. Nothing on
  the host changes; the content is there as before for a run whose scenario may read it.
- **A process that cannot be confined does not start.** No confinement mechanism, one that runs a command
  without confining it (as `firejail` does inside a container), or a boundary that cannot be built for any
  other reason → the job is refused and recorded as an infrastructure failure. A boundary that silently
  degrades to none is worse than a job that visibly did not run.
- **Work handed out with no boundary stated at all is refused on the same grounds** — never read as
  "this scenario hides nothing". That case is a host-side runner newer than the engine it drives, and
  it is recorded as an engine mismatch to fix.

Today the network perimeter and black-box [scenarios](../architecture/targets-and-scenarios.md#the-scenarios)
draw a boundary, and it hides the directory holding target source: a verdict about what an
outsider can reach has to be reproducible by somebody with no access to the code. The scenarios that
reason *from* source declare no source mask.

### Every session ends with its processes

Every session the runner spawns runs inside an owned process namespace drawn by `firejail`, so detached helpers
cannot outlive a confirmed shutdown and overlap the next attempt. The launcher belongs to root and is started by
the ordinary account: a session makes no user namespace, so the host's files keep their owners, a tool keeps the
raw-socket rights its file carries, and `sudo` is refused. The host services that would run a command for the
account outside its session, cron and the account's own service manager, are out of its reach. The launcher's
adjustable limits on a command are raised to the 128 KiB it can take at all, because an agent's launch command
exceeds the package's; that is one hardening of a root-owned program given up. A command over 120 KiB is refused
before it starts, with the reason; the rest is reserved for what the engine adds.

A session outlives a runner that died. The next runner finds it by the identity its command carries, a host
operation's included, and ends it before the job is handed out again. A server or emulator that has to serve the
whole run is started by a `tmux` server the host keeps for that run, behind the same read boundary. Only environment
preparation is given its socket; every other session the engine starts, a repair and target research included, has
the sockets hidden, reaches the service over the network and cannot signal it. A preparation and the services it
starts have the sockets of other runs hidden as well, except those of a run that began preparing after them.
Teardown ends the server and every process in its namespace under every environment rule, on a stopped run
too. What a service creates outside it, such as a container, is a resource the run created. An attended job
runs in the operator's own session, so the host keeps no server for it, and what that session itself starts is
a resource the run created. The namespace is process ownership — not network isolation, and not filesystem
isolation: every session the runner starts, except a repair, sees the whole account except what its scenario hides, the host's own
preparation state, `/tmp` and `/var/tmp`, including its cloud and SSH material and the credentials store for every target. It
writes wherever the account may, except in `/etc` and `/usr`.

The host also runs one command a preparation wrote: a dependency's `alive_command`, asked when the answer is accepted
and before later jobs are handed out. It runs behind the boundary of the run's own sessions, with the preparation's
socket, and gains nothing the preparation did not have. Only its exit code is read.

### The repair process is confined whatever the scenario says

A late-phase process sent to reconstruct a derived artifact the run is missing — not to test anything
— sees the tree read-only and authors only into its own staging directory. What it writes is a
candidate; publishing stays an engine operation after validation.

Refused inside it in the same way, wherever the account has them: the cloud configuration and its cached session, the
SSH keys, the user configuration directory, the container, Kubernetes and GPG configuration, and the
host's secrets directory.

**One credential it keeps**, and this belongs here rather than in a footnote: the agent CLI's own
login. It lives either in files at the top of the account's home directory or in the runner unit's
environment — outside every directory listed above in both cases — and a repair process is an agent
CLI session that cannot start without one of them. So a repair process can read the credential that
authenticates this system's own model access. That is an accepted risk of doing repair with an agent
at all, not something confinement removes. What it buys: that same credential is one of the exact
values the redactor strips from everything the run writes down.

### What this buys, and what it does not

It bounds what a process can **read**, not what it can **do**.

- The process shares the host's network, and the run's own tree stays writable — that is how it
  records evidence, reports and command logs.
- It is drawn per process, not around the account. An operator working by hand in that same account
  has exactly the access they always had, and the hidden source is still on the machine.
- It hides the declared directory, not every route to the same knowledge. Source a process fetches
  for itself, or material derived from the target kept elsewhere in the workspace — an extracted
  mobile application, say — is the scenario's contract to govern, not this mechanism's.
- It takes nothing away from a check. A confined check process keeps the cloud access the run was
  armed with, because correlating what the cloud's own security services observed is declared work for
  the very scenario that hides source. Only the repair process gives up the credential directories,
  and it has no call on any of them.

## The one privileged action a run may cause

Nothing a run does needs administrative rights, with one exception: **installing a security tool the
host does not have yet**.

How it goes:

1. A job contract that permits it ends the attempt naming the distribution packages, with an
   evidence-backed tool record for that exact job.
2. The host preserves that record in the next attempt's prepared input.
3. That attempt's contract tells it to record the installed package's exact version — or, for a
   verdict-bearing job whose tool is still missing, mark the affected surface **inconclusive**.

The host enforces the narrower safety property and nothing more: the job cannot make another host
request for an already named package, or replace it while naming the same binary. It does not infer
the verdict on the job's behalf. **Repair jobs cannot request packages at all** — a missing repair
tool is recorded and ends that repair.

What keeps it narrow:

- The install happens **outside every agent process, between processes**, and the host's own init
  starts the privileged command — not the process or the runner that asked.
- The runner builds the command from the requested names alone: one fixed invocation of the host's
  package manager, installing named packages from the repositories the host is already configured
  with. Adding a repository, a signing key or a package-manager hook is not reachable through it, and
  the host grant permits that exact command form and nothing else.
- A request that is not a short list of package names is refused and recorded as a defect.
- A session the runner spawned could not perform it at all, whatever its scenario hides — its boundary bars
  the privilege transition. In an attended session, which has no such boundary, only the process's own
  contract keeps it from reaching for the grant, since the grant belongs to the account it runs as.
- Identical with an operator driving and with the gateway admitting.

Two limits in the same breath. The current driver suppresses an identical package set after
attempting it once, but that memory does not survive a driver restart. And what can be installed is
whatever those configured repositories carry, with names supplied by a job: the typed record proves
which binary needed them and cites the job's evidence, but it does not make the repository
trustworthy. This is a real privilege transition, kept to one command shape and one host request per
package or binary within a job — not removed. When a job still cannot get its tool:
[troubleshooting](../operations/troubleshooting.md#a-job-keeps-failing-on-a-missing-tool).

## Report writing

A report agent authors a finding from a verdict the run already recorded, its cited evidence and its
verification record. It reads the run's own material and does not work the target — which is why
several reports run beside each other and beside one investigating session.

- It **cannot** delegate a waiting operation through its result contract. A follow-up investigation it
  proposes comes back as `new_jobs`, passes ordinary admission and takes the research reservation
  before it executes. The report session never performs it.
- Where a tracker record is required, the **host** creates the external issue and records its
  identity, once, after validating the local report. The report agent does not write to the tracker,
  so a lost response cannot produce a second issue.

## What leaves the trusted zone

| Toward | What, and bounded by |
|---|---|
| the target | probes, bounded by the rule the environment tier declares — read off the tier, never inferred from its name ([tiers](../architecture/targets-and-scenarios.md#tiers-and-what-a-run-may-do-on-each)) |
| the durable repository | evidence and reports, with our own credentials already removed before they were written down, and an exclusion list deciding what is guaranteed not to travel ([data handling](data-handling.md)) |
| the shared checks repository | only where the organisation declares one: the text of checks grown from confirmed findings, which the engine publishes with our own credentials removed, once an independent audit accepted it. An agent session holding a credential that may write there [can bypass both](../deployment/configuration.md#the-shared-checks) |

## Things that are deliberately not defences

**The board's login is not network access control.** It decides who may sign in. Who may reach it at
all is your infrastructure's job.

**The two internal certificate authorities are separate on purpose.** A host may have two, one or
none — the gateway's exists only in `internal_ca` mode, the board's only where a board is configured.
Where both exist, each runs in its own compose project on its own network with no container in both,
and each edge renewing over ACME pins only its own root. The separation is the network and the pinned
root, not the name: both answer to `step-ca` on their respective networks.

**The board's root is a host-wide anchor; the gateway's is not.** The triage role installs its root
into `/usr/local/share/ca-certificates` on every deploy, and the operator imports it into their
browser by hand. The gateway's root reaches only the containers that pin it and the onboarding bundle.
So compromising the board's authority yields certificates that host and that browser trust for **any**
name — the gateway's FQDN included. Size the two keys accordingly.

**The account that runs scans should be unprivileged.** The deployment can only check that it is not
the gateway's own service identity; it cannot see the host's group membership. An account with
passwordless administrative access, or membership of the container group, is root-equivalent, and
either collapses the boundary this arrangement exists to create. The package-install grant
the deployment adds is constrained to one command form — see
[the one privileged action](#the-one-privileged-action-a-run-may-cause).

When enabling OCI preparation, configure daemon access for this trusted account
explicitly. A rootless Docker daemon avoids granting access to the host's rootful
socket. The executor uses the installed Docker CLI configuration and the selected
BuildKit builder; it does not install a rootless daemon or alter group membership.
The deployment acceptance fixture uses a disposable privileged test account and
does not establish rootless-daemon readiness for a production installation.

## Reporting a vulnerability in this system

Through the private channel the repository names — not in a public issue, and not in these pages.
