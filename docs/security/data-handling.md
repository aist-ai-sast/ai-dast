# Data handling

Three kinds of sensitive material pass through this system, and each is handled differently.

## Our own credentials

The tokens, passwords and sessions the system uses to authenticate against the things it tests.

These live in one place — the credentials store on the machine — and are referred to everywhere else
by name. A target specification names an account; it never contains one. That is what makes a
specification safe to read, review and diff.

**They are stripped when a value is written, not when a report is rendered.** The difference
matters: redacting at render time means the secret was on disk in the meantime, in the evidence, in
the command log, in whatever got backed up. Redacting at capture means it was never written down at
all.

Every record states which happened. A record marked unscrubbed means the credentials store could not
be read at that moment — and a store that is present but unreadable stops the process at start-up
rather than letting it run in that state.

## Data belonging to the target

Whatever a check reads while testing: responses, records, sometimes real customer data.

The rule for evidence is proof, not collection. A finding needs enough to demonstrate the issue and
its severity — a schema, a handful of records, a screenshot — and not a dump. A bulk extract is not a
stronger finding; it is the same finding with more liability attached.

Deciding what of a target's data belongs in a published report is a judgement call, made per finding
by whoever writes it. It is not a pattern match, because what identifies a person in one system is
inert in another.

What a run may write is decided by the rule the environment tier declares, which is stated once in
[Targets and scenarios](../architecture/targets-and-scenarios.md#tiers-and-what-a-run-may-do-on-each).

## Findings and evidence

Reports, the command log, captured output, the run history.

**This material leaves the machine.** Persisting it to a durable repository off the box is required
of every run unless that requirement is explicitly switched off — see
[Backup and recovery](../operations/backup-and-recovery.md#persisting-is-a-hard-requirement) for the
one way to do that. What is excluded from the copy is therefore a security control rather than a
housekeeping setting. That exclusion list is what guarantees the live database file and anything
holding secrets do not travel.

**It cannot be rebuilt.** The reports and the run folders are the only record of what was found; the
history index can be regenerated from them, but they cannot be regenerated from anything. The
repository password must therefore exist somewhere other than this machine — losing it loses
everything the backup was for.

## Where each thing lives

| Material | Where | Leaves the machine |
|---|---|---|
| Our credentials | the credentials store; the ingest-token row below is the one exception | never |
| The backup repository password | the file the organisation configuration names | never — but a copy must exist off-machine |
| Certificate authority private material | on the host, created there | never; not in any onboarding bundle |
| The board's session-signing key | outside the shared tree, deliberately | never |
| A caller's token | its hash, in the index | only once, in the one-time bundle at registration |
| Findings, evidence, run history | the shared store | yes — to the durable repository, minus the exclusions |
| The text of checks grown from confirmed findings | the run's record | yes, where the organisation shares its checks — to that repository |
| The ingest token for log shipping | the credentials store; a root-only copy in the agent's environment file | never |
| Structured records | the journal | yes, while log shipping is configured — to the log platform the deployment configuration names |

The board's signing key sits outside the shared tree for a specific reason: that tree is
group-writable so three identities can share one store, and group write on a directory means its
entries can be replaced regardless of their own permissions. A signing key kept there would be
replaceable by the network-facing process.
