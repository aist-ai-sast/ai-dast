# Backup and recovery

The run history, the evidence and the reports exist in exactly one place on the machine, and that
place is not in version control. The durable repository is their only copy off the box.

## What is backed up, and when

The whole runtime tree — run folders, the history index, the rendered reports — is snapshotted to
the durable repository as the final step of publishing a run. No timer drives it: it happens because
a run happened.

The index is copied consistently rather than copied. Taking a live database file while something is
writing to it produces a torn copy that looks fine until you need it, so a consistent snapshot is
written first and that is what gets stored.

An exclusion list decides what stays out — the live write-ahead file, and anything holding secrets.
That list is a security control, not a tidiness setting: evidence leaves the machine, so what is
excluded is what is guaranteed not to.

## Persisting is a hard requirement

The sync exits with a failure, and the run reports failure, if:

- the backup tool is not installed
- the repository is unreachable
- its password cannot be read
- the exclusion list is missing
- the repository does not list the snapshot that was just written

The last one is the important one: it is the difference between "the command succeeded" and "the
data is there".

A non-zero result here means the evidence never left the machine. Treat it as blocking — install
what is missing, make the password readable, and run it again — rather than as a warning to note and
move past.

**Blocking for you, not for the run.** A sync that fails between two waves of checking is recorded as a
failed required job and the run carries on into verification and reporting. The run cannot then read as
clean, and the closing publish attempts the push again — but the findings it already has get verified,
written up and handed over, instead of being lost to a storage fault that left every byte of the evidence
intact on disk.

**There is one way to turn this off**, and it is worth knowing precisely because everything above
says there is not. Setting `DAST_REQUIRE_DURABLE` to `0` lets each of those conditions print what went
wrong and the run carry on regardless. The failure message advertises the variable itself. If you are looking at a run
that finished with no snapshot behind it, check that variable before concluding the gate is broken —
and treat a run made that way as a run whose evidence exists in one place only.

## Checked before a run, not at its first push

The push walks the whole runtime tree in one pass, so one entry it cannot read fails the push and the gate
treats the whole run as unpersisted. `dast selftest` answers that before the run reaches its checks — it is
the run's Phase 2, so Phase 1's restore and source sync have happened, and the run does not advance past it
when the answer is no. It reports four things about the host, in this order:

- the exclusion list can be read. Without it the push refuses outright, and the check below would lose the
  patterns that tell a deliberately-unreadable path from a broken one;
- a repository location, a password file at that path and the backup tool are configured. Neither the
  repository's reachability nor the password's readability is probed here, so either still surfaces at the
  first push;
- everything the push would walk is readable by this process — directories and the files inside them, symlinks
  excepted, since the push archives the link rather than reading through it — honouring the exclusion list, so
  an excluded entry is not expected to be readable and one that is neither excluded nor readable is named in
  the failure, up to the first five with a count of the rest;
- this process holds every group the tree grants access through that this account is a member of, which is
  the one fault the tree's own permissions cannot show: a session opened before the account joined the group
  keeps the group set it started with, so the fix there is a new session rather than a change to the tree.

Each row passes when `DAST_REQUIRE_DURABLE` opts the push out — the same policy the sync applies to the
same conditions.

**Not run as root, where the tree belongs to another account.** The engine refuses to start in that case: a
directory takes its creator's own group unless the parent carries setgid, so a `mkdir` by root under a parent
that lost that bit lands `root:root` — unreachable by the accounts that share the tree through neither owner
nor group, which is the state the readability check above exists to catch. The refusal reads the runtime
root's owner only, and a tree root itself owns — or one that cannot be stat-ed at all, including one that
does not exist yet — is not covered. Maintenance goes through
`sudo -u <the account that owns the tree> dast …`.

## Where the repository and its password live

Both come from the organisation configuration: the repository location, the path to the file holding
its password, and the transport settings. Per-run environment overrides exist for the occasions when
one run needs to go somewhere else.

**The password file must also exist somewhere other than this machine.** Without it the repository
cannot be read, and no amount of the backup surviving will help. A copy belongs in whatever
credential manager the team already uses.

## Checking the repository

```bash
dast verify-backup
```

Re-checks the repository against its own hashes, including a sampled read of the stored data. This
is a separate command from the sync deliberately: verifying reads, and a routine sync should never
pay a cost that grows with everything ever stored.

Run it when you suspect a gap, and before relying on the backup for a recovery.

## Restoring

```bash
dast restore
```

Materialises the history and the reports from the durable repository, checking every restored object
against its recorded hash.

To bring back a single run rather than the whole tree:

```bash
dast restore --hydrate-run <run id>
```

This deliberately leaves the history index alone — it is the partial-recovery path, for when one
run's artifacts are missing and everything else is fine.

After a full restore, replay the triage decisions and rebuild the board:

```bash
dast triage import
dast triage refresh
```

## Running a pass as part of a deployment

The backup component installs no timer — the sync happens because a run happened. Two passes are
available on demand, each an explicit variable rather than a tag, because any tag that is requested
would defeat the fact that these are opt-in:

```bash
deployment/deploy release --config <config> --known-hosts <known-hosts> \
    --bundle-output <bundle> --only backup -e dast_backup_verify=true

deployment/deploy release --config <config> --known-hosts <known-hosts> \
    --bundle-output <bundle> --only backup -e dast_backup_restore_from_snapshot=true
```

The first verifies the repository from the host. The second restores from a snapshot — use it
knowing it replaces what is there.

## Recovering the index itself

If a database migration fails, a consistent backup was taken before it ran. Stop the stack, preserve
the failed file rather than overwriting it, put the pre-migration copy in place, and release again.

The restored file must keep the shared group and group-write access. The scan runner and the board
reach the same store through that group, and restoring it as owner-only locks out the very processes
that share it.

Two things never to do: edit the migration ledger, and run an older build against a newer schema.
Migrations move forward only.
