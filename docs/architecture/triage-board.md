# Triage board

The board is where findings get worked through after a run. It is an editor and an index on top of
the rendered reports — it never produces a report, and nothing it does changes what a run concluded.

## Three ways to the same state

The triage state — a finding's status, its notes, its links, whether it duplicates another — lives
in one place, and there are three ways to reach it.

| Route | When it is the right one |
|---|---|
| The board in a browser, behind a login | reviewing a batch of findings, from another machine |
| The command line on the host, with no server running | scripted or one-off changes, and any time the board is down |
| The static mirror of the board | reading findings when nothing is running at all |

The first two act on the same live state and are immediately consistent with each other. The third
is a rendered copy refreshed when a run publishes, and it is the copy that travels with the durable
backup — so the last known triage state survives the machine.

## What a person does here

Set a finding's status, add a note explaining a decision, link it to a tracker issue, mark it as a
duplicate of another finding. Inconclusive leads are on the board too, hidden behind a toggle by
default so they do not crowd out confirmed findings — but present, and findable, which is the whole
point of recording them.

## Access

Accounts are held by the board itself, with hashed passwords, and are managed on the host. Adding an
account, listing who has access, and withdrawing access all take effect immediately, because the
board reads the account state on every request rather than trusting a session issued earlier.

Withdrawing access clears the account's active flag rather than deleting it. The record of who once
had access is worth keeping, and it is not rebuildable from anything else.

Network reach is a separate matter and belongs to your infrastructure — the board handles who may
log in, not who may connect. It is served over HTTPS using a certificate from a private internal
authority, because the hostname it answers on is internal and no public authority can issue for it.

## After a loss

If the machine has to be rebuilt, the order is: restore the runtime tree from the durable
repository, replay the portable triage state into the index, then rebuild the board from it. The
reports come back because they were backed up; the triage decisions come back because they were
exported alongside them.
