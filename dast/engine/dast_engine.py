#!/usr/bin/env python3
"""dast-engine — the command line the whole engine is driven through.

Stores one snapshot per launch, indexes them in SQLite, computes the change report between
consecutive runs, and renders an HTML report tree. JSON run folders are the source of truth and the
history database is a rebuildable index (`reindex`); see `docs/architecture/system-overview.md`.

**This file is an entry point and nothing else.** What subcommands exist is `dastlib.cli.registry`'s
one declaration; where the locations, the store handle, the clock and the loaders come from is
`dastlib.cli.composition`'s composition root. Both are reached by import, so what this module holds is
the process's own concerns: the umask every writer shares, and the dispatch.

`dast_engine <subcommand> --help` lists what a subcommand takes; `dast_engine --help` lists them all.
"""

import os
import pwd
import sys
import time

from dastlib import current_run, observability
from dastlib.cli import composition, registry

#: What this CLI exits when it refuses to run at all: the environment is wrong, and no subcommand can be
#: attempted until it is fixed. Neither 4, which two agent contracts read from `dast decision` and
#: `workflow-add-scope` as answers of their own, nor 5, which `restore` refuses a live run with.
REFUSED_ENVIRONMENT = 6


def _tree_owner(history_dir):
    """The uid owning the runtime tree, or `None` when it cannot be read.

    Its own function so the refusal below can be exercised on a host that owns its tree: patching
    `os.stat` for that would replace it for every other reader in the process, pytest's own included.
    """
    try:
        return os.stat(history_dir).st_uid
    except OSError:
        return None


def _refuse_root_in_another_accounts_tree(layout):
    """Refuse to run as root where the runtime tree belongs to another account.

    The tree is shared through a group, and a directory takes its creator's own group unless the parent
    carries setgid — so a `mkdir` by root under a parent that lost that bit produces `root:root`, which
    the accounts sharing the tree reach through neither owner nor group. That fails the durable push for
    the whole tree until someone repairs it by hand. Where the tree IS root's own — a container, a host
    with no service account — nothing is shared and nothing breaks, so that case runs.
    """
    if os.geteuid() != 0:
        return
    owner = _tree_owner(layout.history_dir)
    if owner is None or owner == 0:
        return
    try:
        account = pwd.getpwuid(owner).pw_name
    except KeyError:
        account = f"#{owner}"
    print(
        f"dast: refusing to run as root. {layout.history_dir} belongs to {account}, and a directory root "
        "creates there carries root's own group wherever the parent's setgid bit was lost, which leaves "
        f"it unreachable by the accounts that share the tree. Run it as that account: sudo -u {account} "
        "dast <subcommand>",
        file=sys.stderr,
    )
    raise SystemExit(REFUSED_ENVIRONMENT)


def _dispatch(handler, args, runtime):
    """Run one subcommand, and record that it ran, with what outcome and for how long.

    A handler signals failure either by `sys.exit(<code>)` or by returning an exit code; both become this
    process's status, which is what an agent contract gates its next step on. What a returned code may be
    is `cli.registry.Subcommand.run`'s declaration, where the handlers are declared.
    """
    observability.bind_run(current_run.read_for_session(runtime.layout.history_dir) or "")
    logger = observability.get_logger()
    started = time.perf_counter()
    exit_code = 0
    try:
        returned = handler(args, runtime)
        # The bool exclusion is not decoration: `bool` is an `int` subclass, so a handler answering `True`
        # would exit 1 and `False` exit 0 — a status inverted from what it meant. Same shape as
        # `registry.targets.TargetSpec`'s numeric coercion, which excludes bool for the same reason.
        exit_code = returned if isinstance(returned, int) and not isinstance(returned, bool) else 0
    except SystemExit as stop:
        exit_code = 0 if stop.code is None else stop.code
        raise
    except Exception:
        exit_code = 1
        raise
    finally:
        logger.info(
            "cli.command",
            cmd=args.cmd,
            exit_code=exit_code,
            duration_ms=round((time.perf_counter() - started) * 1000),
        )
    if exit_code:
        raise SystemExit(exit_code)


def main(argv=None):
    # The runtime tree is one store for four writers — this CLI, the gateway container, the board and
    # the host runner — sharing it through a group. A file created under the default 022 umask is
    # readable by that group and writable by nobody but its creator, so the store would be shared for
    # reading and single-owner for writing, and the next cross-writer update on that file fails.
    #
    # The three services set this in their own launch layer; this CLI runs under the operator's login
    # shell, which no deployment can reach. Setting it here is what covers the fourth writer, and it
    # is the one place that states the decision rather than repeating the octal.
    os.umask(0o007)
    rows = registry.subcommands()
    args = registry.parse_args(argv, rows)
    runtime = composition.resolve_runtime()
    runtime = runtime.for_run(getattr(args, "run_id", ""))
    _refuse_root_in_another_accounts_tree(runtime.layout)
    _dispatch(registry.handler_for(rows, args.cmd), args, runtime)


if __name__ == "__main__":
    main()
