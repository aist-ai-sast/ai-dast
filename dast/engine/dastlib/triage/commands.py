"""Triage command orchestration.

Every `dast triage` subcommand. What it orchestrates is in this package — the board and the account
table — reached by importing them, so a command that adds a status and a route that adds one run the
same write. The package docstring states where this module's locations, database handle and spec loader
come from.
"""

from __future__ import annotations

import os
import re
import sys
from enum import StrEnum

from dastlib.domain.triage_models import SeedStatus
from dastlib.triage import accounts as accounts_mod, board as board_mod


class TriageAction(StrEnum):
    """The `dast triage` subcommands; the parser declares one subparser per member."""

    STATUS_LIST = "status-list"
    STATUS_ADD = "status-add"
    LIST = "list"
    SHOW = "show"
    SET = "set"
    LINK = "link"
    DUP = "dup"
    EXPORT = "export"
    IMPORT = "import"
    REFRESH = "refresh"
    BOARD = "board"
    USERADD = "useradd"
    USERLIST = "userlist"
    USERDEL = "userdel"


def _print_status_rows(db_connection):
    for key, label, color, _order_index, is_open, status_kind in db_connection.execute(
        "SELECT key,label,color,ord,open,kind FROM triage_statuses ORDER BY ord"
    ):
        print(f"  {key:16} {label:22} {color}  {'open' if is_open else 'closed':6} {status_kind}")


def _status_key(label):
    return re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")


def _add_status(db_connection, args, *, layout, load_spec):
    status_key = _status_key(args.label)
    board_mod.add_status(
        db_connection,
        key=status_key,
        label=args.label,
        color=args.color,
        order_index=board_mod.next_status_order(db_connection),
        is_open=bool(args.open),
        kind=args.kind,
    )
    db_connection.commit()
    board_mod.triage_export(db_connection, reports_dir=layout.reports_dir)
    board_mod.triage_board_write(db_connection, layout=layout, load_spec=load_spec)
    print(f"added status '{args.label}' ({status_key}, kind={args.kind})")


def _print_findings(rows):
    for row in rows:
        print(
            f"  [{row['status']:14}] {(row['severity'] or '?'):8} {row['program']:9} "
            f"{row['title'][:44]:44} {row['fid'][:24]:24} {row['jira']}"
        )
    print(f"  — {len(rows)} finding(s)  (use the id column for `triage set <id>` / `triage dup <id> --of <id>`)")


def _show_findings(db_connection, args, *, layout, load_spec):
    lookup = args.key.lower()
    for row in board_mod.triage_rows(
        db_connection, runs_dir=layout.runs_dir, reports_dir=layout.reports_dir, load_spec=load_spec
    ):
        if lookup in row["fid"].lower() or lookup in row["title"].lower():
            print(
                f"\n  {row['fid']}\n   {row['title']}\n   {row['severity']} · {row['program']} · "
                f"runs={','.join(row['runs']) or '-'}\n   status={row['status']} jira={row['jira']} "
                f"dup_of={row['dup_of']} note={row['note']}\n   report={row['report'] or '(unmatched)'}"
            )


def _ensure_status_exists(db_connection, status_key):
    if board_mod.status_exists(db_connection, status_key):
        return
    print(f"unknown status '{status_key}' — run `triage status-list`")
    sys.exit(2)


def _finding_update_kwargs(db_connection, args):
    if args.taction == TriageAction.SET:
        _ensure_status_exists(db_connection, args.status)
        updates = {"status": args.status}
    elif args.taction == TriageAction.LINK:
        updates = {"status": SeedStatus.ACTION_ITEM, "jira": args.jira}
    else:
        updates = {"status": SeedStatus.DUPLICATE, "dup_of": board_mod.resolve_fid(db_connection, args.of)}
    if getattr(args, "note", ""):
        updates["note"] = args.note
    return updates


def _mutate_finding(db_connection, args, *, layout, load_spec):
    finding_id = board_mod.resolve_fid(db_connection, args.fid)
    updated_by = os.environ.get("USER", "cli")
    updates = _finding_update_kwargs(db_connection, args)
    board_mod.triage_set(db_connection, finding_id, by=updated_by, **updates)
    board_mod.triage_export(db_connection, reports_dir=layout.reports_dir)
    board_mod.triage_board_write(db_connection, layout=layout, load_spec=load_spec)
    print(f"{finding_id} -> {updates.get('status', '(updated)')}")


def _add_user(db_connection, args):
    import getpass

    while True:
        password = getpass.getpass(f"password for {args.name}: ")
        weak = accounts_mod.password_strength_error(password)
        if weak:
            print(f"  rejected: password {weak}")
            continue
        if password != getpass.getpass("confirm password: "):
            print("  passwords did not match; try again")
            continue
        break
    accounts_mod.add_user(db_connection, args.name, password)
    print(f"user '{args.name}' added")


def _list_users(db_connection):
    rows = accounts_mod.list_users(db_connection)
    for username, is_active, created_at in rows:
        print(f"  {username:24} {'active' if is_active else 'deactivated':12} {created_at}")
    print(f"  — {len(rows)} account(s) on the board")


def _delete_user(db_connection, args):
    """Withdraw an account's access.

    Exits 2 when nothing changed, because "no such account" and "already deactivated" both leave a live
    account elsewhere that the operator believes they have just closed.
    """
    if accounts_mod.deactivate_user(db_connection, args.name):
        print(f"user '{args.name}' deactivated — the row is kept, so who once had access stays on record")
        return
    print(f"no active account named '{args.name}' — run `triage userlist`")
    sys.exit(2)


def _refresh(args, *, layout, history_db, load_spec, reindex):
    # The board is a projection of the index, so refusing to rebuild the index and then rebuilding the
    # board from the stale one would report a refresh that did not happen.
    refusal = reindex(args)
    if refusal:
        return refusal
    db_connection = history_db.connect()
    try:
        finding_count = board_mod.triage_refresh(
            db_connection, runs_dir=layout.runs_dir,
            reports_dir=layout.reports_dir, load_spec=load_spec,
        )
        board_mod.triage_export(db_connection, reports_dir=layout.reports_dir)
        board_path = board_mod.triage_board_write(db_connection, layout=layout, load_spec=load_spec)
    finally:
        db_connection.close()
    print(f"refreshed: {finding_count} finding(s) indexed + board written → {board_path}")


def cmd_triage(args, *, layout, history_db, load_spec, reindex):
    action = TriageAction(args.taction)
    if action is TriageAction.REFRESH:
        return _refresh(args, layout=layout, history_db=history_db, load_spec=load_spec, reindex=reindex)

    db_connection = history_db.connect()
    try:
        board_mod.triage_seed(db_connection)
        if action is TriageAction.STATUS_LIST:
            _print_status_rows(db_connection)
        elif action is TriageAction.STATUS_ADD:
            _add_status(db_connection, args, layout=layout, load_spec=load_spec)
        elif action is TriageAction.LIST:
            rows = board_mod.triage_rows(
                db_connection,
                runs_dir=layout.runs_dir,
                reports_dir=layout.reports_dir,
                load_spec=load_spec,
                program=args.program or None,
                status=args.status or None,
            )
            _print_findings(rows)
        elif action is TriageAction.SHOW:
            _show_findings(db_connection, args, layout=layout, load_spec=load_spec)
        elif action in (TriageAction.SET, TriageAction.LINK, TriageAction.DUP):
            _mutate_finding(db_connection, args, layout=layout, load_spec=load_spec)
        elif action is TriageAction.EXPORT:
            print("exported", board_mod.triage_export(db_connection, reports_dir=layout.reports_dir))
        elif action is TriageAction.IMPORT:
            board_mod.triage_import(db_connection, reports_dir=layout.reports_dir)
            board_mod.triage_export(db_connection, reports_dir=layout.reports_dir)
            board_mod.triage_board_write(db_connection, layout=layout, load_spec=load_spec)
            print("imported triage.json -> db (and re-exported + board)")
        elif action is TriageAction.BOARD:
            print("wrote", board_mod.triage_board_write(db_connection, layout=layout, load_spec=load_spec))
        elif action is TriageAction.USERADD:
            _add_user(db_connection, args)
        elif action is TriageAction.USERLIST:
            _list_users(db_connection)
        elif action is TriageAction.USERDEL:
            _delete_user(db_connection, args)
    finally:
        db_connection.close()
