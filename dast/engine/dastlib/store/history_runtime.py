"""Runtime operations over run history."""

from __future__ import annotations


def ordered_runs(db_connection):
    return [row[0] for row in db_connection.execute("SELECT run_id FROM runs ORDER BY run_date, created_at")]


def cmd_list(_args, *, history_db):
    db_connection = history_db.connect()
    try:
        rows = db_connection.execute(
            "SELECT run_id,run_date,stand,run_type,type_basis FROM runs ORDER BY run_date DESC, created_at DESC"
        ).fetchall()
        print(f"{'RUN_ID':40} {'DATE':12} {'STAND':22} {'TYPE':6} BASIS")
        for run_id, run_date, stand, run_type, type_basis in rows:
            open_finding_count = db_connection.execute(
                "SELECT COUNT(*) FROM finding_status WHERE run_id=? AND status IN ('open','regressed','new')",
                (run_id,),
            ).fetchone()[0]
            print(
                f"{run_id:40} {run_date:12} {(stand or ''):22} {(run_type or ''):6} "
                f"{type_basis or ''}  (open/new findings: {open_finding_count})"
            )
    finally:
        db_connection.close()
