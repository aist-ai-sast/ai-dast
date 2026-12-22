"""Read-only plan ranking and status projections."""

from pydantic import ValidationError

from dastlib.domain import plan_models as plan_models_mod


def last_tested(target, check_ids, *, history_db):
    """The date each of `check_ids` last carried a verdict in a run of `target`; absent means never."""
    wanted = [str(check_id) for check_id in check_ids if check_id]
    if not wanted:
        return {}
    connection = history_db.connect()
    try:
        rows = connection.execute(
            "SELECT cr.check_id, MAX(r.run_date) FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
            f"WHERE r.target=? AND cr.check_id IN ({','.join('?' for _ in wanted)}) GROUP BY cr.check_id",
            (target, *wanted),
        ).fetchall()
    finally:
        connection.close()
    return {check_id: run_date for check_id, run_date in rows if check_id}


def ranked_explore(target, rows, *, history_db):
    """`rows` (each with an `id`) least-recently-tested first, and the last-tested date by row id."""
    tested = last_tested(target, [row.id for row in rows], history_db=history_db)
    return sorted(rows, key=lambda row: (tested.get(row.id, "0000-00-00"), row.id)), tested


def plan_status_map(stored_plan):
    """Each row's status in a stored plan, keyed by section and id, for a rebuild to carry forward.

    The one tolerant reader of a stored plan: a row whose status `PlanRow` refuses is not carried, so the
    rebuilt row is decided again rather than kept in a state nothing launches or settles.
    """
    stored_plan = stored_plan if isinstance(stored_plan, dict) else {}
    statuses = {}
    for section in plan_models_mod.PlanSection:
        entries = stored_plan.get(section)
        for entry in entries if isinstance(entries, list) else ():
            try:
                row = plan_models_mod.PlanRow.model_validate(entry)
            except ValidationError:
                continue
            if row.id:
                statuses[(section, row.id)] = row.status
    return statuses
