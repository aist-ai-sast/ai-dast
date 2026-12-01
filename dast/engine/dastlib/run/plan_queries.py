"""Read-only plan ranking and status projections."""

from pydantic import ValidationError

from dastlib.domain import plan_models as plan_models_mod


def ranked_explore(target, *, load_spec, history_db):
    target_spec = load_spec(target)
    if not target_spec:
        return [], {}
    exploration_skills = target_spec.explore_skills()
    if not exploration_skills:
        return [], {}
    connection = history_db.connect()
    try:
        rows = connection.execute(
            "SELECT cr.check_id, MAX(r.run_date) FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
            "WHERE r.target=? AND cr.check_id LIKE ? GROUP BY cr.check_id",
            (target, plan_models_mod.EXPLORE_ROW_PREFIX + "%"),
        ).fetchall()
    finally:
        connection.close()
    last_tested = {
        check_id.removeprefix(plan_models_mod.EXPLORE_ROW_PREFIX): run_date for check_id, run_date in rows if check_id
    }
    return sorted(
        exploration_skills,
        key=lambda skill: (last_tested.get(skill, "0000-00-00"), skill),
    ), last_tested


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
