"""Read-only plan ranking and status projections."""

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
            "WHERE r.target=? AND cr.check_id LIKE 'XPL-%' GROUP BY cr.check_id",
            (target,),
        ).fetchall()
    finally:
        connection.close()
    last_tested = {check_id[4:]: run_date for check_id, run_date in rows if check_id}
    return sorted(
        exploration_skills,
        key=lambda skill: (last_tested.get(skill, "0000-00-00"), skill),
    ), last_tested


def plan_status_map(plan):
    if isinstance(plan, dict):
        plan = plan_models_mod.CheckPlan.model_validate(plan)
    return {
        (section, row.id): row.status or "pending"
        for section in plan_models_mod.PLAN_SECTIONS
        for row in plan.section_rows(section)
        if row.id
    }
