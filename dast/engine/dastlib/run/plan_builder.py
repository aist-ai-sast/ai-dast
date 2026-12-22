"""Pure assembly of typed check plans."""

from dastlib import kernel as kernel_mod
from dastlib.domain import plan_models as plan_models_mod


def build_check_plan(
    *,
    run_id,
    target_name,
    run_type,
    resolved_target,
    tracker_status,
    floor_rows,
    explore_rows,
    regression_rows,
    change_driven_rows,
):
    """Build one plan without reading or writing run state."""
    return plan_models_mod.CheckPlan(
        version=1,
        run_id=run_id,
        target_name=target_name,
        run_type=run_type,
        tier=resolved_target.tier,
        target_host=resolved_target.target_host,
        env_rules=resolved_target.env_rules,
        generated_at=kernel_mod.now_iso(),
        built_at=kernel_mod.now_iso(),
        tracker_status=tracker_status,
        floor=floor_rows,
        explore=explore_rows,
        regression=regression_rows,
        change_driven=change_driven_rows,
    )
