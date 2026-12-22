"""Atomic publication of a plan and its matching run-state generation."""

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.run import lifecycle as lifecycle_mod


def store_plan(runs_dir, run_id, plan):
    """Write the check plan exactly as a run publishes it — the address and the dump in one place.

    Separate from `publish` because a plan is also written where no run state accompanies it, and a
    second spelling of the dump produces a file the readers of this artifact do not see the same way.
    """
    lifecycle_mod.atomic_store(
        run_folder.check_plan_file(runs_dir, run_id),
        plan.model_dump(by_alias=True, exclude_unset=True),
    )


def load_plan(runs_dir, run_id, *, read=kernel_mod.json_file_or_default):
    """The run's check plan as written — the one reader of the artifact. A missing or unreadable file reads
    as an empty plan; `read` is the caller's loader when it holds the run's lifecycle lock."""
    payload = read(run_folder.check_plan_file(runs_dir, run_id), {}) if run_id else {}
    return plan_models_mod.CheckPlan.model_validate(payload if isinstance(payload, dict) else {})


def load_built_plan(runs_dir, run_id):
    """The check plan `plan-build` materialised for this run, or `None` when it has not run
    (`CheckPlan.is_built`)."""
    plan = load_plan(runs_dir, run_id)
    return plan if plan.is_built() else None


def publish(runs_dir, run_id, plan, run_state):
    """Write check-plan first and run-state second under their lifecycle lock."""
    with lifecycle_mod.transaction(runs_dir, run_id):
        store_plan(runs_dir, run_id, plan)
        lifecycle_mod.atomic_store(
            run_folder.run_state_file(runs_dir, run_id),
            run_state.model_dump(by_alias=True, exclude_unset=True),
        )
