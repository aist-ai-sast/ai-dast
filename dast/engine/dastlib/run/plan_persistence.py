"""Atomic publication of a plan and its matching run-state generation."""

from dastlib import run_folder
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


def publish(runs_dir, run_id, plan, run_state):
    """Write check-plan first and run-state second under their lifecycle lock."""
    with lifecycle_mod.transaction(runs_dir, run_id):
        store_plan(runs_dir, run_id, plan)
        lifecycle_mod.atomic_store(
            run_folder.run_state_file(runs_dir, run_id),
            run_state.model_dump(by_alias=True, exclude_unset=True),
        )
