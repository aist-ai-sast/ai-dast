"""Pure assembly of typed check plans."""

from __future__ import annotations

from dataclasses import dataclass, field

from dastlib import kernel as kernel_mod
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.artifact_models import TrackerSyncStatus


@dataclass(frozen=True)
class Worklist:
    """The rows of one plan build, by the section each belongs to."""

    tracker_status: TrackerSyncStatus
    floor: list = field(default_factory=list)
    explore: list = field(default_factory=list)
    retest: list = field(default_factory=list)
    change_driven: list = field(default_factory=list)


def build_check_plan(*, run_id, target_name, run_type, resolved_target, worklist: Worklist):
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
        tracker_status=worklist.tracker_status.value,
        floor=worklist.floor,
        explore=worklist.explore,
        retest=worklist.retest,
        change_driven=worklist.change_driven,
    )
