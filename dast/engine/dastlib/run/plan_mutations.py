"""Plan mutation, gate-degradation, coverage, and run-state commands."""

from __future__ import annotations

import os
import sys

from dastlib import (
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import (
    plan_models as plan_models_mod,
)
from dastlib.domain.workflow_models import JobStatus
from dastlib.run import lifecycle as lifecycle_mod


def mark_row_done_by_check_id(runs_dir, run_id, check_id):
    """Mark the plan row whose id is `check_id` done, whichever section holds it.

    False when there is no plan or no such row.
    """
    if not check_id:
        return False
    with lifecycle_mod.transaction(runs_dir, run_id):
        return mark_row_done_by_check_id_unlocked(runs_dir, run_id, check_id)


def mark_row_done_by_check_id_unlocked(runs_dir, run_id, check_id):
    """Mark a plan row while the caller holds the lifecycle transaction."""
    plan_path = run_folder.check_plan_file(runs_dir, run_id)
    if not os.path.exists(plan_path):
        return False
    plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(plan_path, {}))
    matched_row = next((row for row in plan.all_rows() if row.id == check_id), None)
    if not matched_row:
        return False
    matched_row.status = plan_models_mod.PlanRowStatus.DONE
    matched_row.updated_at = kernel_mod.now_iso()
    lifecycle_mod.atomic_store(plan_path, plan.model_dump(by_alias=True, exclude_unset=True))
    return True


def cmd_plan_mark(a, *, runs_dir):
    plan_path = run_folder.check_plan_file(runs_dir, a.run_id)
    if not os.path.exists(plan_path):
        print(f"plan-mark {a.run_id}: no check plan found at {plan_path}")
        sys.exit(2)
    with lifecycle_mod.transaction(runs_dir, a.run_id):
        plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(plan_path, {}))
        section_rows = plan.section_rows(a.section)
        matched_row = next((row for row in section_rows if row.id == a.id), None)
        if not matched_row:
            print(f"plan-mark {a.run_id}: no row id '{a.id}' in section '{a.section}'")
            sys.exit(2)
        matched_row.status = a.status
        matched_row.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(plan_path, plan.model_dump(by_alias=True, exclude_unset=True))
    print(f"plan row -> {a.section}:{a.id} = {a.status}")


#: The one place the ledger's job vocabulary meets the plan's row vocabulary.
_SETTLED_ROW_STATUS = {
    JobStatus.CANCELLED: plan_models_mod.PlanRowStatus.OPERATOR_CANCELLED,
    JobStatus.DELAYED: plan_models_mod.PlanRowStatus.OPERATOR_DELAYED,
}


def apply_job_dispositions(runs_dir, run_id, jobs):
    """Project operator tombstones onto their plan rows, inventing no verdict and no coverage."""
    settled = {
        row_id: (_SETTLED_ROW_STATUS[job.status], job.disposition_reason)
        for job in jobs
        if job.status in _SETTLED_ROW_STATUS
        for row_id in job.plan_rows
    }
    if not settled:
        return
    with lifecycle_mod.transaction(runs_dir, run_id):
        path = run_folder.check_plan_file(runs_dir, run_id)
        plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(path, {}))
        if _settle_rows(plan, settled):
            lifecycle_mod.atomic_store(path, plan.model_dump(by_alias=True, exclude_unset=True))


def _settle_rows(plan, settled):
    """Apply each row's settled status and reason; return whether the plan changed."""
    changed = False
    for row in plan.all_rows():
        if row.id not in settled:
            continue
        status, reason = settled[row.id]
        if row.status != status:
            row.status, row.rationale, changed = status, reason, True
    return changed
