"""How many checks one run may populate, and which of its rows fit.

The budget caps floor, exploration, change-driven work and discovery leads counted together, so the limit
outranks the floor: a run whose floor alone exceeds it completes that floor across several runs, oldest
floor work first.
"""


from dastlib import org_config, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.workflow_models import (
    is_agent_proposed_check,
)
from dastlib.run import plan_persistence as plan_persistence_mod

#: The plan sections whose rows count against the per-run budget when the room left for proposed checks is
#: measured.
BUDGET_SECTIONS = (
    plan_models_mod.PlanSection.FLOOR, plan_models_mod.PlanSection.EXPLORE, plan_models_mod.PlanSection.CHANGE_DRIVEN,
    plan_models_mod.PlanSection.RETEST,
)


def resolve_budget(target_spec, parameters, *, org_default):
    """The run's ceiling on the checks it populates, or None when nothing configures one.

    Precedence, highest first — the first that is set wins:
    1. the launch parameter `max_checks_per_run`, when the request set a positive one;
    2. else the target's own `checks.max_per_run`, when its spec sets one;
    3. else the organisation default `checks.max_per_run`, read from `org.yaml`.

    The launch parameter is the flat, self-describing form the integrator sends; the spec and org
    homes are the namespaced `checks.max_per_run` — same quantity, one under a `checks:` block.

    The number lives in exactly one place — `org.yaml` — and this module keeps no copy of it. When
    nothing configures a cap the result is None, and only the endpoint and exploration limits bound the run.
    `org_default` is passed in rather than read here because this module has no project root; the caller
    resolves it through `org_config.check_budget_default`.
    """
    override = 0
    if isinstance(parameters, dict):
        try:
            override = int(parameters.get("max_checks_per_run") or 0)
        except (TypeError, ValueError):
            override = 0
    if override > 0:
        return override
    spec_value = int(target_spec.checks_setting("max_per_run", 0) or 0)
    if spec_value > 0:
        return spec_value
    if org_default and int(org_default) > 0:
        return int(org_default)
    return None


def remaining_capacity(runs_dir, run_id, ledger, *, project_root="", spec=None, plan=None):
    """The single count of the room left for checks beyond the plan."""
    from dastlib.registry.targets import TargetSpec

    if spec is None:
        spec = TargetSpec.from_mapping(run_folder.armed_target_spec(runs_dir, run_id) or {})
    budget = resolve_budget(
        spec, IntegrationContext.load(runs_dir, run_id).parameters,
        org_default=org_config.check_budget_default(org_config.load_org_config(project_root)) if project_root else None,
    )
    if not budget:
        return None
    if plan is None:
        plan = plan_persistence_mod.load_plan(runs_dir, run_id)
    populated = sum(row.status in (plan_models_mod.PlanRowStatus.PENDING, plan_models_mod.PlanRowStatus.DONE)
                    for section in BUDGET_SECTIONS for row in plan.section_rows(section))
    populated += sum(is_agent_proposed_check(job) for job in ledger.jobs)
    return max(budget - populated, 0)


def apply_budget(*, budget, already_populated, ordered_pending):
    """Split priority-ordered pending rows into the ones this run populates and the ones it defers.

    `budget` is the ceiling on the TOTAL checks a run populates — floor and discretionary work counted
    together, so the limit outranks the floor. None (nothing configured a cap) keeps the whole
    worklist. `already_populated` is how many checks this run has already put in play (rows it resumed
    as done, leads it already handed out), so the room left is `budget - already_populated`, never
    negative. `ordered_pending` must already be in priority order (floor first, oldest floor work
    leading, then this run's drift and rotation); everything past the room is returned as
    the deferred set for the caller to settle as `deferred-rotation`; the next run's plan derives them again.
    """
    if not budget or int(budget) <= 0:
        return list(ordered_pending), []
    room = max(int(budget) - int(already_populated), 0)
    return list(ordered_pending[:room]), list(ordered_pending[room:])
