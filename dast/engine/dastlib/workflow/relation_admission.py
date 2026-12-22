"""Whether an asset an agent proved related joins a run's engagement: one judgement for every way one arrives.

An agent's terminal result and the operator's `workflow-add-scope` both ask it, so a host the engagement
excludes is refused the same way whichever door it comes through.
"""

from __future__ import annotations

from dastlib.registry import targets as targets_mod
from dastlib.scenarios import base as scenarios_base_mod, registry as scenarios_registry_mod
from dastlib.workflow import facts as facts_mod


class RelationUnjudgeable(ValueError):
    """No spec authorises the run, so nothing can say whether a related asset is inside its engagement."""


def judge_related_asset(runs_dir, run_id, *, asset, seed=None, also_admitted=()):
    """`(accepted, because)` for `asset`, proved related to this run from `seed`.

    Judged against what the run may reach: the engagement it was armed with, the relations it accepted, and
    `also_admitted` — relations accepted earlier in the same result, not yet persisted. Refused, in this
    order: an asset the engagement excludes (`AgentEngagementBoundary.exclusion_of`); a `seed` this run has
    not admitted (`None` when the caller names no seed); anything the run's scenario refuses. Raises
    `RelationUnjudgeable` when no spec, or no scenario this engine implements, authorises the run, and
    `targets.EngagementSpecUnreadable` for a spec that cannot be read.
    """
    entry = facts_mod.engagement_boundary(runs_dir, run_id).exclusion_of(asset)
    if entry:
        return False, f"excluded from this engagement by the target's exclude entry {entry!r}"
    permitted = (
        *facts_mod.engagement_assets(runs_dir, run_id),
        *facts_mod.accepted_relations(runs_dir, run_id),
        *also_admitted,
    )
    if seed is not None:
        seeded, why = scenarios_base_mod.asset_is_within(str(seed), permitted)
        if not seeded:
            return False, f"seeded from {seed!r}, which this run has not admitted: {why}"
    spec = targets_mod.engagement_spec(runs_dir, run_id)
    if spec is None:
        raise RelationUnjudgeable(f"run {run_id!r} has no spec authorising its engagement yet")
    try:
        scenario = scenarios_registry_mod.scenario_for(spec)
    except scenarios_registry_mod.UnknownScenario as unknown:
        raise RelationUnjudgeable(str(unknown.args[0])) from unknown
    return scenario.accepts_related_asset(spec, asset=asset, discovered=permitted)
