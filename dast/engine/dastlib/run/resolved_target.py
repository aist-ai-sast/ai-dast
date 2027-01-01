"""Build and persist the resolved target for a run."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.registry import targets as targets_mod
from dastlib.run import artifact_facts as artifact_facts_mod
from dastlib.scenarios import registry as scenarios_registry


def of_run(runs_dir, run_id) -> ResolvedTarget:
    """The target as this run resolved it: its snapshot, and until Phase 2 writes that, what its launch settled.

    Empty for a run that was not prepared.
    """
    snapshot = run_folder.resolved_target_file(runs_dir, run_id)
    if os.path.exists(snapshot):
        return ResolvedTarget.model_validate(kernel_mod.jload(snapshot, {}))
    prepared = artifact_facts_mod.launch(runs_dir, run_id).prepared
    try:
        spec = targets_mod.launch_spec(runs_dir, run_id)
    except targets_mod.LaunchSpecUnavailable:
        return ResolvedTarget()
    if not prepared.tier:
        return ResolvedTarget()
    target = targets_mod.resolved_target_from_spec(
        spec, run_id=run_id, stand=prepared.stand, generated_at="", scenario_type=prepared.scenario_type,
        run_type=prepared.run_type, tier=prepared.tier, env_rules=prepared.env_rules)
    return target.model_copy(update={"addresses": prepared.addresses, "target_host": prepared.target_host})


def resolved_target_payload(
    target_name,
    run_id,
    stand,
    *,
    load_spec,
    run_type="",
    tier="",
    scope_hosts=(),
    env_rules="",
):
    """The resolved-target artifact for `run_id`, or `{}` when the target has no usable spec."""
    target_spec = load_spec(target_name)
    if not target_spec:
        return {}
    return targets_mod.resolved_target_from_spec(
        target_spec,
        run_id=run_id,
        stand=stand,
        generated_at=kernel_mod.now_iso(),
        scenario_type=scenarios_registry.scenario_type_for(target_spec.to_dict()),
        run_type=run_type,
        tier=tier,
        scope_hosts=scope_hosts,
        env_rules=env_rules,
    ).model_dump(by_alias=True, exclude_unset=True)
