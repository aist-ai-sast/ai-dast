"""Build and persist the resolved target for a run."""

from __future__ import annotations

from dastlib import kernel as kernel_mod
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry


def resolved_target_payload(
    target_name,
    run_id,
    stand,
    *,
    load_spec,
    run_type="",
    tier="",
    target_scope="",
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
        target_scope=target_scope,
        env_rules=env_rules,
    ).model_dump(by_alias=True, exclude_unset=True)
