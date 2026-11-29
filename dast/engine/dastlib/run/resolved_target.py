"""Build and persist the resolved target for a run."""

from __future__ import annotations

from dastlib import kernel as kernel_mod
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry


def resolve_target_env(target_spec_or_mapping, stand, tier_override="", host_override="", rules_override=""):
    """The environment block this run runs against, as tier, block, host and rules."""
    target_spec = (
        target_spec_or_mapping
        if isinstance(target_spec_or_mapping, targets_mod.TargetSpec)
        else targets_mod.TargetSpec.from_mapping(target_spec_or_mapping or {})
    )
    if not target_spec:
        return {"tier": "", "block": {}, "host": "", "rules": ""}
    resolved_environment = target_spec.resolve_environment(
        stand,
        tier_override=tier_override,
        host_override=host_override,
        rules_override=rules_override,
    )
    return {
        "tier": resolved_environment.tier,
        "block": resolved_environment.block,
        "host": resolved_environment.host,
        "rules": resolved_environment.rules,
    }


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
