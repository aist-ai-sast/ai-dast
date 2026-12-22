"""Resolve deterministic launch inputs before a run is created."""

from __future__ import annotations

from dastlib import secret_scrub as secret_scrub_mod
from dastlib.credentials_store import has_credential_material
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.launch_models import RunPreparation
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod


class RunPrepRefused(Exception):
    """The run cannot be prepared, and the message says which fact is missing."""


def missing_account_refs(spec, creds_path, *, stand, tier):
    """Split absent account keys into self-service and operator-supplied groups."""
    keys = spec.account_keys(stand=stand, tier=tier)
    operator_supplied = spec.operator_supplied_account_keys(stand=stand, tier=tier)
    store = secret_scrub_mod.load_credentials_store(creds_path) if creds_path else None
    if store is None:
        # Store unreadable: a self-service key is unknown-missing (provisioning may still fill it); an
        # operator-supplied key is the operator's to place either way, so it is never provisioning work.
        provisionable = [key for key in keys if key not in operator_supplied]
        unprovisionable = [key for key in keys if key in operator_supplied]
        return provisionable, unprovisionable, "unreadable"
    absent = [key for key in keys if not has_credential_material(store.get(key))]
    missing = [key for key in absent if key not in operator_supplied]
    unprovisionable = [key for key in absent if key in operator_supplied]
    return missing, unprovisionable, "read"


def _operator_gates(scenario_type):
    """Return universal and scenario-specific operator gates."""
    gates = [
        {"gate": "connection", "why": "ProtonVPN / Tor / direct, before anything touches the target"},
        {
            "gate": "operator-confirmation",
            "why": "the stand, the floor and the breadth this run will cover, approved before probing",
        },
    ]
    try:
        scenario = scenarios_registry_mod.resolve(scenario_type)
    except scenarios_registry_mod.UnknownScenario:
        return gates
    gates.extend(
        {"gate": row.name, "why": row.why, "policy_path": row.policy_path}
        for row in scenario.gates()
        if row.tag == scenarios_base.GateTag.OPERATOR_INPUT
    )
    return gates


def prepare(
    target_name, *, tier="", run_type="", stand="", target_scope="", settings, history_db, load_valid_spec
):
    """Resolve launch facts or raise ``RunPrepRefused`` for an invalid target.

    `target_scope` is the operator's `--hosts` as written. It resolves THROUGH the spec rather than beside
    it: a named host that is an asset's address keeps that asset with its declared path, and a host no
    asset owns joins the run without an asset's floor.
    """
    try:
        spec = load_valid_spec(target_name)
    except targets_mod.TargetSpecInvalid as invalid:
        raise RunPrepRefused(f"target {target_name!r} does not validate: {invalid}") from invalid
    if spec is None:
        raise RunPrepRefused(f"target {target_name!r} not found")

    scenario_type = scenarios_registry_mod.scenario_type_for(spec.to_dict())
    try:
        resolved = spec.resolve_environment(
            stand, tier_override=tier, scope_hosts=host_scope_mod.named_hosts(target_scope)
        )
    except targets_mod.ExcludedHostNamed as refused:
        raise RunPrepRefused(str(refused)) from refused
    capabilities = spec.capabilities(resolved.tier, scenario_type=scenario_type).model_dump(
        by_alias=True, exclude_unset=True
    )
    capabilities["has_tracker"] = bool(
        settings.org.get("tracker")
        and isinstance(spec.tracker, dict)
        and spec.tracker.get("enabled")
        and spec.tracker.get("queries")
    )
    decided_type, type_basis = snapshot_runtime_mod.decide_run_type(run_type, history_db=history_db)
    stands = spec.scannable_stand_ids(resolved.tier)
    # The stand this run prepared, resolved once: the account keys and the payload must name the same one.
    prepared_stand = stand or (stands[0] if len(stands) == 1 else "")
    creds_path = str(settings.org.get("creds_path") or "")
    missing_refs, unprovisionable_refs, store_state = missing_account_refs(
        spec,
        creds_path,
        stand=prepared_stand,
        tier=resolved.tier,
    )
    required_access = spec.required_account_keys(stand=prepared_stand, tier=resolved.tier)
    unavailable = sorted(required_access.intersection(unprovisionable_refs))
    if unavailable:
        raise RunPrepRefused(
            "required operator-supplied accounts are unavailable: " + ", ".join(unavailable)
            + "; supply their credentials before launching the approved authenticated scope"
        )
    scenario = scenarios_registry_mod.resolve(scenario_type)
    floor_ids = [planned.id for planned in scenario.declared_floor(spec, environment=resolved)]
    explore_ids = [planned.id for planned in scenario.declared_menu(spec, environment=resolved)]

    payload = RunPreparation.model_validate(
        {
            "target": target_name,
            "scenario_type": scenario_type,
            "capabilities": capabilities,
            "tier": resolved.tier,
            "env_rules": resolved.rules,
            "target_host": resolved.host,
            "addresses": dict(resolved.addresses),
            "extra_hosts": list(resolved.extra_hosts),
            "aws_profile": str(resolved.block.get("aws_profile") or ""),
            # A menu the operator picks from, or the one stand the tier is: a tier whose addresses carry no
            # `{stand}` is its own single stand, named after the tier (`scannable_stand_ids`).
            "stands": stands,
            "stand": prepared_stand,
            "run_type": decided_type,
            "run_type_basis": type_basis,
            # A pool scenario's floor is one row per selected asset and skill, so it exists only after
            # `plan-build`. Saying `null` is the honest answer; a zero would read as "this target owes nothing".
            "floor": {"count": len(floor_ids) or None, "ids": floor_ids},
            "explore": {"count": len(explore_ids), "ids": explore_ids},
            "auth": {
                "methods": spec.sanitized_auth_methods(),
                "credentials_store": store_state,
                # What this run's redactor will and will not replace. An entry listed as carrying no
                # credential is where one kept in a field the engine does not read would be — unprotected,
                # and visible here before the run writes anything rather than after a report ships.
                "credential_redaction": secret_scrub_mod.credential_coverage(creds_path),
                "missing_account_refs": missing_refs,
                # Declared `operator-supplied` and absent: recorded so the gap is visible, but it drives
                # neither the provisioning job nor the Phase-1 gate — the run proceeds and the checks that
                # need it settle inconclusive.
                "unprovisionable_account_refs": unprovisionable_refs,
            },
            "operator_gates": _operator_gates(scenario_type),
        }
    )
    return payload.model_dump(by_alias=True, exclude_unset=True)
