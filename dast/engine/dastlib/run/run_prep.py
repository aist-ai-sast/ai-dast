"""Resolve deterministic launch inputs before a run is created."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib import kernel as kernel_mod, secret_scrub as secret_scrub_mod
from dastlib.credentials_store import CredentialsStoreState, absent_credentials
from dastlib.domain.launch_models import DependencyProduction, RunPreparation
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod


class RunPrepRefused(Exception):
    """The run cannot be prepared, and the message says which fact is missing."""


@dataclass(frozen=True)
class AccountGaps:
    """The declared accounts of one tier with no usable credential, by who can supply it."""

    #: Self-service keys a run may provision.
    missing: tuple[str, ...]
    #: Operator-supplied keys, never provisioning work.
    unprovisionable: tuple[str, ...]
    #: `unreadable` makes both lists every declared key: none was seen, and none is known to be absent.
    store: CredentialsStoreState


def account_gaps(spec, creds_path, *, stand, tier) -> AccountGaps:
    """Which declared accounts of this tier the credentials store holds nothing for."""
    keys = spec.account_keys(stand=stand, tier=tier)
    operator_supplied = spec.operator_supplied_account_keys(stand=stand, tier=tier)
    absent, store = absent_credentials(keys, creds_path)
    return AccountGaps(
        missing=tuple(key for key in absent if key not in operator_supplied),
        unprovisionable=tuple(key for key in absent if key in operator_supplied),
        store=store,
    )


def _absent_production_accounts(spec, creds_path, *, scenario, tested_tier, dependencies):
    """Production account keys the store was read for and holds nothing under, of the target and its
    `dependencies`, when the run owes production verdicts from another tier."""
    tier, environment = targets_mod.production_environment(spec)
    if environment is None or tier == tested_tier or not scenario.audit_requirements().prod_validation:
        return []
    keys = [*spec.account_keys(stand="", tier=tier),
            *(key for production in dependencies.values() for key in production.target.account_refs)]
    absent, store = absent_credentials(list(dict.fromkeys(keys)), creds_path)
    return list(absent) if store == CredentialsStoreState.READ else []


def _dependency_production(spec, load_valid_spec) -> dict[str, DependencyProduction]:
    """The production of each dependency whose own target declares one; a target that does not validate says nothing."""
    declared = {}
    for name in spec.dependency_names():
        try:
            dependency = load_valid_spec(name)
        except targets_mod.TargetSpecInvalid:
            continue
        tier, environment = targets_mod.production_environment(dependency) if dependency else ("", None)
        if environment is not None:
            declared[name] = DependencyProduction(
                target=targets_mod.resolved_target_from_spec(
                    dependency, run_id="", stand="", generated_at=kernel_mod.now_iso(), tier=tier,
                    scenario_type=scenarios_registry_mod.scenario_type_for(dependency.to_dict())),
                exclude=list(dependency.exclude))
    return declared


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
    target_name, *, tier="", run_type="", stand="", scope_hosts=(), settings, history_db, load_valid_spec
) -> RunPreparation:
    """Resolve launch facts or raise ``RunPrepRefused`` for an invalid target.

    `scope_hosts` are the hosts the operator named. They resolve THROUGH the spec rather than beside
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
            stand, tier_override=tier, scope_hosts=scope_hosts
        )
    except targets_mod.ExcludedHostNamed as refused:
        raise RunPrepRefused(str(refused)) from refused
    capabilities = spec.capabilities(resolved.tier, scenario_type=scenario_type).model_dump(
        by_alias=True, exclude_unset=True
    )
    capabilities["has_tracker"] = spec.consults_tracker(settings.org)
    decided_type, type_basis = snapshot_runtime_mod.decide_run_type(run_type, history_db=history_db)
    stands = spec.scannable_stand_ids(resolved.tier)
    # The stand this run prepared, resolved once: the account keys and the payload must name the same one.
    prepared_stand = stand or (stands[0] if len(stands) == 1 else "")
    creds_path = str(settings.org.get("creds_path") or "")
    gaps = account_gaps(
        spec,
        creds_path,
        stand=prepared_stand,
        tier=resolved.tier,
    )
    required_access = spec.required_account_keys(stand=prepared_stand, tier=resolved.tier)
    unavailable = sorted(required_access.intersection(gaps.unprovisionable))
    if unavailable:
        raise RunPrepRefused(
            "required operator-supplied accounts are unavailable: " + ", ".join(unavailable)
            + "; supply their credentials before launching the approved authenticated scope"
        )
    scenario = scenarios_registry_mod.resolve(scenario_type)
    floor_ids = [planned.id for planned in scenario.declared_floor(spec, environment=resolved)]
    explore_ids = [planned.id for planned in scenario.declared_menu(spec, environment=resolved)]

    dependencies = _dependency_production(spec, load_valid_spec)

    return RunPreparation.model_validate(
        {
            "target": target_name,
            "scenario_type": scenario_type,
            "capabilities": capabilities,
            "tier": resolved.tier,
            "env_rules": resolved.rules,
            "target_host": resolved.host,
            "addresses": dict(resolved.addresses),
            "dependency_production": dependencies,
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
                "credentials_store": gaps.store.value,
                # What this run's redactor will and will not replace. An entry listed as carrying no
                # credential is where one kept in a field the engine does not read would be — unprotected,
                # and visible here before the run writes anything rather than after a report ships.
                "credential_redaction": secret_scrub_mod.credential_coverage(creds_path),
                "missing_account_refs": list(gaps.missing),
                # Declared `operator-supplied` and absent: recorded so the gap is visible, but it drives
                # neither the provisioning job nor the Phase-1 gate — the run proceeds and the checks that
                # need it settle inconclusive.
                "unprovisionable_account_refs": list(gaps.unprovisionable),
                "absent_production_account_refs": _absent_production_accounts(
                    spec, creds_path, scenario=scenario, tested_tier=resolved.tier, dependencies=dependencies,
                ),
            },
            "operator_gates": _operator_gates(scenario_type),
        }
    )
