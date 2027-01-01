"""Where one run's production is and how it may work there: its target's own, and each dependency's."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.launch_models import DependencyProduction
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import targets as targets_mod
from dastlib.run import artifact_facts as artifact_facts_mod


def dependency_production(runs_dir, run_id) -> dict[str, DependencyProduction]:
    """The production of each dependency, as the run's launch froze it from that dependency's own target."""
    return artifact_facts_mod.launch(runs_dir, run_id).prepared.dependency_production


def tested_addresses(runs_dir, run_id):
    """The asset addresses the run's resolved target froze, `{}` before Phase 2 resolved it."""
    resolved = run_folder.resolved_target_file(runs_dir, run_id)
    payload = kernel_mod.json_file_or_default(resolved, {}) if os.path.exists(resolved) else {}
    return dict(ResolvedTarget.model_validate(payload if isinstance(payload, dict) else {}).addresses)


class ArmedSpecUnreadable(ValueError):
    """The run's armed target spec is present and torn, so its production standing is unknown."""


def _armed_for_production(runs_dir, run_id):
    """The armed spec a statement about production rests on; a torn one is refused, never read as absent."""
    try:
        return run_folder.armed_target_spec_or_refuse(runs_dir, run_id)
    except ValueError as error:
        raise ArmedSpecUnreadable(f"production standing is unknown: {error}") from error


def production_surface_for_run(runs_dir, run_id):
    """The controlled-write production surface the run was armed with.

    One owner for the whole question, because every caller publishes the answer as a measured fact: a
    torn spec read as "this run declared no production asset" turns a file nobody could read into a
    statement that nobody owed production a verdict.
    """
    return targets_mod.production_surface(
        _armed_for_production(runs_dir, run_id), tested_addresses(runs_dir, run_id),
        dependency_production(runs_dir, run_id))


def projected_production_surface(runs_dir, run_id):
    """The same answer where a torn spec must not be what stops it: an empty surface where it is torn.

    The tolerant half, for the projections that answer what a run still OWES: a run interrupted
    mid-write has to stay readable, and the dispatcher refuses such a run before it drives any phase.
    Anything that writes or attests the answer takes `production_surface_for_run` instead. Named here
    beside it so the two tolerances are one decision in one place rather than a composition each
    caller makes for itself.
    """
    return targets_mod.production_surface(
        run_folder.armed_target_spec(runs_dir, run_id) or {}, tested_addresses(runs_dir, run_id),
        dependency_production(runs_dir, run_id))


def wider_than_production(env_rules) -> bool:
    """Whether a run's own rules permit at least what production does, so production's replace them there.

    Narrower or unresolved rules stay in force on production: a run granted less gains nothing by moving.
    """
    return env_rules in (EnvRules.FULL, EnvRules.CONTROLLED_WRITE)


def _own_production(runs_dir, run_id, tested) -> ResolvedTarget:
    spec = targets_mod.TargetSpec.from_mapping(_armed_for_production(runs_dir, run_id))
    tier, environment = targets_mod.production_environment(spec)
    if environment is None:
        raise ValueError(f"run {run_id!r} was armed with no controlled-write production tier")
    return targets_mod.resolved_target_from_spec(
        spec,
        run_id=run_id,
        stand="",
        generated_at=tested.generated_at,
        scenario_type=tested.capabilities.scenario_type,
        run_type=tested.run_type,
        tier=tier,
    )


def production_target_for_run(runs_dir, run_id, asset="") -> ResolvedTarget:
    """The production environment of `asset`: a dependency's own, else that of the target this run was armed with,
    resolved as a tested tier is.

    A run whose own rules are narrower than production's keeps them there. Refuses when the armed spec cannot
    be read or declares no controlled-write production tier.
    """
    tested = ResolvedTarget.model_validate(
        kernel_mod.json_file_or_default(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    if dependency := dependency_production(runs_dir, run_id).get(asset):
        production = dependency.target.model_copy(update={"run_id": run_id, "run_type": tested.run_type})
    else:
        production = _own_production(runs_dir, run_id, tested)
    # Set on the result: an override left blank would ask for the tier's own rules.
    return production if wider_than_production(tested.env_rules) else production.model_copy(
        update={"env_rules": tested.env_rules})
