"""Registry of installed scenario plugins."""

from __future__ import annotations

from dastlib.scenarios.blackbox import scenario as blackbox_scenario
from dastlib.scenarios.network import scenario as network_scenario
from dastlib.scenarios.source_driven import scenario as source_driven_scenario

#: `scenario_type` -> the module implementing the protocol's members for it. This is the authority for which scenarios
#: the engine can run. The key is the module's own `scenario_type`, so the two cannot disagree.
SCENARIOS = {
    scenario.scenario_type: scenario
    for scenario in (source_driven_scenario, blackbox_scenario, network_scenario)
}

#: `scenario_type` -> the strict target-spec model that scenario owns. Derived from `SCENARIOS` rather than
#: listed, so a scenario cannot be dispatchable with its spec validated against some other scenario's shape.
SPEC_MODELS = {scenario_type: scenario.spec_model() for scenario_type, scenario in SCENARIOS.items()}


class UnknownScenario(KeyError):
    """A spec declares a `scenario_type` no scenario implements."""


def resolve(scenario_type):
    """The scenario for this type. Raises `UnknownScenario` rather than guessing."""
    key = str(scenario_type or "").strip()
    try:
        return SCENARIOS[key]
    except KeyError as error:
        raise UnknownScenario(
            f"no scenario implements scenario_type {key!r}; the engine has {sorted(SCENARIOS)}"
        ) from error


def resolve_spec_model(scenario_type):
    """The target-spec model owned by this scenario type."""
    key = str(scenario_type or "").strip()
    try:
        return SPEC_MODELS[key]
    except KeyError as error:
        raise UnknownScenario(
            f"no target-spec model implements scenario_type {key!r}; the engine has {sorted(SPEC_MODELS)}"
        ) from error


def launch_requirements_for(payload):
    """Return launch requirements for the scenario selected by a spec payload."""
    return resolve(scenario_type_for(payload)).launch_requirements(payload)


def authorization_spec_paths_for(payload):
    """Return the scenario's authorization paths, or all paths for an unknown scenario."""
    try:
        scenario = resolve(scenario_type_for(payload))
    except UnknownScenario:
        return tuple(
            path for scenario in SCENARIOS.values() for path in scenario.authorization_spec_paths())
    return tuple(scenario.authorization_spec_paths())


def every_authorization_spec_path():
    """Every path any scenario declares, for a caller with no one spec in hand."""
    return tuple(
        path for scenario in SCENARIOS.values() for path in scenario.authorization_spec_paths())


def gate(name):
    """Return a scenario gate by name, or ``None``."""
    wanted = str(name or "").strip()
    for scenario in SCENARIOS.values():
        for row in scenario.gates():
            if row.name == wanted:
                return row
    return None


def _refuse_unregistrable_scenario_gates():
    """Reject scenario gates absent from the policy vocabulary at import time."""
    from dastlib.domain import policy as policy_mod

    for scenario in SCENARIOS.values():
        for row in scenario.gates():
            policy_mod.refuse_unregistrable_gate(row)


_refuse_unregistrable_scenario_gates()


def canonical_gate_names():
    """Every canonical scenario gate id, sorted."""
    return sorted({
        row.qualified(scenario_type).name
        for scenario_type, scenario in SCENARIOS.items()
        for row in scenario.gates()
    })


def gate_names():
    """Every accepted scenario gate id; persisted workflow gates are canonical only."""
    return canonical_gate_names()


def subcommands():
    """Return registered scenario commands, rejecting name collisions."""
    rows = []
    claimed = {}
    for scenario_type, scenario in SCENARIOS.items():
        for row in scenario.subcommands():
            if row.name in claimed:
                raise ValueError(
                    f"subcommand {row.name!r} is declared by both {claimed[row.name]!r} and {scenario_type!r}"
                )
            claimed[row.name] = scenario_type
            rows.append(row)
    return tuple(rows)


def scenario_type_for(payload):
    """The scenario key a target spec selects, including the one a spec that predates the field selects.

    A spec is free to omit `scenario_type`, and most authored before the field existed do. The omitted value is
    derived from what the spec declares: a spec listing `sources` is testing a product whose source this run
    reads, and one that does not is testing it from outside. The rule lives here rather than with either
    scenario because it is a choice BETWEEN them, and here rather than in the data layer because naming a
    scenario is this module's job and nothing else's.
    """
    declared = str((payload or {}).get("scenario_type") or "").strip()
    if declared:
        return declared
    return source_driven_scenario.scenario_type if "sources" in (payload or {}) else blackbox_scenario.scenario_type


def scenario_for(spec):
    """The scenario a target spec declares (`scenario_type_for`); raises `UnknownScenario` like `resolve`."""
    return resolve(scenario_type_for(spec.to_dict()))


def spec_model_for(spec):
    """The spec model of the scenario a target spec declares; raises `UnknownScenario` like `resolve`."""
    return resolve_spec_model(scenario_type_for(spec.to_dict()))
