"""What executes a target, once its scenario and its launch mode are both known.

`R24` says the two dimensions compose freely. These cases perform the resolution the product performs and
assert the consequence a dispatching contract acts on: which contract it runs, and — for the unattended mode —
whether every gate it has to settle has a registered answer.
"""

from pathlib import Path

import pytest
from dastlib import dispatch
from dastlib.gateway import integrators
from dastlib.scenarios import base, registry

from tests.conftest import network_estate_spec

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Every scenario the engine can run, against the contract that executes it. Written out rather than derived,
#: because the derivation is the thing under test: asserting only that the declared file EXISTS passes when two
#: scenarios' constants are swapped, and both files exist. That is `A62`'s failure — a target tested by the
#: wrong contract — reached through the check that is supposed to hold it. Adding a scenario adds a row here.
CONTRACT_FOR_SCENARIO = {
    "source-driven": ".claude/commands/scenario-source-driven.md",
    "blackbox": ".claude/commands/scenario-blackbox.md",
    "network": ".claude/commands/perimeter-pentest.md",
}

#: A network target this file owns. The scenario is what the capabilities case is about, and reading a
#: committed spec for it would make an edit to that target decide this file's verdict.
_NETWORK_SPEC = network_estate_spec()


def test_each_scenario_dispatches_to_its_own_contract_and_not_merely_to_one_that_exists():
    """The pairing, as data. A copied scenario module that kept the file it was copied from fails here.

    Both halves matter. The mapping catches a wrong pairing; the key-set equality catches a scenario added to
    the engine without one, which would otherwise dispatch under whatever its module happened to name with no
    case in this file mentioning it.
    """
    assert sorted(registry.SCENARIOS) == sorted(CONTRACT_FOR_SCENARIO)
    resolved = {name: dispatch.for_scenario(name).scenario_contract for name in CONTRACT_FOR_SCENARIO}
    assert resolved == CONTRACT_FOR_SCENARIO


def test_every_scenario_declares_complete_launch_mode_contracts():
    """Every launch mode must provide the decisions consumed by dispatch."""
    for scenario_type in sorted(registry.SCENARIOS):
        record = dispatch.for_scenario(scenario_type).to_dict()

        assert sorted(record["launch_modes"]) == ["attended", "unattended"], scenario_type
        for mode_name, mode in record["launch_modes"].items():
            # Every scenario runs in both modes, so the record carries no eligibility of its own to read.
            assert "supported" not in mode and "blocked_by" not in mode, scenario_type
            assert mode["mode"] == mode_name, scenario_type
            assert mode["contract"], scenario_type
            assert mode["operator_input_gates_from"], scenario_type
            assert mode["run_parameters_from"], scenario_type
            assert mode["run_id_from"], scenario_type


def test_an_unattended_run_of_any_scenario_can_settle_every_gate_it_declares():
    """A scenario is unattended-launchable only if the registered policy vocabulary can answer its gates.

    The unattended mode never asks a person and never accepts an answer from the run's own request: it resolves
    each operator-input gate through the `autonomous_policy` key the gate names. A gate naming a key the
    registry does not define, or a degrade value outside that key's enum, is a gate the mode would silently
    skip — so the run proceeds past a hard gate nobody settled, which is the failure this pairing exists to
    prevent.
    """
    for scenario_type in sorted(registry.SCENARIOS):
        record = dispatch.for_scenario(scenario_type)

        assert record.gates, f"{scenario_type} declares no gates to settle"
        for gate in record.gates:
            if gate.tag is not base.GateTag.OPERATOR_INPUT:
                continue
            assert gate.policy_key in integrators.POLICY_SCHEMA, (
                f"{scenario_type} gate {gate.name!r} names policy key {gate.policy_key!r}, which no integrator "
                f"can register; the vocabulary is {sorted(integrators.POLICY_SCHEMA)}"
            )
            fields = integrators.POLICY_SCHEMA[gate.policy_key]
            assert gate.policy_field in fields, (
                f"{scenario_type} gate {gate.name!r} names field {gate.policy_field!r} of {gate.policy_key!r}, "
                f"which an integrator cannot register; that key holds {sorted(fields)}"
            )
            # The named field, not the union of the block's fields, owns the continuing value.
            answers = fields[gate.policy_field]
            if gate.degrades_to:
                assert gate.degrades_to in answers, (
                    f"{scenario_type} gate {gate.name!r} degrades to {gate.degrades_to!r}, which is not a value "
                    f"{gate.policy_path!r} accepts: {sorted(answers, key=str)}"
                )


def test_a_scenario_gate_no_operator_could_be_asked_for_is_refused_at_declaration():
    """The check has to fire where the gate is written, because nothing downstream can tell the two apart.

    An operator-input gate with no policy key looks identical to a settled one at run time: the unattended mode
    finds no answer, and the cheapest reading of that is "nothing to do here". Refusing the declaration is what
    makes adding a scenario also decide how it runs with no operator present.
    """
    with pytest.raises(ValueError, match="names no autonomous_policy setting"):
        base.ScenarioGate(
            name="a-gate-only-a-person-can-answer",
            tag=base.GateTag.OPERATOR_INPUT,
            why="needs a credential nobody registered an answer for",
        )
    # Half a setting is the same defect: a block without a field leaves the mode searching for which of the
    # block's settings holds the answer, which for a two-field key is a guess.
    with pytest.raises(ValueError, match="names no autonomous_policy setting"):
        base.ScenarioGate(
            name="a-gate-naming-a-block-but-no-setting",
            tag=base.GateTag.OPERATOR_INPUT,
            why="names the policy block and leaves the field to be guessed",
            policy_key="connection",
        )


def test_a_gate_whose_refusal_must_stop_the_run_names_its_setting_and_no_value():
    """The documented must-stop gate constructs, and its record carries a resolvable path with a blank value.

    `ScenarioGate` permits this shape deliberately — an operator-input gate whose decline ends the run offers no
    continuing value. It still names its setting, because the unattended mode reads the registered answer to
    learn that it IS a stop. A guard that required a non-blank `degrades_to` would refuse the very shape the
    type documents, which is two halves of one design disagreeing.
    """
    gate = base.ScenarioGate(
        name="a-gate-whose-refusal-ends-the-run",
        tag=base.GateTag.OPERATOR_INPUT,
        why="there is no reduced form of this run worth producing",
        policy_key="connection",
        policy_field="on_failure",
    )

    assert gate.degrades_to == ""
    assert gate.policy_path == "connection.on_failure"


def test_a_gate_the_engine_settles_carries_no_pre_authorised_answer():
    """The inverse, and it is not cosmetic: an engine-enforced gate with a policy key is one an operator can
    switch off from the integrator registry. `external-vantage-before-scoping` is the instance — a run that
    scoped on the runner's own view would report internally-visible names as external surface, and no
    registered policy may be able to permit that."""
    with pytest.raises(ValueError, match="no operator answer is pre-authorised"):
        base.ScenarioGate(
            name="external-vantage-before-scoping",
            tag=base.GateTag.ENGINE_ENFORCED,
            why="scoping on the runner's own view reports internal names as external surface",
            policy_key="aws_session",
        )


def test_every_scenario_dispatches_in_both_launch_modes_to_the_mode_s_own_contract():
    """Every scenario runs attended and unattended; the mode, not the scenario, picks the mode contract.

    A scenario's worklist is its spec's declared floor, so nothing about any scenario needs a person in the
    loop, and the dispatch record of every scenario names the same two mode contracts — the shared `MODES`
    table, unaltered.
    """
    for name in registry.SCENARIOS:
        modes = {mode.mode: mode for mode in dispatch.for_scenario(name).modes}

        assert set(modes) == set(dispatch.MODES), name
        for mode, declared in dispatch.MODES.items():
            assert modes[mode] == declared, name

    blackbox = dispatch.for_scenario("blackbox").to_dict()["launch_modes"]
    assert blackbox["unattended"]["contract"] == ".claude/commands/scenario-autonomous.md"
    assert blackbox["attended"]["contract"] == ".claude/commands/monthly-dast.md"


def test_a_scenario_states_what_a_run_of_it_needs_before_admission_checks_it():
    """Admission asks the scenario instead of requiring one fixed shape of every target.

    A repository key answers "which commit caused this run", so requiring one of every target refused the
    perimeter scenario, whose surface changes in DNS rather than in a commit. Declared stands are the same
    kind of assumption. Each scenario answers for itself, and the answers are what admission and the launch
    mode both read — so a fourth scenario costs no change to either.
    """
    source_driven = registry.resolve("source-driven").launch_requirements()
    assert source_driven.requires_repository() is True
    assert source_driven.requires_declared_stands() is True

    perimeter = registry.resolve("network").launch_requirements()
    assert perimeter.requires_repository() is False
    assert perimeter.requires_declared_stands() is False

    blackbox = registry.resolve("blackbox").launch_requirements()
    assert blackbox.requires_repository() is False
    # It tests one declared deployment, so the stand is a fact its spec carries; what it lacks is a
    # repository. Its worklist is the spec's assets and floor, so a declared stand is all it requires.
    assert blackbox.requires_declared_stands() is True
    assert blackbox.required == {base.LaunchRequirement.DECLARED_STANDS}


def test_a_scenario_declares_only_the_requirements_it_has():
    """The set is what a scenario states, so silence about a requirement is not an answer of False.

    A record of booleans makes every requirement a field EVERY scenario has to answer, including the ones it
    does not concern. Here a scenario names what applies to it, and the
    perimeter scenario — which needs neither a repository nor a declared stand — declares an empty set rather
    than two falses.
    """
    perimeter = registry.resolve("network").launch_requirements()
    assert perimeter.required == frozenset()

    source_driven = registry.resolve("source-driven").launch_requirements()
    assert source_driven.required == {
        base.LaunchRequirement.REPOSITORY_TRIGGER,
        base.LaunchRequirement.DECLARED_STANDS,
    }


def test_a_requirement_outside_the_vocabulary_is_refused_at_construction():
    """A misspelled requirement is a predicate that silently answers False for what a scenario meant to say.

    The coercion is what turns that into a refusal: a scenario declaring `"declared-stand"` would otherwise
    construct, answer `requires_declared_stands() is False`, and admission would launch it on a target that
    names no stand. `"operator-selects-worklist"`, which is no requirement, is refused the same way rather
    than silently ignored.
    """
    with pytest.raises(ValueError):
        base.LaunchRequirements(frozenset({"declared-stand"}))
    with pytest.raises(ValueError):
        base.LaunchRequirements(frozenset({"operator-selects-worklist"}))

    spelled_out = base.LaunchRequirements(frozenset({"declared-stands"}))
    assert spelled_out.requires_declared_stands() is True


def test_dispatching_a_scenario_the_engine_does_not_implement_refuses():
    with pytest.raises(registry.UnknownScenario):
        dispatch.for_scenario("pci")


def test_a_spec_naming_an_unimplemented_scenario_is_refused_readably_by_the_command(isolated_dast):
    """Phase 0 of both dispatching contracts runs this command, so its refusal has to be readable.

    A spec declaring a `scenario_type` the engine does not
    carry reaches this command before anything else. Resolving the dispatch record raises, and an uncaught
    raise ends Phase 0 in a traceback where the operator needs the diagnosis — the same condition `plan-build`
    already refuses with a stated reason and exit 2.
    """
    # The spec has to be one the engine LOADS, and the shipped tree holds no target of this shape — nor
    # should it, since the scenario does not exist. `add_target` registers it in the workspace's own
    # project, which is where the fixture already points every engine location.
    isolated_dast.add_target("unimplemented-scenario", {
        "name": "unimplemented-scenario",
        "description": "a spec naming a scenario the engine does not carry",
        "component_type": "api-backend",
        "product_family": "catalog",
        "scenario_type": "pci",
        "environments": {
            "default_tier": "test", "test": {"addresses": {"app": "https://test.invalid"}, "rules": "full"},
        },
        "assets": [{"id": "app", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
    })

    result = isolated_dast.run("targets", "capabilities", "unimplemented-scenario", check=False)

    assert result.returncode == 2
    assert "pci" in result.stdout
    assert "Traceback" not in result.stderr


def test_the_capabilities_command_tells_a_contract_which_contract_to_run(isolated_dast):
    """The command both dispatching contracts read in Phase 0, run as they run it.

    They resolve their scenario contract from this output rather than from a table of their own — `A62`. So the
    `dispatch` block is a consumed key, not a convenience: without it the orchestrator has nothing to dispatch
    on and falls back to whatever its prose last said, which is the mapping free to disagree with the engine.
    """
    import json

    # A network target of this case's own rather than a shipped one: the subject is the dispatch block the
    # command publishes, and an edit to a committed spec must not turn this red or green.
    isolated_dast.add_target("probe-estate", _NETWORK_SPEC)
    result = isolated_dast.run("targets", "capabilities", "probe-estate", "--tier", "external")
    payload = json.loads(result.stdout)

    assert payload["scenario_type"] == "network"
    assert payload["dispatch"]["scenario_contract"] == ".claude/commands/perimeter-pentest.md"
    assert payload["dispatch"]["launch_modes"]["unattended"]["contract"] == (".claude/commands/scenario-autonomous.md")
    # The gate an unattended run of THIS scenario has to settle, with the policy key that settles it. A network
    # target could not be launched unattended at all while this pairing existed only in the source-driven mode
    # contract's prose.
    assert [gate["name"] for gate in payload["dispatch"]["operator_input_gates"]] == [
        "network:route53-asset-source-login"
    ]
    # The dotted setting, not the block: an agent given `aws_asset_source` alone would still have to work out
    # which of its fields answers the gate.
    assert payload["dispatch"]["operator_input_gates"][0]["policy_path"] == "aws_asset_source.on_unavailable"
