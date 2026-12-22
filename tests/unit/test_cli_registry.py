"""What the one subcommand declaration buys, and what the composition root guarantees.

Each case holds one claim this layer makes, and each fails against its own defect rather than against a
neighbour's: a parser entry with no handler, a scenario's commands not reaching the surface, a runtime
resolved once instead of per environment, and a scenario's command reaching a value it may not resolve.
"""

from argparse import Namespace
from types import SimpleNamespace

import pytest
from dastlib.cli import composition as composition_mod, registry as cli_registry_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.scenarios.base import ScenarioSubcommand


def test_every_subcommand_the_parser_offers_can_be_dispatched(isolated_dast):
    """What the CLI accepts is what it can run.

    One registry row carries both the parser entry and its handler, so the set the parser offers and the
    set `handler_for` answers are the same list read twice; a subcommand with no handler fails here rather
    than when a person runs it.
    """
    rows = cli_registry_mod.subcommands()
    parser = cli_registry_mod.build_parser(rows)
    offered = next(
        action.choices for action in parser._actions if action.__class__.__name__ == "_SubParsersAction"
    )

    for name in offered:
        assert callable(cli_registry_mod.handler_for(rows, name)), (
            f"the parser offers {name!r} and nothing runs it"
        )
    assert len(offered) == len(rows), "a row was dropped between the parser and the handler lookup"


def test_non_repeatable_stage_retry_requires_explicit_acknowledgement(monkeypatch, capsys):
    row = SimpleNamespace(
        job_id="phase-8-publish", status="failed", restart_blocked=True,
    )

    class _Store:
        @staticmethod
        def ledger(run_id):
            assert run_id == "run-1"
            return SimpleNamespace(jobs=[row])

        @staticmethod
        def requeue(run_id, stage):
            assert (run_id, stage) == ("run-1", "phase-8-publish")
            row.status = "pending"
            row.restart_blocked = False
            return row

    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _Store())
    args = Namespace(
        run_id="run-1",
        stage="phase-8-publish",
        acknowledge_possible_prior_effect=False,
        json=True,
    )

    assert cli_registry_mod._run_workflow_retry_stage(args, SimpleNamespace()) == 3
    assert "acknowledge" in capsys.readouterr().err

    args.acknowledge_possible_prior_effect = True
    assert cli_registry_mod._run_workflow_retry_stage(args, SimpleNamespace()) == 0
    assert '"status": "pending"' in capsys.readouterr().out


def test_a_scenarios_own_commands_reach_the_command_line_without_a_core_declaration(isolated_dast):
    """`R23` at the command surface: the core declares no scenario's commands, so a scenario that gains one
    is a directory rather than an edit here.

    Asserted through what the CLI actually offers, not by reading the registry twice: the case registers a
    scenario carrying a command no core file names, then asks the parser what it accepts and the lookup what
    runs it.
    """
    ran = []

    def configure(parser):
        parser.add_argument("--depth", default="light")

    def run(args, context):
        ran.append((args.depth, context.operator_workspace_dir))

    class _Scenario:
        scenario_type = "probe-scenario"

        @staticmethod
        def subcommands():
            return (ScenarioSubcommand(name="probe-only", configure=configure, run=run),)

    original = dict(scenarios_registry_mod.SCENARIOS)
    scenarios_registry_mod.SCENARIOS["probe-scenario"] = _Scenario
    try:
        rows = cli_registry_mod.subcommands()
        parser = cli_registry_mod.build_parser(rows)
        args = parser.parse_args(["probe-only", "--depth", "deep"])
        cli_registry_mod.handler_for(rows, "probe-only")(args, isolated_dast.load_runtime())
    finally:
        scenarios_registry_mod.SCENARIOS.clear()
        scenarios_registry_mod.SCENARIOS.update(original)

    assert args.cmd == "probe-only"
    assert len(ran) == 1
    depth, workspace = ran[0]
    assert depth == "deep", "the scenario's own parser configuration did not reach the command line"
    assert workspace, "the scenario's command was handed no operator workspace, which it may not resolve"


def test_two_scenarios_claiming_one_subcommand_are_refused_rather_than_ordered(isolated_dast):
    """Which handler runs may not depend on the order the registry happened to iterate in."""

    def configure(parser):
        return None

    class _First:
        scenario_type = "probe-first"

        @staticmethod
        def subcommands():
            return (ScenarioSubcommand(name="probe-clash", configure=configure, run=lambda a, c: None),)

    class _Second:
        scenario_type = "probe-second"

        @staticmethod
        def subcommands():
            return (ScenarioSubcommand(name="probe-clash", configure=configure, run=lambda a, c: None),)

    original = dict(scenarios_registry_mod.SCENARIOS)
    scenarios_registry_mod.SCENARIOS.update({"probe-first": _First, "probe-second": _Second})
    try:
        with pytest.raises(ValueError) as refusal:
            scenarios_registry_mod.subcommands()
    finally:
        scenarios_registry_mod.SCENARIOS.clear()
        scenarios_registry_mod.SCENARIOS.update(original)

    assert "probe-clash" in str(refusal.value)


def test_a_scenario_may_not_take_a_subcommand_the_core_already_declares(isolated_dast):
    """The other direction of the same rule: a scenario shadowing `audit` would silently take the run."""

    class _Shadow:
        scenario_type = "probe-shadow"

        @staticmethod
        def subcommands():
            return (ScenarioSubcommand(name="audit", configure=lambda parser: None, run=lambda a, c: None),)

    original = dict(scenarios_registry_mod.SCENARIOS)
    scenarios_registry_mod.SCENARIOS["probe-shadow"] = _Shadow
    try:
        with pytest.raises(ValueError) as refusal:
            cli_registry_mod.subcommands()
    finally:
        scenarios_registry_mod.SCENARIOS.clear()
        scenarios_registry_mod.SCENARIOS.update(original)

    assert "audit" in str(refusal.value)


def test_each_environment_resolves_its_own_runtime_rather_than_the_first_one_loaded(isolated_dast, tmp_path):
    """The constraint `settings.py` states, held at the level the handlers see it.

    A runtime built once at import would serve the first environment to every later caller — one run's
    evidence, database and reports written into another run's tree. Two resolutions of two environments in
    one process is the case that fails if that ever becomes true again.
    """
    other_history = tmp_path / "second" / "runtime"
    (other_history / "runs").mkdir(parents=True)
    second_env = dict(isolated_dast.env)
    second_env["DAST_HIST"] = str(other_history)
    second_env["DAST_DB"] = str(other_history / "history.db")

    first = composition_mod.resolve_runtime(isolated_dast.env)
    second = composition_mod.resolve_runtime(second_env)

    assert first.layout.runs_dir != second.layout.runs_dir
    assert second.layout.runs_dir == str(other_history / "runs")
    assert first.history_db().path != second.history_db().path


def test_the_reindex_command_writes_through_the_runtime_it_was_given(isolated_dast, tmp_path):
    """A command handler reads its locations from the record it is handed, never from the process.

    Driven through the registry row rather than the module, because what this holds is the wiring: a row
    passing the wrong location writes a run's index into a tree nobody reads.
    """
    from tests.unit.test_cli_exit_codes import ACME_RUN, _armed_acme

    _armed_acme(isolated_dast)

    isolated_dast.load_command("reindex")(Namespace(cmd="reindex"))

    assert isolated_dast.db_rows("SELECT run_id FROM runs") == [(ACME_RUN,)]


def test_a_scenario_whose_floor_is_static_refuses_a_spec_declaring_no_checks(isolated_dast):
    """A static-floor scenario refuses a spec with no checks; the per-run-floor scenario accepts one.

    The deployed-product spec model requires a floor row somewhere — on an asset or at target level;
    the scenario that materialises its floor per run does not. Removing the refusal,
    or extending it to the per-run scenario, fails here.
    """
    static_floor_spec = _source_driven_spec()
    static_floor_spec["assets"][0].pop("required_checks")

    problems = _validate(static_floor_spec)
    assert any("a deployed product owes a floor" in problem for problem in problems), (
        f"a static-floor spec with no checks was accepted: {problems}"
    )

    materialised = _source_driven_spec()
    materialised["scenario_type"] = "network"
    materialised.pop("sources", None)
    # A perimeter spec addresses no assets: its tier carries rules only.
    materialised.pop("assets")
    materialised["environments"] = {"default_tier": "test", "test": {"rules": "full"}}
    materialised["network_checks"] = [{"skill": "crypto-tls", "id": "NET-TLS"}]
    assert "required_checks" not in materialised
    assert _validate(materialised) == [], (
        "a scenario that materialises its floor per run must still validate with no static checks"
    )


def _source_driven_spec():
    return {
        "name": "probe-target",
        "description": "A target used by this case only",
        "component_type": "api-backend",
        "product_family": "probe",
        "scenario_type": "source-driven",
        "environments": {
            "default_tier": "test", "test": {"addresses": {"api": "https://test.invalid"}, "rules": "full"},
        },
        "sources": [{"repo": "probe-repo", "path": ".", "role": "backend"}],
        "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
    }


def _validate(payload):
    from dastlib.registry import targets as targets_mod

    return targets_mod.validate_target_spec(
        payload,
        schema_path="",
        resolve_scenario_type=scenarios_registry_mod.scenario_type_for,
        resolve_spec_model=scenarios_registry_mod.resolve_spec_model,
        resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
        # These cases are about other spec rules; a resolver that answers "a check" for every name
        # keeps the check-reference rule from deciding them.
        resolve_check_skill=lambda _skill: "/checks/any.md",
        # Every check here binds a host, so each row belongs on an asset.
        check_names_host=lambda _skill: True,
    )
