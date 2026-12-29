import json
from types import SimpleNamespace

from dastlib.domain import plan_models as plan_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_queries, plan_state as plan_state_mod
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry

from tests.conftest import (
    instance_layout,
    network_services_spec as _network_spec,
    write_asset_pool as _write_pool,
)


def test_floor_rows_are_the_static_and_scenario_owned_requirements_with_prior_state_preserved(isolated_dast):
    static_spec = targets_mod.TargetSpec.from_mapping(
        {
            "environments": {"default_tier": "test", "test": {"addresses": {"app": "https://app.example.com"}}},
            "assets": [{"id": "app", "required_checks": [{"id": "REQ-1", "skill": "auth", "scope": "/login"}]}],
        }
    )
    static_rows = plan_state_mod._floor_rows(
        plan_state_mod._PlanInputs.of(static_spec, static_spec.resolve_environment("")))
    assert [(row.id, row.target) for row in static_rows] == [("REQ-1", "https://app.example.com")]
    # The network specs below declare no assets: their floor is the scenario's, over the run's asset list.
    no_addresses = targets_mod.ResolvedEnvironment(tier="test")

    network_spec = targets_mod.TargetSpec.from_mapping(
        {
            "scenario_type": "network",
            "required_checks": [],
            "network_checks": [{"skill": "network-services"}, {"skill": "default-credentials"}],
        }
    )

    rows = plan_state_mod._floor_rows(
        plan_state_mod._PlanInputs.of(network_spec, no_addresses), assets=["a.example.com", "10.0.0.1"]
    )

    assert len(rows) == 4
    assert {row.id for row in rows} == {
        "NET-a-example-com-network-services",
        "NET-a-example-com-default-credentials",
        "NET-10-0-0-1-network-services",
        "NET-10-0-0-1-default-credentials",
    }
    assert all(row.origin == "scenario" for row in rows)
    assert {row.target for row in rows} == {"a.example.com", "10.0.0.1"}
    assert all(row.work_unit == row.target for row in rows)
    assert all(row.status == "pending" for row in rows)

    combined_spec = targets_mod.TargetSpec.from_mapping(
        {
            "scenario_type": "network",
            "required_checks": [{"id": "REQ-1", "skill": "auth", "scope": "/login"}],
            "network_checks": [{"skill": "network-services"}],
        }
    )

    assert [row.id for row in plan_state_mod._floor_rows(
        plan_state_mod._PlanInputs.of(combined_spec, no_addresses), assets=["a.example.com"]
    )] == [
        "REQ-1",
        "NET-a-example-com-network-services",
    ]

    resumed_spec = targets_mod.TargetSpec.from_mapping(
        {"scenario_type": "network", "network_checks": [{"skill": "network-services"}]}
    )
    previous_status = {("floor", "NET-a-example-com-network-services"): "done"}
    assert plan_state_mod._floor_rows(
        plan_state_mod._PlanInputs.of(resumed_spec, no_addresses, previous_status_by_row=previous_status),
        assets=["a.example.com"],
    )[0].status == "done"
    assert network_spec.network_check_skills() == ["network-services", "default-credentials"]


def test_a_change_driven_row_naming_no_check_is_settled_in_the_plans_own_vocabulary(isolated_dast):
    """A change-analyst hallucinated/stale skill id must not queue a runner destined to fail resolving
    `skill-path` mid-run — and the row that says so must carry a status every plan reader has an arm for.

    A row settled with anything outside `PlanRowStatus` is neither pending nor settled to the status
    projection, so the run's scenario postconditions can never hold and the run never completes.
    """
    from tests.unit.test_cli_exit_codes import _armed_acme

    run_id = "2026-08-18_prod_deep_acme"
    _armed_acme(isolated_dast, run_id)
    payload = isolated_dast.root / f"{run_id}-analysis.json"
    payload.write_text(
        json.dumps({
            "summary": "test",
            "security_relevant": [],
            "prioritized_checks": [{
                "target": "https://acme.example.test",
                "skill": "totally-not-a-real-skill-xyz",
                "scope": "login",
                "rationale": "hallucinated",
            }],
        }),
        encoding="utf-8",
    )
    isolated_dast.run("set-analysis", run_id, "--file", str(payload))

    isolated_dast.run("plan-build", run_id)

    plan = plan_models_mod.CheckPlan.model_validate(
        json.loads((isolated_dast.history_dir / "runs" / run_id / "plan" / "check-plan.json").read_text())
    )
    row = next(row for row in plan.change_driven if row.skill == "totally-not-a-real-skill-xyz")
    assert row.status == plan_models_mod.PlanRowStatus.CANNOT_PERFORM
    assert "no check skill named" in row.rationale
    assert "hallucinated" in row.rationale


def test_plan_build_sets_change_analysis_done_from_file_existence_not_content(isolated_dast):
    """change_analysis_done means the change-analysis STEP RAN (set-analysis wrote the file),
    not that it found something notable — an empty/no-security-relevant-changes result is a
    legitimate, common outcome and must still count as done."""
    import json

    from tests.unit.test_cli_exit_codes import _armed_acme

    analyses = {
        # Run A: the analyst found something.
        "2026-08-18_prod_deep_acme": {
            "summary": "The login handler now trusts a forwarded header.",
            "security_relevant": [
                {"area": "auth", "change": "X-Forwarded-User honoured", "risk": "high", "why": "spoofable"}
            ],
            "prioritized_checks": [{"target": "https://acme.example.test", "skill": "auth", "scope": "login"}],
        },
        # Run B: the documented "genuinely ran but found nothing" result — must still count as done.
        "2026-08-19_prod_deep_acme": {
            "summary": "No security-relevant code changes since the previous run.",
            "security_relevant": [],
            "prioritized_checks": [],
        },
        # Run C: no change-analysis step at all (blackbox/network scenarios skip it) — stays not done.
        "2026-08-20_prod_deep_acme": None,
    }
    expected = {"2026-08-18_prod_deep_acme": True, "2026-08-19_prod_deep_acme": True,
                "2026-08-20_prod_deep_acme": False}
    for run_id, analysis in analyses.items():
        _armed_acme(isolated_dast, run_id)
        if analysis is not None:
            payload = isolated_dast.root / f"{run_id}-analysis.json"
            payload.write_text(json.dumps(analysis), encoding="utf-8")
            isolated_dast.run("set-analysis", run_id, "--file", str(payload))
        isolated_dast.run("plan-build", run_id)

    observed = {
        run_id: json.loads((isolated_dast.history_dir / "runs" / run_id / "run-state.json").read_text())[
            "change_analysis_done"
        ]
        for run_id in analyses
    }
    assert observed == expected


def test_a_spec_naming_a_scenario_the_engine_cannot_run_refuses_before_a_plan_exists(isolated_dast):
    """A plan built for an unimplemented scenario is a run held to the wrong floor, so it must not be built.

    The floor and the audit requirements both come from the scenario, and a spec is free to declare a
    `scenario_type` for one the engine does not carry. `plan-build` names the scenario and stops with 2,
    writing no plan over the one the run holds, rather than planning the target as if it were ordinary and
    leaving the disagreement to surface at the audit, after the run had already happened.
    """
    from tests.unit.test_cli_exit_codes import ACME_SPEC, _armed_acme

    run_id = "2026-08-18_test_deep_acme"
    _armed_acme(isolated_dast, run_id)
    plan_file = isolated_dast.history_dir / "runs" / run_id / "plan" / "check-plan.json"
    armed_plan = plan_file.read_bytes()
    isolated_dast.add_target("acme", ACME_SPEC + "scenario_type: pci\n")

    result = isolated_dast.run("plan-build", run_id, check=False)

    assert result.returncode == 2, result.stdout + result.stderr
    assert "pci" in result.stdout
    # The plan the run was armed with stands: nothing was planned for the unknown scenario.
    assert plan_file.read_bytes() == armed_plan


def test_a_source_driven_targets_floor_is_its_static_checks_and_nothing_the_scenario_adds(isolated_dast):
    """The two halves stay distinguishable now that every scenario is asked for its own rows.

    A scenario whose floor is entirely the spec's static list adds none, so the built floor has to be exactly
    the `required_checks[]` rows with no origin — a scenario that started contributing rows here would put
    untested ids into the worklist the audit then holds the run to.
    """
    spec = targets_mod.TargetSpec.from_mapping(
        {
            "sources": [{"repo": "app", "path": "src", "role": "core"}],
            "environments": {"default_tier": "test", "test": {"addresses": {"app": "https://app.example.com"}}},
            "assets": [{"id": "app", "required_checks": [{"id": "REQ-1", "skill": "auth", "scope": "/login"}]}],
        }
    )

    rows = plan_state_mod._floor_rows(plan_state_mod._PlanInputs.of(spec, spec.resolve_environment("")))

    assert [(row.id, row.origin, row.target) for row in rows] == [("REQ-1", "required", "https://app.example.com")]


def test_an_asset_list_on_a_target_whose_scenario_has_no_asset_floor_is_refused(isolated_dast, capsys):
    """Two gates enter this branch independently, and their disagreement has to be a refusal a person can read.

    `--assets-file` is what enters it; the scenario comes from the spec. A spec declaring no `scenario_type` derives
    to `blackbox` or `source-driven`, neither of which builds a floor from assets — so before this refusal existed the
    run built `NET-<asset>-<skill>` rows for a scenario that has no such floor, and after the first fix it raised a
    bare `KeyError` out of the command. What it must do is what this module's other refusals do: say what is wrong and
    exit 2, before anything is written.
    """
    spec = targets_mod.TargetSpec.from_mapping(
        {
            "environments": {"default_tier": "test", "test": {"addresses": {"app": "https://app.example.com"}}},
            "assets": [{"id": "app", "required_checks": [{"id": "STATIC-1", "skill": "xss"}]}],
        }
    )

    try:
        plan_state_mod._floor_rows(
            plan_state_mod._PlanInputs.of(spec, spec.resolve_environment("")), assets=["a.example.com"])
    except SystemExit as refusal:
        assert refusal.code == 2
    else:
        raise AssertionError("an asset list on a non-network target built a floor instead of refusing")

    assert "--assets-file" in capsys.readouterr().out


def test_a_finding_is_placed_on_the_asset_its_verdict_named(tmp_path):
    """The two fields an agent fills in deliberately, and nothing else: the asset `dast check --target` was
    given, and the asset this scenario's own `NET-<asset>-<skill>` id names. A finding that filled in neither
    is one no run can place, so it comes back unplaced.
    """
    _write_pool(tmp_path, ["Picked.Example.com", "other.example.com"])

    placed = scenarios_registry.resolve("network").finding_assets(
        _network_spec(),
        workspace_dir=str(tmp_path),
        findings=[
            scenarios_base.RecordedFinding(recorded_target="picked.example.com"),
            scenarios_base.RecordedFinding(check_id="NET-other-example-com-network-services"),
            scenarios_base.RecordedFinding(recorded_target="perimeter", check_id="XPL-race-condition"),
        ],
    )

    assert placed == ("picked.example.com", "other.example.com", "")


def test_a_target_whose_discovery_has_not_run_places_nothing(tmp_path):
    """Before discovery writes its pool, no finding can be said to be on an asset of it."""
    placed = scenarios_registry.resolve("network").finding_assets(
        _network_spec(),
        workspace_dir=str(tmp_path),
        findings=[scenarios_base.RecordedFinding(recorded_target="picked.example.com")],
    )

    assert placed == ("",)


def test_a_plan_row_is_addressed_by_its_current_plan_id(tmp_path):
    """A re-test runner uses the current row id; historical check_id is provenance, not a selector.

    An address that names nothing must refuse rather than answer with whatever matched loosely, or the
    caller receives a row it never asked for.
    """
    runs_dir = tmp_path / "runs"
    (runs_dir / "r1" / "plan").mkdir(parents=True)
    (runs_dir / "r1" / "plan" / "check-plan.json").write_text(
        json.dumps(
            {
                "retest": [
                    {"id": "retest-0a1b2c", "check_id": "NET-a-example-com-network-services"},
                    {"id": "retest-9f8e7d", "check_id": "CHK-2", "skill": "network-services", "scope": "/first"},
                    {"id": "retest-112233", "check_id": "CHK-3", "skill": "network-services", "scope": "/second"},
                ]
            }
        )
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir)

    def ask(row_id="", skill="", scope=""):
        return plan_queries.cmd_plan_row(
            SimpleNamespace(run_id="r1", section="retest", id=row_id, skill=skill, scope=scope), layout=layout
        )

    by_minted = ask(row_id="retest-0a1b2c")
    by_check_id = ask(row_id="NET-a-example-com-network-services")
    by_nothing = ask()
    # A row with no id of its own is addressed by skill, and `--scope` is what separates one skill's two rows;
    # without it the caller gets whichever matched, and runs one scope's methodology against the other.
    by_skill_and_scope = ask(skill="network-services", scope="/second")
    by_skill_alone = ask(skill="network-services")

    assert by_minted is None and by_check_id == 3
    assert by_nothing == 3
    assert by_skill_and_scope is None
    assert by_skill_alone == 3
