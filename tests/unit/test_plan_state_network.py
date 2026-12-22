import datetime
import functools
import json
import shutil
import sqlite3
import types
from pathlib import Path
from types import SimpleNamespace

from dastlib.domain import plan_models as plan_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_state as plan_state_mod, regression_planning as regression_planning_mod
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry
from dastlib.store import history_store as history_store_mod
from dastlib.workflow import result_identity as result_identity_mod, skill_arguments as skill_arguments_mod

from tests.conftest import (
    TEST_CHECKS,
    TEST_SKILL_PROJECT,
    instance_layout,
    network_services_spec as _network_spec,
    write_asset_pool as _write_pool,
    write_check_plan,
)


def _performable_run():
    """The production performability answer, over the public check inputs and a run that has a
    callback channel and one source checkout.

    The real owner rather than a stand-in that says yes: "can this row be performed" is the question
    the planner now spends the run's share on, and an answer no run produces would let a pacing case
    pass against rows a real run would never pace.
    """
    return plan_state_mod._performable(
        _check_skill_path,
        skill_arguments_mod.run_values(
            target="", callback={"host": "per-job"}, oob={}, work_dir="/work",
            source_checkouts={"core": "/src/core"},
        ),
    )




def _check_skill_path(skill):
    """The production resolver over the public check inputs directory.

    The inputs declare argument requirements; the production resolver decides which rows can run.
    """
    return skill_arguments_mod.check_skill_path(str(TEST_SKILL_PROJECT), skill)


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


def _register_in_plan(tmp_path, run_id, rows):
    """The plan of a prior run, registering the checks its verdicts were recorded against.

    Written beside the history rather than stubbed, because that pairing is what a real installation
    has: the database says a verdict happened and the run's own plan says what the work was. A
    planner asking "which check produced this" reads the plan, so a fixture that omits it is a
    fixture of a damaged installation.
    """
    write_check_plan(
        _runs_dir(tmp_path) / run_id,
        [
            {"id": check_id, "origin": "scenario", "skill": skill, "target": target,
             "repository": repository}
            for check_id, skill, target, repository in (_padded(row) for row in rows)
        ],
    )


def _padded(row):
    """A fixture row names its repository or does not; a target with one repository names none."""
    check_id, skill, target, *repository = row
    return check_id, skill, target, (repository[0] if repository else "")


def _runs_dir(tmp_path):
    return Path(tmp_path) / "runs"


def _registered_work(tmp_path):
    """The production resolver over the prior runs a history fixture laid down under this root.

    It refuses a root no fixture wrote, because the two take their root separately and must agree:
    pointed at an empty tree the resolver answers nothing, every finding reads as work the run cannot
    perform, and a case asserting `pending` still passes — the row was never costed rather than
    selected. That is the shape this guard exists to make loud.
    """
    runs = _runs_dir(tmp_path)
    assert runs.is_dir(), f"no prior run was written under {runs}; this resolver would answer nothing"
    return functools.partial(result_identity_mod.registered_check_sources, str(runs))


def _perimeter_history(tmp_path, findings, *, recorded_by="cors"):
    """A history holding one perimeter run's confirmed findings, in the two tables the plan reads,
    with that run's own plan registering the check behind each of them.

    `findings` are `(check_id, item, recorded_target)` — the id a verdict was recorded under and the asset
    `dast check --target` was given, which are the two fields a scenario places a finding from.
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    database_path = tmp_path / "history.db"
    connection = sqlite3.connect(database_path)
    connection.execute("CREATE TABLE runs (run_id TEXT, run_date TEXT, target TEXT)")
    connection.execute("CREATE TABLE check_results (run_id TEXT, target TEXT, item TEXT, status TEXT, check_id TEXT)")
    connection.execute("INSERT INTO runs VALUES ('r1', '2026-08-01', 'perimeter')")
    connection.executemany(
        "INSERT INTO check_results VALUES ('r1', ?, ?, 'vuln', ?)",
        [(recorded_target, item, check_id) for check_id, item, recorded_target in findings],
    )
    connection.commit()
    connection.close()
    _register_in_plan(tmp_path, "r1", [
        (check_id, _skill_for(recorded_by, check_id), recorded_target)
        for check_id, _item, recorded_target in findings
    ])
    return history_store_mod.HistoryDatabase(
        path=str(database_path), open_connection=lambda: sqlite3.connect(database_path)
    )


def _skill_for(recorded_by, check_id):
    """One check for every row, or a per-row answer where the case turns on telling them apart."""
    return recorded_by.get(check_id, "") if isinstance(recorded_by, dict) else recorded_by


def test_a_prior_finding_off_this_runs_scope_is_settled_without_a_runner(tmp_path):
    """The regression phase spends one check-runner per `pending` row, and a perimeter run selects a slice of
    a pool of hundreds. Re-testing every finding the target ever had made that phase the run's largest single
    cost while returning verdicts about assets the run was not looking at.
    """
    history = _perimeter_history(
        tmp_path,
        [
            ("AGENT-debug-console", "Django DEBUG console", "old.example.com"),
            ("AGENT-upload", "unauthenticated upload", "picked.example.com"),
            ("NET-other-example-com-network-services", "exposed service", "perimeter"),
            ("AGENT-credential-reuse", "credential from old.example.com reused across the estate", "perimeter"),
        ],
    )
    _write_pool(tmp_path, ["old.example.com", "picked.example.com", "other.example.com"])

    rows = _regression(tmp_path, history, assets=["picked.example.com"])

    by_item = {row.item: row for row in rows}
    assert by_item["Django DEBUG console"].status == plan_models_mod.PlanRowStatus.OUT_OF_SCOPE
    assert by_item["Django DEBUG console"].target == "old.example.com"
    assert by_item["exposed service"].status == plan_models_mod.PlanRowStatus.OUT_OF_SCOPE
    assert by_item["unauthenticated upload"].status == "pending"
    # It names a pooled asset the run did not select, but only in its prose. Prose says what a finding mentions,
    # not what it is on, so the run cannot place it and re-tests it.
    assert by_item["credential from old.example.com reused across the estate"].status == "pending"


def test_a_run_that_selected_no_scope_re_tests_every_prior_finding(tmp_path):
    """Two runs must keep re-testing everything: a single-host target, whose scenario places no finding, and a
    perimeter run built without `--assets-file`, which has a pool but no selection to be outside of. Scoping
    against an empty selection would settle every prior finding and regress nothing at all.
    """
    history = _perimeter_history(
        tmp_path,
        [
            ("CHK-1", "stored XSS", "app.example.com"),
            ("AGENT-session-fixation", "session fixation", "app.example.com"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])

    no_scenario = _regression(
        tmp_path, history, spec=targets_mod.TargetSpec.from_mapping({"name": "perimeter", "scenario_type": "blackbox"}))
    no_selection = _regression(tmp_path, history)

    assert [row.status for row in no_scenario] == ["pending", "pending"]
    assert [row.status for row in no_selection] == ["pending", "pending"]


def test_a_row_the_run_brought_back_into_scope_is_re_tested(tmp_path):
    """`plan-build` runs more than once in a run, and the second build reads the first build's plan for the
    statuses to carry. A row settled by a narrow scope must not carry that settlement into a build whose scope
    now includes it — the run would re-test nothing it had just brought in, and say nothing about it.
    """
    history = _perimeter_history(tmp_path, [("AGENT-debug-console", "Django DEBUG console", "old.example.com")])
    _write_pool(tmp_path, ["old.example.com", "picked.example.com"])

    settled = _regression(tmp_path, history, assets=["picked.example.com"])
    carried = {("regression", settled[0].id): settled[0].status}
    rebuilt = _regression(tmp_path, history, previous=carried, assets=["old.example.com"])

    # And the reverse: a scope narrowed between two builds withdraws the row, over a carried `pending`.
    renarrowed = _regression(
        tmp_path, history, previous={("regression", settled[0].id): "pending"}, assets=["picked.example.com"])

    assert settled[0].status == plan_models_mod.PlanRowStatus.OUT_OF_SCOPE
    assert rebuilt[0].status == "pending"
    assert renarrowed[0].status == plan_models_mod.PlanRowStatus.OUT_OF_SCOPE


def test_a_regression_set_built_twice_holds_the_same_rows(tmp_path):
    """A regression verdict is stored as a `vuln` row of its own, keyed by the id the plan minted for it. Read
    back as a prior finding, the same defect returns under a prefix that doubles once per run. And two findings
    whose slugs agree in their first 48 characters must not share one id, which `plan-mark --id` cannot address
    apart — nor may an id move between them when the store returns them in a different order.
    """
    long_prefix = "shared example description prefix that deliberately exceeds forty-eight characters"
    # The id a previous run's plan minted for the first finding, recorded back as that re-test's own verdict.
    minted = regression_planning_mod._regression_row_id(
        "NET-example-auth", "Example authentication check", "perimeter"
    )
    findings = [
        ("NET-example-auth", "Example authentication check", "perimeter"),
        (minted, "Example authentication check", "perimeter"),
        # Ids an agent chose for tracker-issue re-tests. They share the prefix and must survive — including
        # one whose tail is six hex-looking characters, which a bare digest test would read as minted.
        ("REG-ISSUE-24", "First example prior finding", "perimeter"),
        ("REG-ISSUE-123456", "Second example prior finding", "perimeter"),
        ("AGENT-form", f"{long_prefix} — via the form", "perimeter"),
        ("AGENT-api", f"{long_prefix} — via the API", "perimeter"),
    ]
    rows = _regression(tmp_path, _perimeter_history(tmp_path, findings))
    # The history is built first: it is what lays down the prior runs the resolver then reads.
    backwards = _perimeter_history(tmp_path / "b", list(reversed(findings)))
    reordered = _regression(tmp_path, backwards, work_root=tmp_path / "b")

    assert sorted(row.check_id for row in rows) == [
        "AGENT-api",
        "AGENT-form",
        "NET-example-auth",
        "REG-ISSUE-123456",
        "REG-ISSUE-24",
    ]
    assert len({row.id for row in rows}) == len(rows)
    assert {row.item: row.id for row in rows} == {row.item: row.id for row in reordered}


def test_a_finding_is_placed_on_the_asset_its_verdict_named(tmp_path):
    """The two fields an agent fills in deliberately, and nothing else: the asset `dast check --target` was
    given, and the asset this scenario's own `NET-<asset>-<skill>` id names. A finding that filled in neither
    is one no run can place, so it comes back unplaced and is re-tested.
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
    """A run that plans before discovery writes its pool must regress everything, not settle everything."""
    placed = scenarios_registry.resolve("network").finding_assets(
        _network_spec(),
        workspace_dir=str(tmp_path),
        findings=[scenarios_base.RecordedFinding(recorded_target="picked.example.com")],
    )

    assert placed == ("",)


def test_a_plan_row_is_addressed_by_its_current_plan_id(tmp_path):
    """A regression runner uses the current row id; historical check_id is provenance, not a selector.

    An address that names nothing must refuse rather than answer with whatever matched loosely, or the
    caller receives a row it never asked for.
    """
    runs_dir = tmp_path / "runs"
    (runs_dir / "r1" / "plan").mkdir(parents=True)
    (runs_dir / "r1" / "plan" / "check-plan.json").write_text(
        json.dumps(
            {
                "regression": [
                    {"id": "REG-old-finding-gen0a1b2c", "check_id": "NET-a-example-com-network-services"},
                    {"id": "REG-other-gen9f8e7d", "check_id": "CHK-2", "skill": "network-services", "scope": "/first"},
                    {"id": "REG-third-gen112233", "check_id": "CHK-3", "skill": "network-services", "scope": "/second"},
                ]
            }
        )
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir)

    def ask(row_id="", skill="", scope=""):
        return plan_state_mod.cmd_plan_row(
            SimpleNamespace(run_id="r1", section="regression", id=row_id, skill=skill, scope=scope), layout=layout
        )

    by_minted = ask(row_id="REG-old-finding-gen0a1b2c")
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


def _perimeter_history_dated(tmp_path, rows, *, recorded_by="cors"):
    """History where each verdict carries its own run and date — `(run_date, check_id, item, target, status)`
    — and each of those runs keeps the plan that registered its verdict's check.

    `recorded_by` is one check for every row, or a `{check_id: skill}` answer where the case turns on
    telling two findings' checks apart.
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    database_path = tmp_path / "history.db"
    connection = sqlite3.connect(database_path)
    connection.execute("CREATE TABLE runs (run_id TEXT, run_date TEXT, target TEXT)")
    connection.execute("CREATE TABLE check_results (run_id TEXT, target TEXT, item TEXT, status TEXT, check_id TEXT)")
    for index, (run_date, check_id, item, recorded_target, status) in enumerate(rows):
        run_id = f"r{index}"
        connection.execute("INSERT INTO runs VALUES (?, ?, 'perimeter')", (run_id, run_date))
        connection.execute(
            "INSERT INTO check_results VALUES (?, ?, ?, ?, ?)", (run_id, recorded_target, item, status, check_id)
        )
        _register_in_plan(tmp_path, run_id, [(check_id, _skill_for(recorded_by, check_id), recorded_target)])
    connection.commit()
    connection.close()
    return history_store_mod.HistoryDatabase(
        path=str(database_path), open_connection=lambda: sqlite3.connect(database_path)
    )


def test_a_finding_settled_days_ago_is_not_re_tested_again_tonight(tmp_path):
    """A settled finding rests until the cooldown passes instead of consuming every nightly run's budget."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-08-18", "CHK-settled", "settled yesterday", "app.example.com", "vuln"),
            ("2026-06-01", "CHK-untouched", "untouched for months", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["app.example.com"], assets_of=assets_of, today=today,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    by_item = {row.item: row for row in rows}
    assert by_item["untouched for months"].status == "pending"
    assert by_item["settled yesterday"].status == "deferred-rotation"
    assert "cooldown" in by_item["settled yesterday"].rationale


def test_a_row_that_answered_nothing_does_not_buy_a_finding_another_cooldown(tmp_path):
    """`not-tested` is a row that makes no claim — Phase 5 records it for a regression row it could not work.
    Letting its date rest the finding is the worst outcome available: a confirmed vulnerability stops being
    re-tested, the run record says it was recently answered, and each run's fresh `not-tested` re-arms the
    cooldown, so it rests forever. Both routes a date can arrive by are covered — the finding's own key, and
    a Phase-5 re-test recorded against the row it re-tested."""
    today = datetime.date(2026, 8, 19)
    _write_pool(tmp_path / "own", ["app.example.com"])
    _write_pool(tmp_path / "retest", ["app.example.com"])

    own = _perimeter_history_dated(
        tmp_path / "own",
        [
            ("2026-06-01", "CHK-declined", "declined defect", "app.example.com", "vuln"),
            ("2026-08-18", "CHK-follow-up", "declined defect", "app.example.com", "not-tested"),
        ],
    )
    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=own,
        work_of=_registered_work(tmp_path / "own"),
        performable=_performable_run(),
        in_scope=["app.example.com"],
        assets_of=_network_assets_of(tmp_path / "own"),
        today=today,
    )
    # The check as well as the status: `pending` is the word for both "selected" and "handed to the
    # settler", so a status alone cannot tell a costed row from one that was never costed.
    assert [(row.status, row.skill) for row in rows] == [("pending", "cors")]

    row_id = rows[0].id
    retest = _perimeter_history_dated(
        tmp_path / "retest",
        [
            ("2026-06-01", "CHK-declined", "declined defect", "app.example.com", "vuln"),
            ("2026-08-18", row_id, "declined defect", "app.example.com", "not-tested"),
        ],
    )
    still_due = plan_state_mod.regression_items(
        "perimeter",
        history_db=retest,
        work_of=_registered_work(tmp_path / "retest"),
        performable=_performable_run(),
        in_scope=["app.example.com"],
        assets_of=_network_assets_of(tmp_path / "retest"),
        today=today,
    )
    assert [(row.status, row.skill) for row in still_due] == [("pending", "cors")]


def test_a_finding_re_tested_and_found_fixed_still_rests(tmp_path):
    """The date that matters is the last verdict of ANY status. A finding re-tested and found `safe` has
    been answered just as much as one found still open, so both verdicts restart the cooldown."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-06-01", "CHK-1", "old confirmed defect", "app.example.com", "vuln"),
            ("2026-08-18", "CHK-1", "old confirmed defect", "app.example.com", "safe"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["app.example.com"], assets_of=assets_of, today=today,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    assert [row.status for row in rows] == ["deferred-rotation"]


def test_a_re_test_row_names_the_check_that_produced_its_own_finding(tmp_path):
    """A plan row is handed to a check runner as one methodology bound to one asset, so a row naming no
    check is a job that dies at packet build with no verdict against it.

    Two findings whose registered work names different checks, answered from the address asked about:
    a planner that asked under a swapped or mis-paired address would hand a row the other finding's
    check, which one finding and one constant answer could not tell apart.
    """
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-06-01", "NET-app-cors", "reflected origin", "app.example.com", "vuln"),
            ("2026-06-02", "NET-app-idor", "object reference", "app.example.com", "vuln"),
        ],
        recorded_by={"NET-app-cors": "cors", "NET-app-idor": "idor"},
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        in_scope=["app.example.com"],
        assets_of=assets_of,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        today=today,
    )

    assert {(row.item, row.skill) for row in rows} == {
        ("reflected origin", "cors"),
        ("object reference", "idor"),
    }
    assert {row.status for row in rows} == {"pending"}


def test_a_re_test_of_a_source_finding_binds_the_checkout_the_original_work_read(tmp_path):
    """A target naming several repositories cannot bind `source_root` from the check alone, so a
    re-test carrying the methodology and not the checkout is refused by the argument map and settles
    with a message telling its author to declare a repository — on a row the engine itself minted.
    The pair is one answer to "what did this check read", so both travel.
    """
    history = _perimeter_history_dated(
        tmp_path,
        [("2026-06-01", "SRC-GO", "unauthenticated endpoints", "app.example.com", "vuln")],
        recorded_by={"SRC-GO": "source-review"},
    )
    # The prior run's own plan bound a checkout, which is the fact the re-test has to inherit.
    _register_in_plan(tmp_path, "r0", [("SRC-GO", "source-review", "app.example.com", "core")])
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        in_scope=["app.example.com"],
        assets_of=assets_of,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        today=datetime.date(2026, 8, 19),
    )

    assert [(row.skill, row.repository) for row in rows] == [("source-review", "core")]

    values = skill_arguments_mod.run_values(
        target="", callback={}, oob={}, work_dir="/w",
        source_checkouts={"core": "/src/core", "portal_source": "/src/cp"},
        repository=rows[0].repository,
    )
    source_review = (TEST_CHECKS / "source-review.md").read_text(encoding="utf-8")
    assert skill_arguments_mod.unsatisfiable_at_plan(source_review, values) == ""


def test_a_re_test_whose_source_run_no_longer_registers_the_work_says_so(tmp_path):
    """The settler closes a row naming no check with a reason that reads as a defect in the row. True
    of a row an author wrote; misleading for one the engine minted from a run whose plan is gone, and
    an operator chasing it would look in the spec rather than at the prior run.
    """
    history = _perimeter_history_dated(
        tmp_path,
        [("2026-06-01", "NET-app-cors", "reflected origin", "app.example.com", "vuln")],
    )
    # The state this is about: the verdict is in the history and that run's plan is not on disk.
    shutil.rmtree(_runs_dir(tmp_path) / "r0")
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)
    ask = dict(history_db=history, in_scope=["app.example.com"], assets_of=assets_of,
               work_of=_registered_work(tmp_path), performable=_performable_run(),
               today=datetime.date(2026, 8, 19))

    rows = plan_state_mod.regression_items("perimeter", **ask)

    assert [row.skill for row in rows] == [""]
    assert "no longer registers NET-app-cors" in rows[0].rationale

    # The mirror case, which must NOT get that reason: the plan is there and registers no check, so
    # the answer is in the work's own record and the settler's "names no check" is the true one.
    _register_in_plan(tmp_path, "r0", [("NET-app-cors", "", "app.example.com")])
    registers_no_check = plan_state_mod.regression_items("perimeter", **ask)

    assert [row.skill for row in registers_no_check] == [""]
    assert registers_no_check[0].rationale == ""


def test_a_finding_nothing_can_re_test_does_not_spend_the_runs_share_of_re_tests(tmp_path):
    """A row naming no check settles `cannot-perform`, so no verdict is ever recorded against it, so
    its age grows forever and oldest-first can hand it the same slot every night without testing anything.
    """
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-01-01", "NET-app-old-a", "ancient unresolvable a", "app.example.com", "vuln"),
            ("2026-01-02", "NET-app-old-b", "ancient unresolvable b", "app.example.com", "vuln"),
            ("2026-06-01", "NET-app-cors", "reflected origin", "app.example.com", "vuln"),
        ],
    )
    # Remove both older run folders to exercise unresolved historical source rows.
    for stale in ("r0", "r1"):
        shutil.rmtree(_runs_dir(tmp_path) / stale)
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        in_scope=["app.example.com"],
        assets_of=assets_of,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        # One slot, and the two findings nothing can re-test are older than the one that can.
        max_rows=1,
        today=datetime.date(2026, 8, 19),
    )

    performable = [row for row in rows if row.skill]
    assert [(row.item, row.status) for row in performable] == [("reflected origin", "pending")]
    # The two still appear, so the audit counts them and the settler names them; they just took no slot.
    assert {row.status for row in rows if not row.skill} == {"pending"}


def test_one_run_takes_the_oldest_findings_up_to_the_cap(tmp_path):
    """The cooldown alone turns "all of them every night" into "all of them one night in fourteen", which is
    the same pile moved rather than spread. The cap plus oldest-first spreads it, so a run works through the
    backlog instead of taking it in one bite."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            (f"2026-0{month}-01", f"CHK-{month}", f"finding {month}", "app.example.com", "vuln")
            for month in (1, 2, 3, 4)
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["app.example.com"], assets_of=assets_of, today=today,
        max_rows=2, work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    taken = sorted(row.item for row in rows if row.status == "pending")
    assert taken == ["finding 1", "finding 2"]
    assert all("already took" in row.rationale for row in rows if row.status == "deferred-rotation")


def test_a_finding_on_a_host_the_pool_no_longer_carries_is_out_of_scope_not_unplaceable(tmp_path):
    """The perimeter pool is discovered fresh each run and names come and go. Reading "absent from today's
    pool" as "cannot place" made the branded QA vhosts and bare IPs of earlier runs unplaceable, and an
    unplaceable finding is dispatched on every run forever. Absent from the pool means this run did not
    select it. Only the program's own name stays unplaceable — it names no asset at all."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-06-01", "CHK-label", "Toy label exposure on a retired sample host", "retired.example.test", "vuln"),
            ("2026-06-01", "CHK-estate", "estate-wide posture gap", "perimeter", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["picked.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["picked.example.com"], assets_of=assets_of, today=today,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    by_item = {row.item: row for row in rows}
    assert by_item["Toy label exposure on a retired sample host"].status == plan_models_mod.PlanRowStatus.OUT_OF_SCOPE
    assert by_item["Toy label exposure on a retired sample host"].target == "retired.example.test"
    assert by_item["estate-wide posture gap"].status == "pending"
    assert by_item["estate-wide posture gap"].target == ""


def test_a_target_paces_its_own_regression_channel(tmp_path):
    """The pacing is the target's to state, beside the `network_scope` tunables that pace the endpoint axis
    the same way. The engine holds the value a target that says nothing gets, in one place, so a run's pacing
    is never two numbers in two files disagreeing."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-08-09", "CHK-settled", "settled ten days ago", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)
    scoped = ["app.example.com"]

    patient = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        in_scope=scoped,
        assets_of=assets_of,
        today=today,
        cooldown_days=plan_state_mod.REGRESSION_COOLDOWN_DAYS,
    )
    impatient = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=scoped, assets_of=assets_of, today=today,
        cooldown_days=7, work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    assert [row.status for row in patient] == ["deferred-rotation"]
    assert [row.status for row in impatient] == ["pending"]


def test_a_spec_that_states_no_pacing_gets_the_engine_default(isolated_dast):
    """And the reverse of the test above: the fallback is reached through the spec accessor, so a target
    with no `regression:` block runs on the number the engine states rather than on zero."""
    spec = targets_mod.TargetSpec.from_mapping({"name": "probe-estate", "scenario_type": "network"})
    stated = targets_mod.TargetSpec.from_mapping(
        {"name": "probe-estate", "scenario_type": "network", "regression": {"cooldown_days": 3}}
    )

    assert spec.regression_setting("cooldown_days", plan_state_mod.REGRESSION_COOLDOWN_DAYS) == 14
    assert spec.regression_setting("max_rows_per_run", plan_state_mod.REGRESSION_MAX_ROWS_PER_RUN) == 10
    assert stated.regression_setting("cooldown_days", plan_state_mod.REGRESSION_COOLDOWN_DAYS) == 3


def test_a_targets_own_pacing_reaches_the_plan_the_run_executes(tmp_path):
    """The accessor is proven and the planner is proven; what this proves is the wire between them, by
    running the command the run runs. Misspell either key at the one call site — `cooldown` for
    `cooldown_days` — and the accessor silently returns the engine default, the target paces at 14/10
    whatever its spec says, and the deferral rationale quotes the engine's number to the operator as though
    it were theirs. Every other test in this file stays green; this one goes red."""
    # `cmd_plan_build` takes no `today`, so this case is dated against the clock it will actually read.
    # Pinning a literal here is what makes a test go red on a calendar rather than on a code change.
    answered = datetime.date.today() - datetime.timedelta(days=2)
    older = datetime.date.today() - datetime.timedelta(days=60)
    runs_dir = _runs_dir(tmp_path)
    history = _perimeter_history_dated(
        tmp_path,
        [
            (answered.isoformat(), "CHK-recent", "answered two days ago", "app.example.com", "vuln"),
            (older.isoformat(), "CHK-old", "answered two months ago", "app.example.com", "vuln"),
        ],
    )
    workspace = tmp_path / "workspace"
    _write_pool(workspace, ["app.example.com"])
    run_id = "2026-08-19_external_deep_perimeter"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "snapshot" / "baseline.json").write_text(
        json.dumps({"run_id": run_id, "target": "perimeter", "run_date": answered.isoformat()})
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir)
    args = types.SimpleNamespace(run_id=run_id, target="perimeter", top=8, assets_file="")

    def plan_rows_under(spec_mapping):
        plan_state_mod.cmd_plan_build(
            args,
            layout=layout,
            load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(spec_mapping),
            history_db=history,
            # `network-services` is a check, so the floor row it builds stays performable and the
            # regression statuses under test are the pacing's own.
            check_skill_path=_check_skill_path,
        )
        plan = json.loads((runs_dir / run_id / "plan" / "check-plan.json").read_text())
        return plan["regression"]

    def statuses_under(spec_mapping):
        return [row["status"] for row in plan_rows_under(spec_mapping)]

    patient = {"name": "probe-estate", "scenario_type": "network", "network_checks": [{"skill": "network-services"}]}
    # Silent by default: the recent one rests, the old one is due — the engine's own 14/10.
    assert sorted(statuses_under(patient)) == ["deferred-rotation", "pending"]
    # `cooldown_days` reaching the planner: a one-day cooldown makes BOTH due.
    assert statuses_under({**patient, "regression": {"cooldown_days": 1}}) == ["pending", "pending"]
    # `max_rows_per_run` reaching it: both due, but this run's share is one, oldest first. Asserted
    # separately because a misspelling of either key reads the same and fails the same silent way.
    paced = plan_rows_under({**patient, "regression": {"cooldown_days": 1, "max_rows_per_run": 1}})
    assert sorted((row["item"], row["status"]) for row in paced) == [
        ("answered two days ago", plan_models_mod.PlanRowStatus.DEFERRED_ROTATION),
        ("answered two months ago", "pending"),
    ]


def test_a_run_whose_pool_is_missing_settles_nothing_out_of_scope(tmp_path):
    """The scenario answers "" for four different conditions and only one of them is "a host the pool lost".
    One of the other three is "discovery has not written the pool yet", where EVERY finding comes back
    unplaceable — and reading that as "none of these hosts was selected" settles every prior confirmed
    vulnerability of the target and re-tests none of them, with nothing saying so."""
    today = datetime.date(2026, 8, 19)
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-01-01", "CHK-old-defect", "old defect on a real host", "app.example.com", "vuln"),
        ],
    )
    # No pool file at all: `finding_assets` returns "" for everything, including the selected host.
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["picked.example.com"], assets_of=assets_of, today=today,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    assert [row.status for row in rows] == ["pending"]
    assert rows[0].target == ""


def test_a_re_test_recorded_the_phase_5_way_refreshes_its_finding_s_clock(tmp_path):
    """Phase 5 records a re-test as `REG-<row id>: what happened`, a different key from the finding it
    answers for. Counting only verdicts recorded under the finding's own key left an item-keyed finding —
    the perimeter majority — dated from its original discovery forever: always past the cooldown, always
    first in the queue, and so taking a slot on every run. The date has to land on the row it re-tested."""
    today = datetime.date(2026, 8, 19)
    row_id = regression_planning_mod._regression_row_id("CHK-upload", "anonymous upload", "app.example.com")
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-01-01", "CHK-upload", "anonymous upload", "app.example.com", "vuln"),
            ("2026-08-18", row_id, "anonymous upload", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter", history_db=history, in_scope=["app.example.com"], assets_of=assets_of, today=today,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
    )

    # One row — the re-test is this set's own output, not a second finding — and it rests, because it was
    # answered yesterday even though its own key was last written in January.
    assert [(row.item, row.status) for row in rows] == [("anonymous upload", "deferred-rotation")]
    assert "1 day(s) ago" in rows[0].rationale


def test_the_run_takes_the_engine_s_share_when_nothing_narrows_it(tmp_path):
    """`_regression_rows` is the only production caller, and every other test passes its own knobs — so the
    figure a nightly run actually uses was depended on by nothing: set it to 1 and the suite stayed green
    while each run selected too little of the pending backlog."""
    history = _perimeter_history_dated(
        tmp_path,
        [(f"2026-0{month}-01", f"CHK-{month}", f"finding {month}", "app.example.com", "vuln") for month in (1, 2, 3)]
        + [
            (f"2026-0{month}-01", f"CHK-1{month}", f"finding 1{month}", "app.example.com", "vuln")
            for month in (1, 2, 3)
        ]
        + [
            (f"2026-0{month}-01", f"CHK-2{month}", f"finding 2{month}", "app.example.com", "vuln")
            for month in (1, 2, 3)
        ]
        + [
            ("2026-01-01", "CHK-30", "finding 30", "app.example.com", "vuln"),
            ("2026-01-01", "CHK-31", "finding 31", "app.example.com", "vuln"),
            ("2026-01-01", "CHK-32", "finding 32", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])

    rows = _regression(tmp_path, history, assets=["app.example.com"], today=datetime.date(2026, 8, 19))

    working = [row for row in rows if row.status == "pending"]
    assert len(rows) == 12
    assert len(working) == plan_state_mod.REGRESSION_MAX_ROWS_PER_RUN
    deferred = plan_models_mod.PlanRowStatus.DEFERRED_ROTATION
    assert all("already took" in row.rationale for row in rows if row.status == deferred)


def test_a_carried_status_does_not_resurrect_a_row_this_build_deferred(tmp_path):
    """`plan-build` runs more than once in a run and reads the previous plan for statuses to carry. Scope
    already had this guard; the cooldown needs the same one, or the second build of a run undoes the first
    build's deferral and re-tests a finding it had just decided to rest."""
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-08-18", "CHK-settled", "settled yesterday", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    paced = _network_spec(regression={"cooldown_days": 14})
    scoped = ["app.example.com"]

    today = datetime.date(2026, 8, 19)
    first = _regression(tmp_path, history, spec=paced, assets=scoped, today=today)
    carried = {("regression", first[0].id): "pending"}
    rebuilt = _regression(tmp_path, history, spec=paced, previous=carried, assets=scoped, today=today)

    assert first[0].status == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION
    assert rebuilt[0].status == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION


def test_a_bookkeeping_verdict_is_not_a_finding_this_run_owes_a_re_test(tmp_path):
    """A `FIX-COMMIT` row answers whether a commit fixed something and a `PRODVAL-` row answers
    whether the same defect reproduces on production. Neither is a finding anybody asked to re-test,
    and selecting one spends a slot of the run's regression cap on a question of the engine's own
    bookkeeping.
    """
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("2026-08-10", "CHK-real", "real finding", "app.example.com", "vuln"),
            ("2026-08-10", "FIX-COMMIT-CHK-real", "fix-commit by check id", "app.example.com", "vuln"),
            ("2026-08-10", "CHK-other", "FIX-COMMIT: bind added", "app.example.com", "vuln"),
            ("2026-08-10", "PRODVAL-CHK-real", "prodval by check id", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        in_scope=["app.example.com"],
        assets_of=assets_of,
        today=datetime.date(2026, 8, 19),
    )

    assert sorted(row.item for row in rows) == ["real finding"]


def test_a_finding_whose_history_cannot_be_dated_is_treated_as_due(tmp_path):
    """The cooldown fails open: a row nothing proves was re-tested is one to re-test. Asserted because the
    alternative — an unparseable date raising out of `plan-build` — takes the whole plan with it."""
    history = _perimeter_history_dated(
        tmp_path,
        [
            ("", "CHK-undatable", "undatable", "app.example.com", "vuln"),
            ("2026-08-18", "CHK-settled", "settled yesterday", "app.example.com", "vuln"),
        ],
    )
    _write_pool(tmp_path, ["app.example.com"])
    assets_of = _network_assets_of(tmp_path)

    rows = plan_state_mod.regression_items(
        "perimeter",
        history_db=history,
        work_of=_registered_work(tmp_path),
        performable=_performable_run(),
        in_scope=["app.example.com"],
        assets_of=assets_of,
        today=datetime.date(2026, 8, 19),
    )

    by_item = {row.item: row.status for row in rows}
    assert by_item["undatable"] == "pending"
    assert by_item["settled yesterday"] == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION


def _network_assets_of(tmp_path):
    """The planner's prior-finding placement for `_network_spec`, over the pool written under `tmp_path`."""
    inputs = plan_state_mod._PlanInputs.of(_network_spec(), targets_mod.ResolvedEnvironment(tier="test"))
    return plan_state_mod._assets_of(inputs, str(tmp_path))


def _regression(tmp_path, history, *, previous=None, assets=(), spec=None, environment=None, work_root=None,
                today=None, performable=None):
    """The regression section plan-build builds for a perimeter run of `spec` (the network target by default)
    over the pool written under `tmp_path`, through the planner's own wiring."""
    inputs = plan_state_mod._PlanInputs.of(
        spec or _network_spec(), environment or targets_mod.ResolvedEnvironment(tier="test"),
        previous_status_by_row=previous or {}, target_name="perimeter", history_db=history)
    return plan_state_mod._regression_rows(
        inputs, work_of=_registered_work(work_root or tmp_path), performable=performable or _performable_run(),
        assets=assets, workspace_dir=str(tmp_path), today=today)


def test_a_deployed_products_prior_finding_is_retested_on_its_own_asset_and_settled_where_the_tier_lacks_it(tmp_path):
    """A stage run re-tests a production `admin` finding at stage's `admin` address, and settles the `site`
    finding out of scope because stage runs no `site` — never re-testing one asset's finding on another."""
    spec = targets_mod.TargetSpec.from_mapping({
        "name": "perimeter",
        "scenario_type": "blackbox",
        "environments": {
            "default_tier": "stage",
            "stage": {"rules": "full", "addresses": {"admin": "https://stage-admin.example.com"}},
            "prod": {"rules": "controlled-write",
                     "addresses": {"site": "https://example.com", "admin": "https://admin.example.com"}},
        },
        "assets": [{"id": "site"}, {"id": "admin"}],
    })
    history = _perimeter_history(tmp_path, [
        ("IDOR-admin", "roles", "https://admin.example.com/users"),
        ("XSS-site", "search", "https://example.com/q"),
    ])
    stage = spec.resolve_environment("", tier_override="stage")

    rows = _regression(tmp_path, history, spec=spec, environment=stage, performable=lambda *_: True,
                       today=datetime.date(2026, 8, 19))

    by_item = {row.item: row for row in rows}
    assert (by_item["roles"].status, by_item["roles"].target) == ("pending", "https://stage-admin.example.com")
    assert by_item["search"].status == "out-of-scope"
