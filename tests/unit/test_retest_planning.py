"""What a run launched to re-test findings plans, owes and refuses."""

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import aist_export, run_folder
from dastlib.domain.check_result_models import RecordedCheckResults
from dastlib.domain.plan_models import PlanRow, PlanRowOrigin, PlanRowStatus
from dastlib.domain.retest_models import RetestSubject
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_spec import TargetSpec
from dastlib.run.retest_admission import RetestAdmission, RetestRefused, RetestUnconfirmed
from dastlib.run.retest_planning import RetestPlanner
from dastlib.scenarios import registry as scenarios_registry
from dastlib.store.history_store import HistoryDatabase
from dastlib.workflow import facts as facts_mod, queue_updates, result_identity
from dastlib.workflow.agent_input_context import _Projection
from dastlib.workflow.agent_input_projection import project_close, project_retest
from dastlib.workflow.retest_answers import RetestAnswers
from dastlib.workflow.retested_finding import RetestedFinding

from tests.conftest import completed_check_job, write_armed_spec, write_check_plan, write_sealed_launch

SITE = "https://site.example.test"
ADMIN = "https://admin.example.test"
PROD_SITE = "https://shop.example.com"
NEW_STAND = "https://fixed-here.example.test"
FOUND_IN = "2026-08-01_found"
RETEST_RUN = "2026-09-01_retest"

SPEC = TargetSpec.from_mapping({
    "name": "shop",
    "description": "Synthetic shop.",
    "component_type": "api-backend",
    "product_family": "shop",
    "scenario_type": "blackbox",
    "environments": {
        "default_tier": "stage",
        "stage": {"rules": "full", "addresses": {"site": SITE, "admin": ADMIN}},
        "prod": {"rules": "controlled-write", "addresses": {"site": PROD_SITE}},
    },
    "assets": [
        {"id": "site", "required_checks": [{"id": "AUTH", "skill": "idor"}]},
        {"id": "admin", "required_checks": [{"id": "ADMIN-AUTH", "skill": "idor"}]},
    ],
    "exclude": ["billing.example.test"],
})


def _write_baseline(run, *, run_type, run_date):
    (run / "snapshot").mkdir(parents=True, exist_ok=True)
    (run / "snapshot" / "baseline.json").write_text(json.dumps(
        {"run_id": run.name, "target": "shop", "run_type": run_type, "run_date": run_date}), encoding="utf-8")


@pytest.fixture
def found(isolated_dast):
    """One earlier run of the target that confirmed a planned check's defect and one an agent raised."""
    isolated_dast.run("init")
    runs = isolated_dast.history_dir / "runs"
    run = runs / FOUND_IN
    write_check_plan(run, [{"id": "AUTH", "origin": "required", "skill": "idor", "target": SITE}])
    completed_check_job(runs, FOUND_IN, check_id="agent-1", asset=ADMIN, item="Open export", skill="cors",
                        origin="agent")
    verdicts = [("AUTH", "Order read across tenants", SITE), ("agent-1", "Open export", ADMIN)]
    (run / "check_results.json").write_text(json.dumps([
        {"check_id": check_id, "item": item, "target": target, "status": "vuln",
         "finding_key": _key(str(runs), FOUND_IN, check_id, target)}
        for check_id, item, target in verdicts
    ]), encoding="utf-8")
    _write_baseline(run, run_type="deep", run_date="2026-08-01")
    isolated_dast.run("reindex")
    database = str(isolated_dast.history_dir / "history.db")
    return str(runs), HistoryDatabase(path=database, open_connection=lambda: sqlite3.connect(database))


def _planner(found, spec=SPEC):
    runs_dir, history = found
    return RetestPlanner.of(spec, target_name="shop", runs_dir=runs_dir, history_db=history, run_id=RETEST_RUN)


def _key(runs_dir, run_id, check_id, target):
    return result_identity.finding_key(result_identity.registered_check_source(runs_dir, run_id, check_id), target)


def test_a_re_test_at_the_same_address_answers_for_the_finding_it_was_asked_about(found):
    """The answer has to land on the finding's own key, or history reads a fixed finding as still open and
    the re-test as an unrelated verdict."""
    runs_dir, _history = found
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)

    (row,) = _planner(found).rows([RetestSubject(finding_id=asked)])
    write_check_plan(Path(runs_dir) / RETEST_RUN, retest=[row.model_dump()])

    assert (row.status, row.origin, row.target, row.skill) == (
        PlanRowStatus.PENDING, PlanRowOrigin.RETEST, SITE, "idor")
    assert _key(runs_dir, RETEST_RUN, row.id, SITE) == asked
    assert _key(runs_dir, RETEST_RUN, row.id, ADMIN) != asked


def test_a_finding_exported_before_keys_existed_is_still_found_by_the_id_it_was_exported_under(found):
    # As an integrator holds it: published by an earlier engine, so written out rather than computed here.
    exported = "dast-open-export-e0663f67c2d6eec0"

    (row,) = _planner(found).rows([RetestSubject(finding_id=exported)])

    assert (row.status, row.item, row.skill) == (PlanRowStatus.PENDING, "Open export", "cors")


def test_one_finding_at_two_addresses_is_two_rows_that_keep_their_ids_when_planned_again(found):
    runs_dir, _history = found
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)
    subjects = [RetestSubject(finding_id=asked), RetestSubject(finding_id=asked, address=ADMIN)]

    rows = _planner(found).rows(subjects)

    assert [row.target for row in rows] == [SITE, ADMIN]
    assert len({row.id for row in rows}) == 2
    assert [row.id for row in _planner(found).rows(reversed(subjects))] == [rows[1].id, rows[0].id]


def test_a_finding_this_host_never_recorded_is_re_tested_from_its_own_text_or_refused_by_name(found):
    described, bare, nowhere = _planner(found).rows([
        RetestSubject(finding_id="elsewhere", address=SITE, finding={"title": "Stored XSS in reviews"}),
        RetestSubject(finding_id="elsewhere", address=SITE),
        RetestSubject(finding_id="elsewhere", finding={"title": "Stored XSS in reviews"}),
    ])

    assert (described.status, described.item, described.target) == (
        PlanRowStatus.PENDING, "Stored XSS in reviews", SITE)
    assert bare.status == PlanRowStatus.CANNOT_PERFORM and "'elsewhere'" in bare.rationale
    assert nowhere.status == PlanRowStatus.CANNOT_PERFORM and "no address" in nowhere.rationale


def test_an_address_with_a_comma_in_it_is_one_address(found):
    address = f"{NEW_STAND}/orders?ids=1,2"

    assert _admit(found, address, tier="stage").hosts[-1] == address


def test_one_request_row_names_one_address(found):
    """The run is armed with every host a value names, and only the first would be judged."""
    (row,) = _planner(found).rows([_described(f"{NEW_STAND},{PROD_SITE}")])

    assert row.status == PlanRowStatus.CANNOT_PERFORM and "not one address" in row.rationale


def test_an_excluded_address_is_refused_whoever_names_it(found):
    runs_dir, _history = found
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)

    (row,) = _planner(found).rows([RetestSubject(finding_id=asked, address="https://billing.example.test/pay")])

    assert row.status == PlanRowStatus.CANNOT_PERFORM
    assert "billing.example.test" in row.rationale


@pytest.mark.parametrize(("run_type", "looks", "queues"), [
    ("retest", False, set()),
    ("deep", True, {"verify", "report"}),
])
def test_a_re_test_owes_its_answers_and_none_of_the_work_on_a_new_finding(tmp_path, run_type, looks, queues):
    runs_dir = str(tmp_path / "runs")
    write_sealed_launch(runs_dir, "r1", prepared={"run_type": run_type})
    scenario = scenarios_registry.resolve("blackbox")

    steps = facts_mod.owed_steps(runs_dir, "r1", scenario, spec=SPEC)
    owed = queue_updates.owed_queues(runs_dir, "r1", scenario, SPEC)

    assert facts_mod.initial(runs_dir, "r1", scenario).owes_research is looks
    assert bool(steps) is looks
    assert {str(name) for name in owed} >= queues
    assert looks or {str(name) for name in owed} == queues


def test_the_plan_of_a_re_test_run_holds_its_findings_and_nothing_else(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    run = Path(runs_dir) / RETEST_RUN
    write_armed_spec(Path(runs_dir), RETEST_RUN, SPEC.to_dict())
    (run / "snapshot" / "resolved-target.json").write_text(json.dumps({
        "target_name": "shop", "tier": "stage", "target_host": SITE, "env_rules": "full",
        "addresses": {"site": SITE, "admin": ADMIN},
    }), encoding="utf-8")
    _write_baseline(run, run_type="retest", run_date="2026-09-01")
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": "retest"}, invocation={
        "retest": [{"finding_id": _key(runs_dir, FOUND_IN, "AUTH", SITE)}]})

    built = isolated_dast.load_command("plan-build")(
        SimpleNamespace(run_id=RETEST_RUN, target="shop", top=8, assets_file=""))
    plan = isolated_dast.read_json(run / "plan" / "check-plan.json")

    assert built is None
    assert [row["item"] for row in plan["retest"]] == ["Order read across tenants"]
    assert plan["floor"] == plan["explore"] == plan["change_driven"] == []


def _described(address):
    return RetestSubject(finding_id=f"finding at {address}", address=address, finding={"title": "Stored XSS"})


def _spec_with(**addresses):
    """`SPEC` with these tiers serving other addresses."""
    payload = SPEC.to_dict()
    for tier, served in addresses.items():
        payload["environments"][tier] = {**payload["environments"][tier], "addresses": served}
    return TargetSpec.from_mapping(payload)


def _admit(found, *addresses, budget=None, spec=SPEC, **asked):
    subjects = [_described(address) for address in addresses]
    return RetestAdmission(_planner(found, spec), budget).admit(subjects, **asked)


def test_a_re_test_prepares_the_environment_its_addresses_are_declared_on(found):
    prod = _admit(found, PROD_SITE, tier="prod")
    stage = _admit(found, SITE, ADMIN)

    assert (prod.tier, prod.hosts, prod.env_rules) == ("prod", (), "")
    assert (stage.tier, stage.hosts, stage.env_rules) == ("stage", (), "")


@pytest.mark.parametrize("address", [
    PROD_SITE, "http://shop.example.com", "https://shop.example.com:8443/orders", "shop.example.com",
])
def test_production_is_re_tested_only_when_the_request_names_it(found, address):
    """However the address is written: naming the tier is the permission, and there is no other."""
    with pytest.raises(RetestUnconfirmed, match="name `tier` 'prod'"):
        _admit(found, address)
    with pytest.raises(RetestRefused):
        _admit(found, address, tier="stage")
    with pytest.raises(RetestRefused, match="one run prepares one environment"):
        _admit(found, SITE, address)
    assert _admit(found, address, tier="prod").tier == "prod"


def test_another_port_of_a_host_two_environments_share_is_not_guessed_to_be_the_test_one(found):
    spec = _spec_with(prod={"site": PROD_SITE}, stage={"site": f"{PROD_SITE}:8443"})

    for address in ("http://shop.example.com", "shop.example.com"):
        with pytest.raises(RetestUnconfirmed, match="stage, prod|prod, stage"):
            _admit(found, address, spec=spec)
    assert _admit(found, f"{PROD_SITE}:8443", spec=spec).tier == "stage"


def test_two_production_assets_on_one_host_do_not_make_its_address_an_undeclared_one(found):
    spec = _spec_with(prod={"site": f"{PROD_SITE}/shop", "admin": f"{PROD_SITE}/admin"})

    with pytest.raises(RetestUnconfirmed):
        _admit(found, f"{PROD_SITE}/", spec=spec)


def test_a_stand_under_the_production_domain_is_tested_as_the_stand_it_is(found):
    apex, stage, new = "https://example.com", "https://stage.example.com", "https://feature.example.com"
    spec = _spec_with(prod={"site": apex}, stage={"site": stage})

    declared = _admit(found, stage, spec=spec)
    unheard_of = _admit(found, new, spec=spec, tier="stage")

    assert (declared.tier, declared.env_rules) == ("stage", "")
    assert (unheard_of.tier, unheard_of.hosts, unheard_of.env_rules) == ("stage", (new,), "controlled-write")
    with pytest.raises(RetestUnconfirmed):
        _admit(found, new, spec=spec)


def test_a_target_of_discovered_hosts_is_never_tested_beyond_production_rules(found):
    spec = TargetSpec.from_mapping({
        "name": "estate", "scenario_type": "network", "component_type": "network-perimeter",
        "environments": {"default_tier": "external", "external": {"rules": "full"}}})

    environment = _admit(found, "https://host-1.example.test:8443/orders?ids=1,2", spec=spec)

    # Confined to where the finding is served, its port included.
    assert (environment.scope, environment.env_rules) == ("https://host-1.example.test:8443", "controlled-write")


def test_an_address_the_target_never_declared_joins_the_run_under_production_rules(found):
    """The fix may be rolled out on an instance the spec has not heard of. The tier's own hosts stay armed,
    or sign-in through another asset would be out of scope."""
    environment = _admit(found, SITE, NEW_STAND)

    assert environment.tier == "stage"
    assert environment.hosts == (SITE, ADMIN, NEW_STAND)
    assert environment.env_rules == "controlled-write"


def test_findings_no_one_environment_serves_are_refused(found):
    with pytest.raises(RetestRefused):
        _admit(found, SITE, PROD_SITE)
    with pytest.raises(RetestRefused, match="prod was asked for"):
        _admit(found, SITE, tier="prod")


def test_a_tier_whose_stands_are_not_listed_is_prepared_only_on_a_stand_the_request_names(found):
    spec = _spec_with(
        stage={"site": "https://{stand}.shop.example.test", "admin": "https://admin-{stand}.shop.example.test"})

    with pytest.raises(RetestRefused, match="name the stand"):
        _admit(found, NEW_STAND, spec=spec)

    assert _admit(found, NEW_STAND, spec=spec, stand="qa").hosts == (
        "https://qa.shop.example.test", "https://admin-qa.shop.example.test", NEW_STAND)


def test_a_request_past_the_runs_check_budget_is_refused_rather_than_cut(found):
    assert _admit(found, SITE, ADMIN, budget=2).tier == "stage"
    with pytest.raises(RetestRefused, match="exceed the 1 checks"):
        _admit(found, SITE, ADMIN, budget=1)


def test_a_finding_named_twice_at_one_address_is_refused(found):
    with pytest.raises(RetestRefused, match="named twice"):
        _admit(found, SITE, SITE)


def _launch(isolated_dast, *asked, run_id="", **flags):
    """`dast workflow-bootstrap --retest` with these findings, as an operator types it."""
    request = isolated_dast.root / "retest.json"
    request.write_text(json.dumps(asked), encoding="utf-8")
    options = [part for name, value in flags.items() for part in (f"--{name}", value)]
    return isolated_dast.run(
        "workflow-bootstrap", *([run_id] if run_id else ["--target", "shop"]), "--mode", "attended",
        "--retest", str(request), "--json", *options, check=False)


def _launched(isolated_dast, runs_dir, *asked, **options):
    """The run id and stored launch record of a re-test the command line accepted."""
    answer = _launch(isolated_dast, *asked, **options)
    assert answer.stdout, answer.stderr
    run_id = json.loads(answer.stdout)["run_id"]
    return run_id, isolated_dast.read_json(Path(runs_dir) / run_id / "work" / "launch.json")


def test_the_command_line_asks_for_production_to_be_named_as_the_gateway_does(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    asked = _described(PROD_SITE).model_dump()

    refused = _launch(isolated_dast, asked)
    _run_id, launch = _launched(isolated_dast, runs_dir, asked, tier="prod")

    assert refused.returncode == 3 and "name `tier` 'prod'" in refused.stderr
    assert launch["prepared"]["tier"] == "prod"


def test_a_finding_re_tested_twice_in_one_day_is_two_runs(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))

    first, first_launch = _launched(isolated_dast, runs_dir, _described(SITE).model_dump())
    second, second_launch = _launched(isolated_dast, runs_dir, _described(ADMIN).model_dump())

    assert first != second
    assert [launch["invocation"]["retest"][0]["address"] for launch in (first_launch, second_launch)] == [SITE, ADMIN]


@pytest.mark.parametrize("flags", [{"objective": "look at exports"}, {"type": "deep"}, {"hosts": NEW_STAND}])
def test_a_re_test_takes_no_other_scope_beside_its_findings(found, isolated_dast, flags):
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))

    assert _launch(isolated_dast, _described(SITE).model_dump(), **flags).returncode == 3


def test_a_second_re_test_starts_from_the_finding_and_not_from_the_attempt_before_it(found, isolated_dast):
    """The first attempt could not settle it and wrote no report. The session has to be given the reported
    steps and what the finding rested on, or it re-tests a title."""
    runs_dir = _retested(found, status="inconclusive")
    isolated_dast.run("reindex")
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    reports = isolated_dast.reports_dir / "shop"
    reports.mkdir(parents=True)
    (reports / f"{FOUND_IN}_order-read.json").write_text(json.dumps({
        "title": "Any customer reads any order", "source_item": "Order read across tenants", "asset": SITE,
        "severity": {"level": "High"}, "steps": ["Open /orders/2 as customer 1"],
    }), encoding="utf-8")
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)

    run_id, launch = _launched(isolated_dast, runs_dir, {"finding_id": asked, "address": ADMIN, "note": "2.1"})
    subjects = [RetestSubject.model_validate(row) for row in launch["invocation"]["retest"]]
    (row,) = _planner(found).rows(subjects)
    write_check_plan(Path(runs_dir) / run_id, retest=[row.model_dump()])
    context = project_retest(_Projection(
        runs_dir=runs_dir, run_id=run_id, project_root=str(Path(runs_dir).parent), reports_dir="", boundary=(),
        target_spec=SPEC,
    ), WorkflowJob(job_id=row.id, agent_contract="retest", plan_rows=[row.id], inputs=[row.id])).context

    assert (context.address, context.note) == (ADMIN, "2.1")
    assert context.finding["title"] == "Any customer reads any order"
    assert context.finding["steps"] == ["Open /orders/2 as customer 1"]
    assert (context.original.verdict.check_id, context.original.verdict.status) == ("AUTH", "vuln")


def test_the_command_line_launches_a_re_test_and_a_resume_keeps_what_it_recorded(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    asked = [{"finding_id": _key(runs_dir, FOUND_IN, "AUTH", SITE), "address": NEW_STAND, "note": "fixed in 2.1"}]
    request = isolated_dast.root / "retest.json"
    request.write_text(json.dumps(asked), encoding="utf-8")

    launched = isolated_dast.run(
        "workflow-bootstrap", "--target", "shop", "--mode", "attended", "--retest", str(request), "--json",
        check=False)
    assert launched.stdout, launched.stderr
    run_id = json.loads(launched.stdout)["run_id"]
    launch = isolated_dast.read_json(Path(runs_dir) / run_id / "work" / "launch.json")
    request.write_text(json.dumps([{**asked[0], "address": ADMIN}]), encoding="utf-8")
    changed = isolated_dast.run(
        "workflow-bootstrap", run_id, "--mode", "attended", "--retest", str(request), "--json", check=False)

    assert launch["prepared"]["run_type"] == "retest"
    assert launch["prepared"]["env_rules"] == "controlled-write"
    assert launch["invocation"]["retest"][0]["note"] == "fixed in 2.1"
    assert changed.returncode == 3 and "cannot change after run creation" in changed.stderr
    widened = isolated_dast.run(
        "workflow-bootstrap", run_id, "--mode", "attended", "--objective", "look at exports", "--json", check=False)
    assert widened.returncode == 3 and "takes no objective" in widened.stderr


def test_the_runner_prepares_the_environment_the_gateway_admitted_the_re_test_on(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    asked = {"finding_id": "f-1", "address": PROD_SITE, "finding": {"title": "Order read"}}
    run = Path(runs_dir) / RETEST_RUN
    run.mkdir()
    (run / "integration-context.json").write_text(json.dumps({
        "run_id": RETEST_RUN, "target": "shop", "parameters": {"depth": "light"},
        "selected_stand": {"mode": "none"}, "retest": {"findings": [asked], "tier": "prod", "stand": ""},
    }), encoding="utf-8")

    launched = isolated_dast.run("workflow-bootstrap", RETEST_RUN, "--mode", "attended", "--json", check=False)

    launch = isolated_dast.read_json(run / "work" / "launch.json")
    assert launched.returncode in (0, 2), launched.stderr
    assert {name: launch["prepared"][name] for name in ("run_type", "tier", "env_rules", "target_host")} == {
        "run_type": "retest", "tier": "prod", "env_rules": "controlled-write", "target_host": PROD_SITE}
    assert launch["invocation"]["retest"][0]["finding"] == {"title": "Order read"}


@pytest.mark.parametrize(("content", "problem"), [
    ("[]", "non-empty JSON list"),
    ('[{"address": "https://site.example.test"}]', "needs a finding_id"),
    ('[{"finding_id": "x", "adress": "typo"}]', "needs a finding_id"),
    ("{", "not a readable JSON file"),
    ('[{"finding_id": "x", "finding": {"endpoints": "https://site.example.test"}}]', "list of addresses"),
])
def test_a_malformed_re_test_file_is_refused_before_a_run_exists(isolated_dast, content, problem):
    request = isolated_dast.root / "retest.json"
    request.write_text(content, encoding="utf-8")

    refused = isolated_dast.run(
        "workflow-bootstrap", "--target", "shop", "--mode", "attended", "--retest", str(request), check=False)

    assert refused.returncode == 2
    assert problem in refused.stderr


def _retested(found, *, status, severity="", fixed_part="", run_type="retest"):
    """A re-test run that answered for the finding at `SITE`, whose reported grade is `severity`."""
    runs_dir, _history = found
    subject = RetestSubject(
        finding_id=_key(runs_dir, FOUND_IN, "AUTH", SITE), finding={"title": "Order read", "severity": severity})
    (row,) = _planner(found).rows([subject])
    run = Path(runs_dir) / RETEST_RUN
    write_check_plan(run, retest=[row.model_dump()])
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": run_type}, invocation={
        "retest": [subject.model_dump()]})
    (run / "work" / "target-spec.json").write_text(json.dumps(SPEC.to_dict()), encoding="utf-8")
    (run / "check_results.json").write_text(json.dumps([{
        "check_id": row.id, "item": row.item, "target": SITE, "status": status, "fixed_part": fixed_part,
        "finding_key": _key(runs_dir, RETEST_RUN, row.id, SITE),
    }]), encoding="utf-8")
    _write_baseline(run, run_type="retest", run_date="2026-09-01")
    return runs_dir


@pytest.mark.parametrize(("run_type", "status", "taught_by"), [
    ("retest", "vuln", 0), ("deep", "vuln", 1), ("deep", "inconclusive", 0)])
def test_the_checks_learn_from_what_a_run_confirmed_itself(found, run_type, status, taught_by):
    runs_dir = _retested(found, status=status, run_type=run_type)
    projection = _Projection(
        runs_dir=runs_dir, run_id=RETEST_RUN, project_root=str(Path(runs_dir).parent), reports_dir="", boundary=(),
        target_spec=SPEC)

    closing = project_close(projection, WorkflowJob(job_id="close", agent_contract="close"))

    plan = Path(run_folder.check_plan_file(str(runs_dir), RETEST_RUN))
    (planned,) = json.loads(plan.read_text(encoding="utf-8"))["retest"]
    assert planned["skill"]
    assert [row.skill for row in closing.context.current_findings] == [planned["skill"]] * taught_by


@pytest.mark.parametrize(("status", "fixed_part", "shown"), [
    ("safe", "", "fixed"),
    ("vuln", "The list route now refuses.", "partly-fixed"),
    ("vuln", "", "open"),
])
def test_history_shows_the_original_finding_as_the_re_test_left_it(found, isolated_dast, status, fixed_part, shown):
    runs_dir = _retested(found, status=status, fixed_part=fixed_part)

    isolated_dast.run("reindex")

    with sqlite3.connect(str(isolated_dast.history_dir / "history.db")) as database:
        rows = database.execute(
            "SELECT status FROM finding_status WHERE run_id=? AND finding_id=?",
            (RETEST_RUN, _key(runs_dir, FOUND_IN, "AUTH", SITE))).fetchall()
    assert rows == [(shown,)]


def test_a_defect_that_returns_after_its_fix_is_shown_as_regressed(found, isolated_dast):
    runs_dir = _retested(found, status="safe")
    later = Path(runs_dir) / "2026-10-01_deep"
    write_check_plan(later, [{"id": "AUTH", "origin": "required", "skill": "idor", "target": SITE}])
    _write_baseline(later, run_type="deep", run_date="2026-10-01")
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)
    (later / "check_results.json").write_text(json.dumps([{
        "check_id": "AUTH", "item": "Order read across tenants", "target": SITE, "status": "vuln",
        "finding_key": asked}]), encoding="utf-8")

    isolated_dast.run("reindex")

    assert isolated_dast.db_rows(
        "SELECT status FROM finding_status WHERE finding_id=? ORDER BY run_id", (asked,),
    ) == [("open",), ("fixed",), ("regressed",)]


def test_a_run_that_ended_before_it_planned_its_re_tests_still_answers_for_each(found):
    runs_dir, _history = found
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": "retest"}, invocation={
        "retest": [{"finding_id": "f-1", "address": SITE}, {"finding_id": "f-2"}]})
    (Path(runs_dir) / RETEST_RUN / "work" / "target-spec.json").write_text(
        json.dumps(SPEC.to_dict()), encoding="utf-8")

    envelope, _errors = aist_export.assemble_curated_envelope(RETEST_RUN, runs_dir=runs_dir, reports_dir="")

    assert [(answer["finding_id"], answer["address"], answer["status"]) for answer in envelope["retests"]] == [
        ("f-1", SITE, "not-tested"), ("f-2", "", "not-tested")]
    assert all("ended before" in answer["reasoning"] for answer in envelope["retests"])


def test_the_report_answers_for_each_finding_under_the_callers_own_id(found):
    runs_dir = _retested(found, status="vuln", severity="High", fixed_part="The list route.")

    envelope, errors = aist_export.assemble_curated_envelope(RETEST_RUN, runs_dir=runs_dir, reports_dir="")

    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)
    assert (envelope["findings"], errors) == ([], [])
    (answer,) = envelope["retests"]
    assert (answer["finding_id"], answer["address"], answer["awaits_production"]) == (asked, SITE, False)
    assert (answer["status"], answer["fixed_part"]) == ("partly-fixed", "The list route.")


@pytest.mark.parametrize(("found_at", "address", "tested", "awaits"), [
    (PROD_SITE, SITE, SITE, True), (PROD_SITE, PROD_SITE, PROD_SITE, False), (SITE, PROD_SITE, PROD_SITE, False),
    (PROD_SITE, f"{PROD_SITE}:8443", PROD_SITE, False),
])
def test_a_production_finding_re_tested_elsewhere_still_awaits_production(found, found_at, address, tested, awaits):
    runs_dir, _history = found
    subject = RetestSubject(finding_id="f-1", address=address, finding={"title": "Order read", "endpoints": [found_at]})
    answers = RetestAnswers(
        runs_dir, targets_mod.production_surface(SPEC, {"site": tested}), RecordedCheckResults(rows=[]), JobLedger())

    (answer,) = answers.to_wire([RetestedFinding(subject, PlanRow(id="R-1", target=address))])

    assert (answer["found_at"], answer["awaits_production"]) == (found_at, awaits)


def test_a_production_finding_re_tested_from_this_hosts_own_report_still_awaits_production(found):
    runs_dir, _history = found
    recorded = Path(runs_dir) / FOUND_IN / "check_results.json"
    rows = json.loads(recorded.read_text(encoding="utf-8"))
    recorded.write_text(json.dumps([{**rows[0], "target": PROD_SITE, "verdict_id": "v-1"}]), encoding="utf-8")
    report = {"title": "Order read", "endpoints": [{"protocol": "https", "host": "shop.example.com", "path": "orders"}]}
    subject = RetestSubject(finding_id="f-1", address=SITE, finding=report)
    row = PlanRow(id="R-1", target=SITE, source_run=FOUND_IN, source_verdict_id="v-1")
    answers = RetestAnswers(
        runs_dir, targets_mod.production_surface(SPEC, {"site": SITE}), RecordedCheckResults(rows=[]), JobLedger())

    (answer,) = answers.to_wire([RetestedFinding(subject, row)])

    assert (answer["found_at"], answer["awaits_production"]) == (PROD_SITE, True)


def test_a_re_test_its_agent_never_finished_is_told_from_one_the_run_never_reached(found):
    runs_dir, _history = found
    ledger = JobLedger(jobs=[WorkflowJob(job_id="row-R-1", plan_rows=["R-1"], attempt=3, status="failed")])
    answers = RetestAnswers(
        runs_dir, targets_mod.production_surface(SPEC, {"site": SITE}), RecordedCheckResults(rows=[]), ledger)

    tried, unreached = answers.to_wire([
        RetestedFinding(RetestSubject(finding_id=name), PlanRow(id=name, target=SITE)) for name in ("R-1", "R-2")])

    assert (tried["status"], unreached["status"]) == ("not-tested", "not-tested")
    assert tried["reasoning"] != unreached["reasoning"]


def test_a_stand_under_the_production_domain_does_not_answer_for_production(found):
    runs_dir, _history = found
    apex, stage = "https://example.com", "https://stage.example.com"
    spec = _spec_with(prod={"site": apex}, stage={"site": stage})
    subject = RetestSubject(finding_id="f-1", address=stage, finding={"title": "Order read", "endpoints": [apex]})

    production = targets_mod.production_surface(spec, {"site": stage})
    (answer,) = RetestAnswers(runs_dir, production, RecordedCheckResults(rows=[]), JobLedger()).to_wire(
        [RetestedFinding(subject, PlanRow(id="R-1", target=stage))])

    assert answer["awaits_production"] is True

