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
from dastlib.run.retest_admission import RetestAdmission, RetestRefused
from dastlib.run.retest_planning import RetestPlanner
from dastlib.scenarios import registry as scenarios_registry
from dastlib.store.history_store import HistoryDatabase
from dastlib.workflow import facts as facts_mod, queue_updates, result_identity
from dastlib.workflow.agent_input_context import _Projection
from dastlib.workflow.agent_input_models import AgentInputBuildError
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


def test_the_addresses_a_requester_names_change_neither_the_row_nor_the_finding_it_answers_for(found):
    (named,), (plain,) = (_planner(found).rows([asked]) for asked in (_asked(found, ADMIN, NEW_STAND), _asked(found)))

    assert (named.id, named.target) == (plain.id, SITE)


def test_a_planned_re_test_of_nothing_the_run_was_asked_about_fails_as_a_job(found):
    """The dispatcher fails one job on this refusal; any other error ends the whole run."""
    runs_dir, _history = found
    write_check_plan(Path(runs_dir) / RETEST_RUN, retest=[PlanRow(id="retest-stray", target=SITE).model_dump()])
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": "retest"}, invocation={
        "retest": [{"finding_id": "f-1"}]})
    projection = _Projection(
        runs_dir=runs_dir, run_id=RETEST_RUN, project_root=str(Path(runs_dir).parent), reports_dir="", boundary=(),
        target_spec=SPEC)

    with pytest.raises(AgentInputBuildError, match="retest-stray"):
        project_retest(projection, WorkflowJob(
            job_id="stray", agent_contract="retest", plan_rows=["retest-stray"], inputs=["retest-stray"]))


def test_a_finding_this_host_never_recorded_is_refused_by_its_id(found):
    (row,) = _planner(found).rows([RetestSubject(finding_id="elsewhere", addresses=[SITE])])

    assert row.status == PlanRowStatus.CANNOT_PERFORM and "'elsewhere'" in row.rationale


def test_an_address_with_a_comma_in_it_is_one_address(found):
    address = f"{NEW_STAND}/orders?ids=1,2"

    assert _admit(found, address, tier="stage").hosts[-1] == address


def test_one_request_row_names_one_address(found):
    """The run is armed with every host a value names, and only the first would be judged."""
    (row,) = _planner(found).rows([_asked(found, f"{NEW_STAND},{PROD_SITE}")])

    assert row.status == PlanRowStatus.CANNOT_PERFORM and "not one address" in row.rationale


def test_an_excluded_address_is_refused_whoever_names_it(found):
    runs_dir, _history = found
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)

    (row,) = _planner(found).rows([RetestSubject(finding_id=asked, addresses=["https://billing.example.test/pay"])])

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


def test_a_re_test_works_where_it_was_asked_to_and_else_where_the_finding_was_recorded(found):
    """The same addresses decide what the target's availability is judged by."""
    runs_dir, _history = found
    subjects = [_asked(found, NEW_STAND), _asked(found, check_id="agent-1", target=ADMIN)]
    rows = _planner(found).rows(subjects)
    write_check_plan(Path(runs_dir) / RETEST_RUN, retest=[row.model_dump() for row in rows])
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": "retest"}, invocation={
        "retest": [subject.model_dump() for subject in subjects]})

    worked = [facts_mod.work_addresses(runs_dir, RETEST_RUN, WorkflowJob(
        job_id=row.id, agent_contract="retest", plan_rows=[row.id], scope=[SITE])) for row in rows]

    assert worked == [(NEW_STAND,), (ADMIN,)]


def _asked(found, *addresses, check_id="AUTH", target=SITE):
    """A request about a finding of the earlier run, at these addresses when the requester names any."""
    return RetestSubject(finding_id=_key(found[0], FOUND_IN, check_id, target), addresses=list(addresses))


def _report(isolated_dast, *addresses):
    """The stored report of the finding at `SITE`, naming these affected addresses."""
    folder = isolated_dast.reports_dir / "shop"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{FOUND_IN}_order-read.json").write_text(json.dumps({
        "title": "Any customer reads any order", "source_item": "Order read across tenants", "asset": SITE,
        "severity": {"level": "High"}, "steps": ["Open /orders/2 as customer 1"],
        "endpoints": [{"protocol": "https", "host": address.removeprefix("https://")} for address in addresses],
    }), encoding="utf-8")
    return str(isolated_dast.reports_dir)


def _spec_with(**addresses):
    """`SPEC` with these tiers serving other addresses."""
    payload = SPEC.to_dict()
    for tier, served in addresses.items():
        payload["environments"][tier] = {**payload["environments"].get(tier, {"rules": "full"}), "addresses": served}
    return TargetSpec.from_mapping(payload)


def _admit(found, *addresses, budget=None, spec=SPEC, **asked):
    return RetestAdmission(_planner(found, spec), budget).environment([_asked(found, *addresses)], **asked)


def test_a_re_test_prepares_the_environment_its_addresses_are_declared_on(found):
    prod = _admit(found, PROD_SITE, tier="prod")
    stage = _admit(found, SITE, ADMIN)

    assert (prod.tier, prod.hosts, prod.env_rules) == ("prod", (), "")
    assert (stage.tier, stage.hosts, stage.env_rules) == ("stage", (), "")


@pytest.mark.parametrize("address", [
    PROD_SITE, "http://shop.example.com", "https://shop.example.com:8443/orders", "shop.example.com",
])
def test_production_needs_no_permission_of_its_own_and_leaves_the_stands_environment_as_it_is(found, address):
    """However the address is written: taken for an unknown one, it would narrow the whole run's rules."""
    together = _admit(found, SITE, address)

    assert _admit(found, address).tier == "prod"
    assert (together.tier, together.hosts, together.env_rules) == ("stage", (), "")


def test_a_host_two_environments_share_is_production_unless_the_request_names_the_other(found):
    spec = _spec_with(prod={"site": PROD_SITE}, stage={"site": f"{PROD_SITE}:8443"})

    assert _admit(found, "http://shop.example.com", spec=spec).tier == "prod"
    assert _admit(found, "http://shop.example.com", spec=spec, tier="stage").tier == "stage"
    assert _admit(found, f"{PROD_SITE}:8443", spec=spec).tier == "stage"


def test_two_production_assets_on_one_host_do_not_make_its_address_an_undeclared_one(found):
    spec = _spec_with(prod={"site": f"{PROD_SITE}/shop", "admin": f"{PROD_SITE}/admin"})

    environment = _admit(found, f"{PROD_SITE}/", spec=spec)

    assert (environment.tier, environment.hosts) == ("prod", ())


def test_a_stand_under_the_production_domain_is_tested_as_the_stand_it_is(found):
    apex, stage, new = "https://example.com", "https://stage.example.com", "https://feature.example.com"
    spec = _spec_with(prod={"site": apex}, stage={"site": stage})

    declared = _admit(found, stage, spec=spec)
    unheard_of = _admit(found, new, spec=spec, tier="stage")

    assert (declared.tier, declared.env_rules) == ("stage", "")
    assert (unheard_of.tier, unheard_of.hosts, unheard_of.env_rules) == ("stage", (new,), "controlled-write")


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


def test_a_run_over_two_environments_keeps_to_the_narrower_rules(found):
    def across(**rules):
        spec = _spec_with(uat={"site": NEW_STAND}).to_dict()
        for tier, stated in rules.items():
            spec["environments"][tier]["rules"] = stated
        return _admit(found, SITE, ADMIN, NEW_STAND, spec=TargetSpec.from_mapping(spec))

    assert across(uat="full").env_rules == "controlled-write"
    assert across(uat="read-only").env_rules == "read-only"
    with pytest.raises(RetestRefused, match="off-limits"):
        across(uat="off-limits")


def test_an_off_limits_environment_is_refused_when_it_is_the_only_one_asked_about(found):
    spec = _spec_with(uat={"site": NEW_STAND}).to_dict()
    spec["environments"]["uat"]["rules"] = "off-limits"

    with pytest.raises(RetestRefused, match="off-limits"):
        _admit(found, NEW_STAND, spec=TargetSpec.from_mapping(spec))


def test_the_environment_that_serves_most_addresses_is_prepared_and_the_others_join_it(found):
    qa = "https://qa.example.test"
    environment = _admit(found, SITE, ADMIN, qa, spec=_spec_with(qa={"site": qa}))

    assert (environment.tier, environment.hosts, environment.env_rules) == (
        "stage", (SITE, ADMIN, qa), "controlled-write")


def test_a_tier_whose_stands_are_not_listed_is_prepared_only_on_a_stand_the_request_names(found):
    spec = _spec_with(
        stage={"site": "https://{stand}.shop.example.test", "admin": "https://admin-{stand}.shop.example.test"})

    with pytest.raises(RetestRefused, match="name the stand"):
        _admit(found, NEW_STAND, spec=spec)

    assert _admit(found, NEW_STAND, spec=spec, stand="qa").hosts == (
        "https://qa.shop.example.test", "https://admin-qa.shop.example.test", NEW_STAND)


def test_a_request_past_the_runs_check_budget_is_refused_rather_than_cut(found):
    findings = (_asked(found), _asked(found, check_id="agent-1", target=ADMIN))

    assert RetestAdmission(_planner(found), 2).environment(findings).tier == "stage"
    with pytest.raises(RetestRefused, match="exceed the 1 checks"):
        RetestAdmission(_planner(found), 1).environment(findings)


def test_a_finding_named_twice_is_refused(found):
    with pytest.raises(RetestRefused, match="named twice"):
        RetestAdmission(_planner(found), None).environment([_asked(found, SITE), _asked(found, ADMIN)])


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


def test_a_finding_re_tested_twice_in_one_day_is_two_runs(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))

    first, first_launch = _launched(isolated_dast, runs_dir, _asked(found).model_dump())
    second, second_launch = _launched(isolated_dast, runs_dir, _asked(found, ADMIN).model_dump())

    assert first != second
    assert [launch["invocation"]["retest"][0]["addresses"] for launch in (first_launch, second_launch)] == [
        [], [ADMIN]]


@pytest.mark.parametrize("flags", [{"objective": "look at exports"}, {"type": "deep"}, {"hosts": NEW_STAND}])
def test_a_re_test_takes_no_other_scope_beside_its_findings(found, isolated_dast, flags):
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))

    assert _launch(isolated_dast, _asked(found).model_dump(), **flags).returncode == 3


def test_a_second_re_test_starts_from_the_finding_and_not_from_the_attempt_before_it(found, isolated_dast):
    """The first attempt could not settle it and wrote no report. The session has to be given the reported
    steps and what the finding rested on, or it re-tests a title."""
    runs_dir = _retested(found, status="inconclusive")
    isolated_dast.run("reindex")
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    reports = _report(isolated_dast, SITE, PROD_SITE)
    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)

    run_id, launch = _launched(isolated_dast, runs_dir, {"finding_id": asked, "addresses": [ADMIN], "note": "2.1"})
    subjects = [RetestSubject.model_validate(row) for row in launch["invocation"]["retest"]]
    (row,) = _planner(found).rows(subjects)
    write_check_plan(Path(runs_dir) / run_id, retest=[row.model_dump()])
    write_armed_spec(Path(runs_dir), run_id, SPEC.to_dict())
    (Path(runs_dir) / run_id / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "shop", "tier": "stage", "env_rules": "full"}), encoding="utf-8")
    context = project_retest(_Projection(
        runs_dir=runs_dir, run_id=run_id, project_root=str(Path(runs_dir).parent), reports_dir=reports, boundary=(),
        target_spec=SPEC,
    ), WorkflowJob(job_id=row.id, agent_contract="retest", plan_rows=[row.id], inputs=[row.id])).context

    assert (context.addresses, context.note) == ((ADMIN,), "2.1")
    assert context.production.addresses == {"site": PROD_SITE}
    assert context.finding["title"] == "Any customer reads any order"
    assert context.finding["steps"] == ["Open /orders/2 as customer 1"]
    assert (context.original.verdict.check_id, context.original.verdict.status) == ("AUTH", "vuln")


def test_the_command_line_launches_a_re_test_and_a_resume_keeps_what_it_recorded(found, isolated_dast):
    runs_dir, _history = found
    isolated_dast.add_target("shop", json.dumps(SPEC.to_dict()))
    asked = [{"finding_id": _key(runs_dir, FOUND_IN, "AUTH", SITE), "addresses": [NEW_STAND], "note": "fixed in 2.1"}]
    request = isolated_dast.root / "retest.json"
    request.write_text(json.dumps(asked), encoding="utf-8")

    launched = isolated_dast.run(
        "workflow-bootstrap", "--target", "shop", "--mode", "attended", "--retest", str(request), "--json",
        check=False)
    assert launched.stdout, launched.stderr
    run_id = json.loads(launched.stdout)["run_id"]
    launch = isolated_dast.read_json(Path(runs_dir) / run_id / "work" / "launch.json")
    request.write_text(json.dumps([{"finding_id": _key(runs_dir, FOUND_IN, "agent-1", ADMIN)}]), encoding="utf-8")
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
    asked = {"finding_id": _key(runs_dir, FOUND_IN, "AUTH", SITE), "addresses": [PROD_SITE]}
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
    assert launch["invocation"]["retest"][0]["addresses"] == [PROD_SITE]


@pytest.mark.parametrize(("content", "problem"), [
    ("[]", "non-empty JSON list"),
    ('[{"addresses": ["https://site.example.test"]}]', "needs a finding_id"),
    ('[{"finding_id": "x", "adress": "typo"}]', "needs a finding_id"),
    ("{", "not a readable JSON file"),
    ('[{"finding_id": "x", "addresses": "https://site.example.test"}]', "list of addresses"),
])
def test_a_malformed_re_test_file_is_refused_before_a_run_exists(isolated_dast, content, problem):
    request = isolated_dast.root / "retest.json"
    request.write_text(content, encoding="utf-8")

    refused = isolated_dast.run(
        "workflow-bootstrap", "--target", "shop", "--mode", "attended", "--retest", str(request), check=False)

    assert refused.returncode == 2
    assert problem in refused.stderr


def _retested(found, *, status, fixed_part="", run_type="retest"):
    """A re-test run that answered for the finding at `SITE`."""
    runs_dir, _history = found
    subject = _asked(found)
    (row,) = _planner(found).rows([subject])
    run = Path(runs_dir) / RETEST_RUN
    write_check_plan(run, retest=[row.model_dump()])
    write_sealed_launch(runs_dir, RETEST_RUN, prepared={"run_type": run_type}, invocation={
        "retest": [subject.model_dump()]})
    (run / "work" / "target-spec.json").write_text(json.dumps(SPEC.to_dict()), encoding="utf-8")
    (run / "check_results.json").write_text(json.dumps([{
        "check_id": row.id, "item": row.item, "target": SITE, "status": status, "fixed_part": fixed_part,
        "finding_key": _key(runs_dir, RETEST_RUN, row.id, SITE),
        "retested_addresses": [{"address": SITE, "status": status}],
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
        "retest": [{"finding_id": "f-1", "addresses": [SITE]}, {"finding_id": "f-2"}]})
    (Path(runs_dir) / RETEST_RUN / "work" / "target-spec.json").write_text(
        json.dumps(SPEC.to_dict()), encoding="utf-8")

    envelope, _errors = aist_export.assemble_curated_envelope(RETEST_RUN, runs_dir=runs_dir, reports_dir="")

    assert [(answer["finding_id"], answer["addresses"], answer["status"]) for answer in envelope["retests"]] == [
        ("f-1", [], "not-tested"), ("f-2", [], "not-tested")]
    assert all("ended before" in answer["reasoning"] for answer in envelope["retests"])


def test_the_report_answers_for_each_finding_under_the_callers_own_id(found):
    runs_dir = _retested(found, status="vuln", fixed_part="The list route.")

    envelope, errors = aist_export.assemble_curated_envelope(RETEST_RUN, runs_dir=runs_dir, reports_dir="")

    asked = _key(runs_dir, FOUND_IN, "AUTH", SITE)
    assert (envelope["findings"], errors) == ([], [])
    (answer,) = envelope["retests"]
    assert answer["finding_id"] == asked
    assert answer["addresses"] == [{"address": SITE, "status": "open"}]
    assert (answer["status"], answer["fixed_part"]) == ("partly-fixed", "The list route.")


def test_a_re_test_its_agent_never_finished_is_told_from_one_the_run_never_reached(found):
    runs_dir, _history = found
    ledger = JobLedger(jobs=[WorkflowJob(job_id="row-R-1", plan_rows=["R-1"], attempt=3, status="failed")])
    answers = RetestAnswers(RecordedCheckResults(rows=[]), ledger)

    tried, unreached = answers.to_wire([
        RetestedFinding(RetestSubject(finding_id=name), PlanRow(id=name, target=SITE)) for name in ("R-1", "R-2")])

    assert (tried["status"], unreached["status"]) == ("not-tested", "not-tested")
    assert tried["reasoning"] != unreached["reasoning"]


def test_a_stand_under_the_production_domain_does_not_answer_for_production():
    spec = _spec_with(prod={"site": "https://example.com"}, stage={"site": "https://stage.example.com"})

    assert targets_mod.on_production_host(spec, "https://example.com/orders")
    assert not targets_mod.on_production_host(spec, "https://stage.example.com")
    assert not targets_mod.on_production_host(spec, "https://feature.example.com")
