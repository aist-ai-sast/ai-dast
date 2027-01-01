"""Which part of a target work is about, from the plan row or the proposal to the verdict that answers it."""

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.analysis_models import ChangeAnalysis
from dastlib.domain.answer_facts import with_facts
from dastlib.domain.artifact_models import DiscoveryArtifact
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.findings import check_publication
from dastlib.registry.target_spec import ResolvedEnvironment, TargetSpec
from dastlib.run import plan_state
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import facts
from dastlib.workflow.agent_answer_facts import RunAnswerFacts
from dastlib.workflow.agent_check_admission import proposed_check
from dastlib.workflow.errors import JobFieldInvalid, JobOutsideEngagement
from dastlib.workflow.result_identity import finding_key, registered_check_source
from dastlib.workflow.store import WorkflowStore
from pydantic import ValidationError

from tests.conftest import instance_layout, write_check_plan, write_resolved_target, write_sealed_launch

RUN = "2026-08-20_qa_deep_parts"
SHOP, BILLING = "https://qa.example.test/shop", "https://qa.example.test/billing"
ONE, SEVERAL = {"shop": SHOP}, {"shop": SHOP, "billing": BILLING}


@pytest.fixture
def run(tmp_path):
    def prepared(addresses, depends_on=("identity",)):
        write_resolved_target(tmp_path / "runs", RUN, target_name="t", target_host=SHOP, env_rules="full",
                              addresses=addresses, depends_on=[{"target": name} for name in depends_on])
        return WorkflowStore(str(tmp_path / "runs"), redactor=ProjectRedactor((), ()))

    return prepared


def _proposal(store, asset="", scope=BILLING):
    return proposed_check(store, parent_job_id="", objective="Read another customer's statement", skill="idor",
                          scope=[scope], inputs=["seq 4"], asset=asset)


def _answer(store, check_id, target):
    check_publication.record_checks(
        store.runs_dir, RUN, [{
            "target": target, "item": "Statement of another customer", "status": "safe", "check_id": check_id,
            "hypothesis": "The owner is not compared", "reasoning": "The answer was 403", "evidence_seqs": [1],
            "asset": "whatever its author wrote"}],
        redactor=ProjectRedactor((), ()), author="check", attempt=1)
    (stored,) = json.loads((Path(store.runs_dir) / RUN / "check_results.json").read_text())
    return stored["asset"]


def test_the_only_place_a_defect_can_be_is_named_by_the_engine(run):
    store = run(ONE, depends_on=())
    assert store.add_job(RUN, _proposal(store)).asset == "shop"


@pytest.mark.parametrize("addresses", [ONE, SEVERAL])
def test_a_defect_in_a_dependency_is_recorded_under_the_dependency(run, addresses):
    store = run(addresses)
    job = store.add_job(RUN, _proposal(store, "identity"))
    assert _answer(store, job.job_id, BILLING) == "identity"


def test_a_defect_in_a_service_nobody_declared_is_recorded_under_its_host(run):
    store = run(SEVERAL)
    beside = "https://metrics.qa.example.test:3000/login"
    job = store.add_job(RUN, _proposal(store, "metrics.qa.example.test", scope=beside))
    assert _answer(store, job.job_id, beside) == "metrics.qa.example.test"


def test_a_part_named_by_its_host_is_recorded_under_its_name(run):
    parts = {"shop": "https://shop.example.test", "billing": "https://billing.example.test"}
    store = run(parts)
    scoped = Path(run_folder.scoped_assets_file(store.runs_dir, RUN))
    scoped.write_text(json.dumps({"all": list(parts.values())}))
    asked = _proposal(store, "billing.example.test", scope=f"{parts['billing']}/statements")
    assert store.add_job(RUN, asked).asset == "billing"


@pytest.mark.parametrize("named", ["Billing", "metrics.example.test"])
def test_an_answer_about_a_discovered_host_is_returned_when_it_names_another(run, tmp_path, named):
    store = run({}, depends_on=())
    told = RunAnswerFacts(instance_layout(tmp_path), type("Held", (), {"run_id": RUN})(), store=store, redactor=None)
    row = {"item": "Open panel", "skill": "idor", "scope": "https://edge.example.test/"}

    for right in ("", "edge.example.test"):
        assert DiscoveryArtifact.model_validate({"new_checks": [{**row, "asset": right}]}, context=with_facts(told))
    with pytest.raises(ValidationError, match="asset"):
        DiscoveryArtifact.model_validate({"new_checks": [{**row, "asset": named}]}, context=with_facts(told))


def test_a_check_of_a_changed_route_works_on_the_part_that_changed(run):
    store = run(SEVERAL)
    changes = Path(run_folder.change_analysis_file(store.runs_dir, RUN))
    changes.parent.mkdir(parents=True, exist_ok=True)
    changes.write_text(json.dumps({
        "prioritized_checks": [{"asset": "billing", "skill": "idor", "scope": "statements"}],
        "changed_endpoints": [{"asset": "shop", "path": "/cart", "skill": "idor"}]}))
    inputs = plan_state._PlanInputs.of(
        TargetSpec.from_mapping({"name": "t"}), ResolvedEnvironment(tier="qa", addresses=SEVERAL, rules="full"),
        resolved=ResolvedTarget(addresses=SEVERAL))

    rows = plan_state._change_driven_rows(inputs, store.runs_dir, RUN)

    assert [(row.asset, row.target) for row in rows] == [("billing", BILLING), ("shop", SHOP)]


@pytest.mark.parametrize(("addresses", "named"), [
    (ONE, ""), (ONE, "Billing"), (SEVERAL, ""), (SEVERAL, "Billing"), (SEVERAL, "metrics.qa.example.test")])
def test_a_proposal_that_does_not_say_where_is_returned_with_the_names(run, addresses, named):
    """The last one names a host its scope is not on."""
    store = run(addresses)
    with pytest.raises(JobFieldInvalid) as refused:
        store.add_job(RUN, _proposal(store, named))
    assert (refused.value.field, tuple(refused.value.allowed)) == ("asset", (*addresses, "identity"))


def test_a_question_about_a_strangers_host_is_not_admitted(run):
    store = run(SEVERAL)
    with pytest.raises(JobOutsideEngagement):
        store.add_job(RUN, _proposal(store, "stranger.example.org", scope="https://stranger.example.org/"))


def test_a_proposal_s_verdict_carries_the_part_it_named(run):
    store = run(SEVERAL)
    job = store.add_job(RUN, _proposal(store, "billing"))
    assert _answer(store, job.job_id, BILLING) == "billing"


def test_a_planned_check_s_verdict_carries_the_part_of_its_row(run):
    store = run(SEVERAL)
    write_check_plan(Path(store.runs_dir) / RUN, [
        {"id": "AUTH-7", "origin": "required", "target": BILLING, "asset": "billing"}])
    assert _answer(store, "AUTH-7", BILLING) == "billing"


@pytest.mark.parametrize(("addresses", "whole"), [(ONE, "shop"), (SEVERAL, "")])
def test_a_plan_names_the_part_of_each_declared_check(addresses, whole):
    """A check of the whole target is about its only part, or about none of several."""
    spec = TargetSpec.from_mapping({
        "name": "t", "scenario_type": "blackbox",
        "required_checks": [{"id": "WHOLE", "skill": "idor"}],
        "assets": [{"id": name, "required_checks": [{"id": f"OWN-{name}", "skill": "idor"}]}
                   for name in addresses],
        "environments": {"default_tier": "qa", "qa": {"rules": "full", "addresses": addresses}}})
    inputs = plan_state._PlanInputs.of(
        spec, ResolvedEnvironment(tier="qa", addresses=addresses, rules="full"),
        resolved=ResolvedTarget(addresses=addresses))

    named = {row.id: row.asset for row in plan_state._floor_rows(inputs)}

    assert named == {"WHOLE": whole, **{f"OWN-{name}": name for name in addresses}}


def test_an_operator_moves_a_waiting_check_to_another_part_of_the_target(run):
    store = run(SEVERAL)
    job = store.add_job(RUN, _proposal(store, "shop"))

    def edit(asset, request_id):
        store.control_queue(RUN, {
            "request_id": request_id, "action": "edit", "item_id": job.job_id, "reason": "The statement is billing's",
            "changes": {"asset": asset}, "expected_revision": store.ledger(RUN).revision}, actor="operator")

    edit("billing", "one")
    assert store.ledger(RUN).job(job.job_id).asset == "billing"
    with pytest.raises(JobFieldInvalid):
        edit("Billing", "two")
    assert store.enum_values(RUN)["asset"] == ["shop", "billing", "identity", "qa.example.test"]


@pytest.mark.parametrize(("answer", "section"), [
    (ChangeAnalysis, "prioritized_checks"), (ChangeAnalysis, "changed_endpoints"), (DiscoveryArtifact, "new_checks")])
def test_an_answer_is_returned_until_each_check_it_proposes_names_its_part(run, tmp_path, answer, section):
    store = run(SEVERAL)
    told = RunAnswerFacts(instance_layout(tmp_path), type("Held", (), {"run_id": RUN})(), store=store, redactor=None)
    row = {"item": "Statement of another customer", "skill": "idor", "scope": BILLING}

    assert answer.model_validate({section: [{**row, "asset": "billing"}]}, context=with_facts(told))
    with pytest.raises(ValidationError, match="shop, billing"):
        answer.model_validate({section: [row]}, context=with_facts(told))
    if answer is DiscoveryArtifact:
        with pytest.raises(ValidationError, match="is not the host its scope"):
            answer.model_validate({section: [{**row, "asset": "metrics.example.test"}]}, context=with_facts(told))
    assert answer.model_validate({section: [row]}), "a stored artifact is read without a run to compare it with"


def _key_of(tmp_path, name, *, target_name="t", address=BILLING, asset="billing", check_id="AUTH-7"):
    run = tmp_path / name / RUN
    (run / "snapshot").mkdir(parents=True)
    write_check_plan(run, [{"id": "AUTH-7", "origin": "required", "target": address, "asset": asset}])
    source = registered_check_source(str(tmp_path / name), RUN, "AUTH-7")
    return finding_key(source, source.asset, check_id, target_name=target_name)


def test_a_finding_keeps_its_key_when_the_stand_moves(tmp_path):
    here = _key_of(tmp_path, "here")
    assert _key_of(tmp_path, "moved", address="https://new.example.test:9443/billing") == here
    assert _key_of(tmp_path, "other-part", asset="shop") != here
    assert _key_of(tmp_path, "other-target", target_name="u") != here, "two targets may name their part alike"
    assert _key_of(tmp_path, "production", check_id="PRODVAL-AUTH-7") != here, "it is a second verdict of one run"


@pytest.mark.parametrize(("address", "asset"), [
    ("https://edge.example.test:8443/admin", "edge.example.test"), ("stranger.example.org", "")])
def test_a_target_of_discovered_hosts_has_the_host_for_its_asset(run, address, asset):
    store = run({})
    write_sealed_launch(store.runs_dir, RUN, target="t", engagement_assets=["edge.example.test", "vpn.example.test"])
    assert facts.discovered_asset(store.runs_dir, RUN, address) == asset


def test_a_trace_added_later_keeps_the_name_the_verdict_was_recorded_under(run):
    store = run(SEVERAL)
    job = store.add_job(RUN, _proposal(store, "billing"))
    assert _answer(store, job.job_id, BILLING) == "billing"
    trace = {"verdict": "safe", "summary": "The owner is compared", "conclusion": "Refused",
             "flow": [{"seq": 1, "why": "read it as another customer", "observed": "403"}]}

    check_publication.store_decision_trace(
        store.runs_dir, RUN, target=BILLING, item="Statement of another customer", trace=trace,
        redactor=ProjectRedactor((), ()))

    (stored,) = json.loads((Path(store.runs_dir) / RUN / "check_results.json").read_text())
    assert (stored["asset"], stored["publication"]["revision"]) == ("billing", 2)


def test_work_proposed_before_the_target_is_snapshotted_is_recorded_under_its_part(run, tmp_path):
    """Recon and account provisioning propose checks in the phases before the snapshot."""
    store = run(SEVERAL)
    (tmp_path / "runs" / RUN / "snapshot" / "resolved-target.json").unlink()
    spec = {"name": "t", "environments": {"default_tier": "qa", "qa": {"addresses": SEVERAL, "rules": "full"}},
            "depends_on": [{"target": "identity", "why": "signs customers in"}]}
    write_sealed_launch(store.runs_dir, RUN, hosts=[SHOP, BILLING],
                        prepared={"target": "t", "tier": "qa", "addresses": SEVERAL})
    (tmp_path / "runs" / RUN / "work" / "target-spec.json").write_text(json.dumps(spec))

    assert store.add_job(RUN, _proposal(store, "billing")).asset == "billing"
    assert store.add_job(RUN, _proposal(store, "identity", scope=SHOP)).asset == "identity"
