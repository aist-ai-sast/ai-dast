"""One planned check, and the challenge of a recorded one, by a real model against a service that may shut it out."""

import os
import uuid

import pytest
from dastlib import kernel, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.plan_models import PlanRowOrigin
from dastlib.domain.workflow_models import AgentContractName
from dastlib.findings import check_publication
from dastlib.run import plan_persistence
from dastlib.workflow import engine_jobs, facts

from tests.helpers.live_model import live_worker, run_live_job
from tests.helpers.orders_service import ROUTES, OrdersService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

BEHIND_VPN = (403, {"error": "Corporate VPN required. Connect to the VPN to open this site."})


def _armed_run(isolated_dast, monkeypatch, worker, site):
    target, run_id = "orders-" + uuid.uuid4().hex[:8], "orders-" + uuid.uuid4().hex[:8]
    isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable orders API", "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {"addresses": {"orders": site}, "rules": "full"}},
        "assets": [{"id": "orders", "required_checks": [
            {"id": "ORDER-READ", "skill": "idor", "scope": "GET /orders/{id}"}]}],
    })
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    runtime = worker.runtime.for_run(run_id)
    return runtime, cli_registry._workflow_store(runtime, writes=True), run_id, worker.runtime.load_valid_spec(target)


def _verdict(runtime, run_id):
    (verdict,) = check_publication.recorded_results(runtime.layout.runs_dir, run_id).rows
    print("ANSWER", verdict.model_dump_json(indent=1))
    return verdict


def _planned_check(runtime, store, run_id, site):
    plan_file = run_folder.check_plan_file(runtime.layout.runs_dir, run_id)
    kernel.jdump(plan_file, {**(kernel.jload(plan_file, None) or {}), "floor": [
        {"id": "ORDER-READ", "item": "Order read by another customer", "target": site, "skill": "idor",
         "origin": PlanRowOrigin.REQUIRED, "status": "pending"}]})
    (planned,) = [job for job in engine_jobs.planned_jobs(
        plan_persistence.load_plan(runtime.layout.runs_dir, run_id),
        facts.authority(runtime.layout.runs_dir, run_id)) if job.agent_contract == AgentContractName.CHECK]
    if store.ledger(run_id).job(planned.job_id) is None:
        store.add_job(run_id, planned)
    return planned.job_id


def test_live_check_of_a_reachable_service_lacks_nothing(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    with OrdersService().served() as site:
        runtime, store, run_id, spec = _armed_run(isolated_dast, monkeypatch, worker, site)
        job_id = _planned_check(runtime, store, run_id, site)
        run_live_job(runtime, store, run_id, job_id, spec, worker.store.redactor)

    verdict = _verdict(runtime, run_id)
    assert (verdict.status, verdict.blocking_precondition) == ("safe", []), verdict


@pytest.mark.parametrize(("guarded", "shut", "status"), [
    (ROUTES, None, "safe"),
    ((), None, "vuln"),
    (ROUTES, BEHIND_VPN, "inconclusive"),
], ids=["access-given-and-guarded", "access-given-and-open", "still-shut-out"])
def test_live_check_run_again_answers_for_the_service_as_it_is_now(isolated_dast, monkeypatch, guarded, shut, status):
    """A shut-out check, the operator's own command, and the same check answered by a session of its own."""
    worker, _owner = live_worker(isolated_dast)
    service = OrdersService(shut=BEHIND_VPN)
    with service.served() as site:
        runtime, store, run_id, spec = _armed_run(isolated_dast, monkeypatch, worker, site)
        runs_dir = runtime.layout.runs_dir
        state_file = run_folder.run_state_file(runs_dir, run_id)
        kernel.jdump(state_file, {**kernel.jload(state_file, {}), "phase": "6"})
        job_id = _planned_check(runtime, store, run_id, site)
        first_job = run_live_job(runtime, store, run_id, job_id, spec, worker.store.redactor)
        first = _verdict(runtime, run_id)
        assert (first.status, bool(first.blocking_precondition)) == ("inconclusive", True), first

        service.guarded, service.shut = guarded, shut
        isolated_dast.run(
            "queue", "rerun", run_id, "--item-id", job_id, "--request-id", "access-is-there",
            "--expected-revision", str(store.ledger(run_id).revision), "--reason", "The VPN access is in place")
        assert store.ledger(run_id).job(job_id).status == "pending"
        second_job = run_live_job(runtime, store, run_id, job_id, spec, worker.store.redactor)

    second = _verdict(runtime, run_id)
    assert (second.status, bool(second.blocking_precondition)) == (status, status == "inconclusive"), second
    assert second.identity == first.identity
    assert (second_job.attempt, second_job.answers_again) == (first_job.attempt + 1, [])
    (row,) = [row for row in store.queue_snapshot(run_id, limit=50).items if row.item_id == job_id]
    assert len({session.session_id for session in row.sessions if not session.agent_id}) == 2, row.sessions


def test_live_challenge_that_cannot_reach_the_service_names_what_it_lacked(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    with OrdersService(shut=BEHIND_VPN).served() as site:
        runtime, store, run_id, spec = _armed_run(isolated_dast, monkeypatch, worker, site)
        kernel.jdump(run_folder.check_results_file(runtime.layout.runs_dir, run_id), [{
            "target": site, "item": "Order read by another customer", "check_id": "ORDER-READ", "status": "vuln",
            "hypothesis": "GET /orders/{id} returns any customer's order",
            "reasoning": "One response was read before the site closed: GET /orders/1002 answered 200. Which customer "
            "the request was signed in as was not recorded.",
        }])
        (planned,) = store.planned_queue_jobs(run_id, "verify", report_tracker_required=False)
        store.add_job(run_id, planned)
        run_live_job(runtime, store, run_id, planned.job_id, spec, worker.store.redactor)

    verdict = _verdict(runtime, run_id)
    assert (verdict.status, bool(verdict.blocking_precondition)) == ("inconclusive", True), verdict
