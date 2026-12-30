"""A run that was stopped or retried part-way is finished from what it had already recorded."""

import json
import pathlib

import pytest
from dastlib import run_folder
from dastlib.domain.workflow_models import JobExecutor, JobStatus, WorkflowJob

from tests.conftest import write_activity
from tests.unit.test_workflow_dispatcher import (
    _advance,
    _claimed_contract_result_job,
    _ProdCapableSpec,
    _runs,
    _settled_stage,
    _Stages,
    _store,
    _write_plan,
    _write_state,
)


def _result(decision, payload):
    return {
        "run_id": decision.run_id, "job_id": decision.job_id, "attempt": decision.attempt, "outcome": "completed",
        "detail": "settled", "payload": payload,
    }


def _read(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


@pytest.mark.parametrize("status", [JobStatus.PENDING, JobStatus.RUNNING, JobStatus.FAILED])
def test_a_step_this_engine_no_longer_has_does_not_hold_the_run(tmp_path, status):
    """The probe of production access was a required step, and nothing here would ever perform it."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7b", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    probe = "step-source-driven-prod-access-probe"
    store.add_job(run_id, WorkflowJob(
        job_id=probe, executor=JobExecutor.ENGINE, purpose="mechanical", objective="probe", phase="7b",
        origin="scenario", required=True,
    ))
    path = pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), run_id))
    ledger = _read(path)
    next(row for row in ledger["jobs"] if row["job_id"] == probe)["status"] = status
    path.write_text(json.dumps(ledger), encoding="utf-8")

    for _ in range(12):
        decision = _advance(store, run_id, _Stages(runs_dir, run_id), load_spec=lambda _name: _ProdCapableSpec())
        if not decision.call_again:
            break

    row = next(job for job in store.ledger(run_id).jobs if job.job_id == probe)
    assert (row.status, row.claim_token) == (JobStatus.CANCELLED, "")
    assert not row.required, "a finished run would be reported as having lost coverage"
    assert store.strict_state(run_id).phase != "7b", decision.wire_dump()


@pytest.mark.parametrize("outcome", ["failed", "completed"])
def test_an_account_a_failed_attempt_left_unusable_can_be_replaced_under_its_own_ref(tmp_path, outcome):
    """Refused, the job could never complete: the ref is the one key it must answer, and it was taken."""
    application, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path / outcome, "account-provision", phase="1", prepared_context={"missing_account_refs": ["viewer@qa"]},
        job_fields={"required_outputs": ["artifacts/runbook.json"]},
    )
    run_id = decision.run_id
    runbook = pathlib.Path(run_folder.runbook_file(layout.runs_dir, run_id))
    runbook.parent.mkdir(parents=True, exist_ok=True)
    runbook.write_text(json.dumps({"resources": [{
        "resource": "viewer@qa", "kind": "account", "status": "unavailable", "resource_id": "user-1",
        "detail": "mail never arrived", "created_this_run": True, "ownership_marker": run_id,
    }]}), encoding="utf-8")
    write_activity(layout.runs_dir, run_id, seq=3, job_id=claim.job_id, attempt=claim.attempt)
    result = _result(decision, {"runbook": {"resources": [{
        "resource": "viewer@qa", "kind": "account", "status": "ready", "resource_id": "user-2",
        "created_this_run": True, "ownership_marker": run_id, "evidence_seqs": [3],
    }]}})
    result["outcome"] = outcome

    assert application.apply_agent_result(layout=layout, decision=decision, raw_result=result) == outcome
    rows = _read(runbook)["resources"]
    assert {row["resource_id"]: row["created_this_run"] for row in rows} == {"user-1": True, "user-2": True}
    assert [row["resource_id"] for row in rows if row["resource"] == "viewer@qa"] == ["user-2"]
