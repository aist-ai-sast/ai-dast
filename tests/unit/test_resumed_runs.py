"""A run an earlier engine started is finished by this one, whatever that engine had already written."""

import json
import pathlib

import pytest
from dastlib import run_folder
from dastlib.domain.workflow_models import CoreJob, JobExecutor, JobStatus, WorkflowJob
from dastlib.workflow import engine_jobs

from tests.conftest import write_activity
from tests.unit.test_workflow_dispatcher import (
    _advance,
    _claimed_contract_result_job,
    _ProdCapableSpec,
    _runs,
    _settled_stage,
    _stage_handout_packet,
    _Stages,
    _store,
    _write_plan,
    _write_state,
)


def _accepted_earlier(store, decision, result):
    """Leave `result` as the earlier engine did: accepted, and stopped before it was published."""
    store.begin_agent_publication(
        decision.run_id, decision.job_id, decision.claim_token, result=result, input_digest=decision.input_digest,
    )


def _result(decision, payload):
    return {
        "run_id": decision.run_id, "job_id": decision.job_id, "attempt": decision.attempt, "outcome": "completed",
        "detail": "settled before the update", "payload": payload,
    }


def _read(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def test_a_close_accepted_before_the_update_is_published_after_it(tmp_path):
    """That engine had the closer copy the run, the job and each resource's facts, which this schema refuses."""
    application, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "close", job_id=engine_jobs.SKILL_GROWTH_JOB, phase="9",
        job_fields={"required_outputs": ["artifacts/cleanup.json", "artifacts/skill-growth.json"]},
    )
    run_id = decision.run_id
    _stage_handout_packet(layout, decision, claim)
    runbook = pathlib.Path(run_folder.runbook_file(layout.runs_dir, run_id))
    runbook.parent.mkdir(parents=True, exist_ok=True)
    runbook.write_text(json.dumps({"created_resources": [
        {"resource": "tenant", "resource_id": "t-1", "kind": "tenant", "created_this_run": False},
    ]}), encoding="utf-8")
    _accepted_earlier(store, decision, _result(decision, {
        "cleanup": {
            "version": 1, "run_id": run_id, "job_id": claim.job_id, "attempt": claim.attempt,
            "resources": [{"resource": "tenant", "resource_id": "t-1", "kind": "tenant", "created_this_run": False,
                           "outcome": "not-created", "detail": "left unchanged"}],
        },
        "skill_growth": {"version": 1, "run_id": run_id, "proposals": []},
    }))

    assert application.replay_agent_result(layout=layout, run_id=run_id, job_id=claim.job_id) == "completed"
    (row,) = _read(run_folder.cleanup_file(layout.runs_dir, run_id))["resources"]
    assert (row["resource"], row["outcome"]) == ("tenant", "not-created")


def test_an_account_accepted_before_the_update_is_published_after_it(tmp_path):
    """Its availability was stated in a list of its own, beside a runbook of the earlier shape."""
    application, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "account-provision", phase="1", prepared_context={"missing_account_refs": ["viewer@qa"]},
        job_fields={"required_outputs": ["artifacts/runbook.json"]},
    )
    run_id = decision.run_id
    _stage_handout_packet(layout, decision, claim)
    write_activity(layout.runs_dir, run_id, seq=3, job_id=claim.job_id, attempt=claim.attempt)
    _accepted_earlier(store, decision, _result(decision, {
        "accounts": [{"ref": "viewer@qa", "status": "available", "detail": "signed in", "evidence_seqs": [3]}],
        "runbook": {"accounts_created": [{"record_key": "viewer@qa", "payload": {"role": "viewer"}}]},
    }))

    assert application.replay_agent_result(layout=layout, run_id=run_id, job_id=claim.job_id) == "completed"
    (row,) = _read(run_folder.runbook_file(layout.runs_dir, run_id))["resources"]
    assert (row["resource"], row["kind"], row["status"], row["evidence_seqs"], row["details"]) == (
        "viewer@qa", "account", "ready", [3], {"role": "viewer"})


@pytest.mark.parametrize(("runbook", "status"), [
    ({"created_resources": [{"resource": "catalog", "kind": "server", "resource_id": "c-1"}]}, "ready"),
    ({"dependency_ids": {"dependency:catalog": {"status": "ready"}}}, "degraded"),
    ({"notes": ["the catalog was already running"]}, "degraded"),
], ids=["another-kind", "another-key", "only-in-a-note"])
def test_a_preparation_accepted_before_the_update_is_published_after_it(tmp_path, runbook, status):
    """That engine did not ask for a dependency's row under its exact name, and no session is left to add one."""
    application, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "environment-preparation", job_id=CoreJob.ENVIRONMENT_PREPARATION, phase="3",
        job_fields={"required_outputs": ["artifacts/runbook.json"]},
    )
    run_id = decision.run_id
    resolved = pathlib.Path(run_folder.resolved_target_file(layout.runs_dir, run_id))
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(json.dumps({"target": "t", "depends_on": [{"target": "catalog"}]}), encoding="utf-8")
    _stage_handout_packet(layout, decision, claim)
    _accepted_earlier(store, decision, _result(decision, {"runbook": runbook}))

    assert application.replay_agent_result(layout=layout, run_id=run_id, job_id=claim.job_id) == "completed"
    rows = {row["resource"]: row for row in _read(run_folder.runbook_file(layout.runs_dir, run_id))["resources"]}
    assert (rows["catalog"]["kind"], rows["catalog"]["status"]) == ("dependency", status)


def test_a_session_is_not_let_off_with_the_earlier_shape(tmp_path):
    """Only a result already accepted is read leniently; a live one still has a session to correct it."""
    application, layout, _store_, _claim, decision = _claimed_contract_result_job(
        tmp_path, "account-provision", phase="1", prepared_context={"missing_account_refs": ["viewer@qa"]},
    )

    with pytest.raises(application.AgentResultInvalid, match="accounts"):
        application.apply_agent_result(layout=layout, decision=decision, raw_result=_result(decision, {
            "accounts": [{"ref": "viewer@qa", "status": "available"}], "runbook": {},
        }))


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
