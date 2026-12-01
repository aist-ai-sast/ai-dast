"""The connection a run is raised under, and the release of what it raised."""

import json
from pathlib import Path

import pytest
from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.operation_models import OwnedOperation
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.preparation.models import PreparationRequest
from dastlib.run import connection as connection_mod, teardown as teardown_mod
from dastlib.secret_scrub import ProjectRedactor

from tests.conftest import (
    PHASE_NINE_CLOSER,
    write_closer_evidence,
    write_closing_run,
    write_unreachable_object_run,
)


def test_a_mode_this_engine_cannot_raise_is_refused_rather_than_treated_as_direct():
    """Falling back to direct would test the target from the operator's own address, which is the one
    outcome the connection decision exists to prevent."""
    with pytest.raises(connection_mod.UnknownConnectionMode):
        connection_mod.raise_connection("wireguard")
    with pytest.raises(connection_mod.UnknownConnectionMode):
        connection_mod.drop_connection("wireguard")


def test_direct_has_nothing_to_raise_or_drop_and_says_so():
    assert connection_mod.raise_connection("direct").ok is True
    assert connection_mod.drop_connection("").ok is True


def test_phase_nine_ingestion_redacts_both_operator_artifacts_before_the_run_can_store_them(tmp_path):
    """The closer may observe credentials while proving cleanup, but neither canonical operator artifact
    may ever contain the raw value and its untrusted scratch input must not become a third log/store."""
    runs_dir = tmp_path / "runs"
    run_id = "2026-08-24_qa_deep_phase9-redaction"
    (runs_dir / run_id).mkdir(parents=True)
    scratch = tmp_path / "phase9.json"
    configured_secret = "operator-configured-secret"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz1234567890"
    scratch.write_text(json.dumps({
        "cleanup": {
            "version": 1, "run_id": run_id, "job_id": CLOSER["job_id"], "attempt": 2,
            "resources": [], "detail": configured_secret,
        },
        "skill_growth": {
            "version": 1, "run_id": run_id, "proposals": [], "operator_note": jwt,
        },
    }), encoding="utf-8")

    teardown_mod.record_agent_artifacts(
        runs_dir=str(runs_dir), project_root=str(tmp_path), run_id=run_id,
        job_id=CLOSER["job_id"], attempt=2, input_path=str(scratch),
        redactor=ProjectRedactor(((configured_secret, "credentials.cleanup"),), ()),
    )

    stored = "\n".join(
        (runs_dir / run_id / "artifacts" / name).read_text(encoding="utf-8")
        for name in ("cleanup.json", "skill-growth.json")
    )
    assert configured_secret not in stored
    assert jwt not in stored
    assert not scratch.exists()


def test_a_missing_tool_is_a_failure_a_caller_can_act_on(monkeypatch):
    """`ok: False` with the reason, not an exception: the run reports a blocker naming what is missing."""
    monkeypatch.setattr(connection_mod.shutil, "which", lambda _name: None)

    raised = connection_mod.raise_connection("protonvpn")

    assert raised.ok is False
    assert "not installed" in raised.detail
    assert raised.command == "protonvpn connect"


CLOSER = PHASE_NINE_CLOSER
RUN_ID = "2026-08-20_qa_deep_teardown"


def _run(tmp_path, *, mode, runbook=None, cleanup=None, env_rules=""):
    return write_closing_run(tmp_path / "runs", RUN_ID, mode=mode, runbook=runbook, cleanup=cleanup,
                             env_rules=env_rules)


def test_non_full_teardown_verifies_left_standing_and_drops_connection(tmp_path):
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="controlled-write",
        runbook={"created_resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_marker": "gjjh-tester",
        }]},
        cleanup={"resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "outcome": "left-standing", "detail": "policy",
        }]},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result.connection.ok is True
    assert result.ok is True
    assert result.left_standing == ["fixture:tenant"]
    stored = json.loads(
        (tmp_path / "runs" / run_id / "artifacts" / "teardown.json").read_text(encoding="utf-8"))
    assert stored["left_standing"] == result.left_standing


def test_a_connection_that_would_not_drop_is_recorded_as_the_blocker_it_is(tmp_path, monkeypatch):
    """A connection still up is the operator's host left on a VPN nobody asked for, so the outcome is
    recorded rather than assumed."""
    runs_dir, run_id = _run(
        tmp_path, mode="protonvpn", cleanup={"resources": []})
    monkeypatch.setattr(connection_mod.shutil, "which", lambda _name: None)

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result.connection.ok is False
    assert result.ok is False
    assert result.left_standing == []


def test_prearmed_teardown_reads_connection_before_the_snapshot_exists(tmp_path, monkeypatch):
    runs_dir = tmp_path / "runs"
    run_id = "prearmed"
    (runs_dir / run_id / "work").mkdir(parents=True)
    (runs_dir / run_id / "work" / "launch.json").write_text(json.dumps({
        "run_id": run_id, "connection": "tor", "phase_0_prepared": True,
    }), encoding="utf-8")
    kernel_mod.jdump(run_folder.cleanup_file(str(runs_dir), run_id),
                     {"version": 1, "run_id": run_id, **CLOSER, "resources": []})
    dropped = []
    monkeypatch.setattr(
        connection_mod, "drop_connection",
        lambda mode: dropped.append(mode) or connection_mod.ConnectionChange(mode=mode, ok=True, detail="dropped"),
    )

    teardown_mod.close_down(str(runs_dir), run_id, **CLOSER)

    assert dropped == ["tor"]


def test_full_teardown_refuses_success_when_agent_cleanup_is_missing(tmp_path, monkeypatch):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"created_resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
    )

    dropped = []
    monkeypatch.setattr(
        connection_mod,
        "drop_connection",
        lambda mode: dropped.append(mode) or connection_mod.ConnectionChange(mode=mode, ok=True),
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result.ok is False
    assert any(row.resource == "cleanup-artifact" for row in result.cleanup)
    assert result.left_standing == ["dependency:server"]
    assert dropped == [], "a connection is retained until the same closer attempt proves cleanup"


def test_full_teardown_rejects_evidence_from_another_job_attempt(tmp_path, monkeypatch):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"created_resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )
    write_closer_evidence(runs_dir, run_id, attempt=2)
    monkeypatch.setattr(
        connection_mod,
        "drop_connection",
        lambda _mode: (_ for _ in ()).throw(AssertionError("connection was dropped")),
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result.cleanup_verified is False
    assert result.left_standing == ["dependency:server"]
    assert "not from this Phase 9 job attempt" in next(
        row.detail for row in result.cleanup if row.resource == "dependency:server")


def test_full_teardown_holds_a_resource_it_could_not_reach_and_hands_it_to_a_person(tmp_path):
    """No credential reaches the resource, so nothing destructive was attempted and nothing can prove its
    state. That is not a failed cleanup: the run is released, and a person is asked to settle the one
    resource — where failing it would cost the delivery of everything the run found."""
    runs_dir, run_id = write_unreachable_object_run(tmp_path / "runs", RUN_ID, outcome="unverified")
    owed = []

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER, owe=owed.append)

    assert (result.ok, result.cleanup_verified, result.connection.ok) == (True, True, True)
    assert [row.resource for row in owed] == ["upload:object"]
    assert "no available credential" in owed[0].detail
    assert result.left_standing == ["upload:object"], "an untouched resource may still exist"


@pytest.mark.parametrize(("outcome", "evidence_attempt", "detail"), [
    ("failed", 1, "the delete call returned 500"),
    ("unverified", 2, "no available credential reaches the bucket's account"),
    ("unverified", 1, ""),
])
def test_full_teardown_fails_a_removal_that_failed_or_an_unreachable_claim_it_cannot_hand_on(
        tmp_path, outcome, evidence_attempt, detail):
    """`unverified` names an attempt that touched nothing, proven by this attempt's own evidence and saying
    what blocked it, since that sentence is what the person it is handed to acts on; a removal that was
    attempted and did not take still fails the cleanup, and so does a claim nothing backs."""
    runs_dir, run_id = write_unreachable_object_run(
        tmp_path / "runs", RUN_ID, outcome=outcome, evidence_attempt=evidence_attempt, detail=detail,
    )
    owed = []

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER, owe=owed.append)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert owed == []


def test_a_hand_off_that_failed_leaves_the_teardown_to_run_again(tmp_path):
    """A recorded teardown is never revisited, so one recorded before its resource reached a person would
    deliver the run clean with that resource possibly still standing and nobody told."""
    runs_dir, run_id = write_unreachable_object_run(tmp_path / "runs", RUN_ID, outcome="unverified")

    def unwritable(_outcome):
        raise OSError("operator actions cannot be written")

    with pytest.raises(OSError):
        teardown_mod.close_down(runs_dir, run_id, **CLOSER, owe=unwritable)
    assert teardown_mod.settled(runs_dir, run_id) is False

    owed = []
    teardown_mod.close_down(runs_dir, run_id, **CLOSER, owe=owed.append)
    assert teardown_mod.settled(runs_dir, run_id) is True
    assert [row.resource for row in owed] == ["upload:object"]


@pytest.mark.parametrize("operation_continuation", [False, True])
def test_full_teardown_accepts_only_owned_cleanup_with_logged_evidence(tmp_path, operation_continuation):
    closing = {**CLOSER, "attempt": 2 if operation_continuation else 1}
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"created_resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"attempt": closing["attempt"], "resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_verified": True, "action": "delete exact id",
            "outcome": "cleaned", "detail": "absent after delete", "evidence_seqs": [1],
        }]},
    )
    write_closer_evidence(runs_dir, run_id, attempt=1)

    if operation_continuation:
        assert teardown_mod.verify_cleanup(runs_dir, run_id, "full", **closing).ok is False
        operation = OwnedOperation(
            operation_id="cleanup-operation", attempt=1, state="completed", requested_at="2026-11-28T00:00:00Z",
            evidence_seq=1, exit_code=0,
            request=PreparationRequest(key="cleanup", purpose="cleanup", description="Delete the owned server",
                                       profile="application", argv=("python3", "/recipe/cleanup.py")),
        )
        ledger = JobLedger(run_id=run_id, jobs=[WorkflowJob(
            job_id=closing["job_id"], attempt=closing["attempt"], phase="9", operations=[operation],
        )])
        Path(run_folder.workflow_jobs_file(runs_dir, run_id)).write_text(ledger.model_dump_json())
    result = teardown_mod.close_down(runs_dir, run_id, **closing)

    assert result.ok is True
    assert result.cleanup_verified is True
    assert result.left_standing == []


def test_non_full_teardown_rejects_an_agent_claim_that_it_deleted_a_resource(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="controlled-write",
        runbook={"created_resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result.ok is False
    assert result.cleanup_verified is False
    assert result.left_standing == ["fixture:tenant"]


def test_a_cleanup_record_naming_one_resource_twice_is_refused_rather_than_read_by_its_last_row(tmp_path):
    """A closer that reports the same resource as failed and then as cleaned has said two things about it.
    Read row by row, the later claim wins and a removal that failed is reported cleaned, with the object
    still standing and the connection released as though the run were clean. The record is refused as a
    whole, and the run's teardown fails rather than raising out of the stage that owns its connection."""
    owned = {"resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
             "created_this_run": True}
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="full",
        runbook={"created_resources": [{**owned, "ownership_marker": "run-marker"}]},
        cleanup={"resources": [
            {**owned, "ownership_verified": True, "outcome": "failed", "detail": "the delete call returned 500",
             "evidence_seqs": [1]},
            {**owned, "ownership_verified": True, "outcome": "cleaned", "detail": "absent after delete",
             "evidence_seqs": [1]},
        ]},
    )
    write_closer_evidence(runs_dir, run_id)

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert result.left_standing == ["dependency:server"]
    assert any("is not a cleanup record" in row.detail for row in result.cleanup), result.cleanup


def test_a_cleanup_record_naming_its_attempt_as_text_is_not_taken_for_this_attempts(tmp_path):
    """The attempt a cleanup record names is what ties it to the session that did the work. Spelled as text
    it is a record of no attempt: read loosely, "1" would be taken for this attempt's own and a stale or
    hand-written record would release the connection as though this session had verified it."""
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="controlled-write",
        runbook={"created_resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_marker": "gjjh-tester",
        }]},
        cleanup={"attempt": str(CLOSER["attempt"]), "resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "outcome": "left-standing", "detail": "policy",
        }]},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert any("is not a cleanup record" in row.detail for row in result.cleanup), result.cleanup
