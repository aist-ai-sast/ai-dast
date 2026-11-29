"""The connection a run is raised under, and the release of what it raised."""

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.operation_models import OwnedOperation
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.preparation.models import PreparationRequest
from dastlib.run import connection as connection_mod, teardown as teardown_mod
from dastlib.secret_scrub import ProjectRedactor


def test_a_mode_this_engine_cannot_raise_is_refused_rather_than_treated_as_direct():
    """Falling back to direct would test the target from the operator's own address, which is the one
    outcome the connection decision exists to prevent."""
    with pytest.raises(connection_mod.UnknownConnectionMode):
        connection_mod.raise_connection("wireguard")
    with pytest.raises(connection_mod.UnknownConnectionMode):
        connection_mod.drop_connection("wireguard")


def test_direct_has_nothing_to_raise_or_drop_and_says_so():
    assert connection_mod.raise_connection("direct")["ok"] is True
    assert connection_mod.drop_connection("")["ok"] is True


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
            "version": 1, "run_id": run_id, "job_id": "phase-9-skill-growth", "attempt": 2,
            "complete": True, "resources": [], "detail": configured_secret,
        },
        "skill_growth": {
            "version": 1, "run_id": run_id, "proposals": [], "operator_note": jwt,
        },
    }), encoding="utf-8")

    teardown_mod.record_agent_artifacts(
        runs_dir=str(runs_dir), project_root=str(tmp_path), run_id=run_id,
        job_id="phase-9-skill-growth", attempt=2, input_path=str(scratch),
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

    assert raised["ok"] is False
    assert "not installed" in raised["detail"]
    assert raised["command"] == "protonvpn connect"


#: The closing job these fixtures plant. `close_down` verifies the evidence of exactly the job its caller
#: names, so the fixture and the call state the same one.
CLOSER = {"job_id": "phase-9-skill-growth", "attempt": 1}


def _run(tmp_path, *, mode, runbook=None, cleanup=None, env_rules=""):
    """A run folder stating its rules where a run states them: the launch record's preparation.

    `artifact_facts.env_rules` reads the baseline first and the preparation second, and
    `snapshot_baseline_meta` writes no `env_rules` — so a fixture that states it in the baseline is
    answered by a branch no run reaches, and the branch every run DOES take goes unexercised.
    """
    runs_dir = tmp_path / "runs"
    run_id = "2026-08-20_qa_deep_teardown"

    def _write(path, payload):
        """Write a run artifact at the address the engine's own accessor answers."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    _write(Path(run_folder.snapshot_dir(str(runs_dir), run_id)) / "baseline.json",
           {"run_id": run_id, "connection": mode})
    _write(run_folder.workflow_launch_file(str(runs_dir), run_id),
           {"run_id": run_id, "prepared": {"env_rules": env_rules}})
    if runbook is not None:
        _write(run_folder.runbook_file(str(runs_dir), run_id), runbook)
    if cleanup is not None:
        _write(
            run_folder.cleanup_file(str(runs_dir), run_id),
            {"version": 1, "run_id": run_id, **CLOSER, **cleanup},
        )
    return str(runs_dir), run_id


def test_non_full_teardown_verifies_left_standing_and_drops_connection(tmp_path):
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="controlled-write",
        runbook={"created_resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_marker": "gjjh-tester",
        }]},
        cleanup={"complete": True, "resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "outcome": "left-standing", "detail": "policy",
        }]},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result["connection"]["ok"] is True
    assert result["ok"] is True
    assert result["left_standing"] == ["fixture:tenant"]
    stored = json.loads(
        (tmp_path / "runs" / run_id / "artifacts" / "teardown.json").read_text(encoding="utf-8"))
    assert stored["left_standing"] == result["left_standing"]


def test_a_connection_that_would_not_drop_is_recorded_as_the_blocker_it_is(tmp_path, monkeypatch):
    """A connection still up is the operator's host left on a VPN nobody asked for, so the outcome is
    recorded rather than assumed."""
    runs_dir, run_id = _run(
        tmp_path, mode="protonvpn", cleanup={"complete": True, "resources": []})
    monkeypatch.setattr(connection_mod.shutil, "which", lambda _name: None)

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result["connection"]["ok"] is False
    assert result["ok"] is False
    assert result["left_standing"] == []


def test_prearmed_teardown_reads_connection_before_the_snapshot_exists(tmp_path, monkeypatch):
    runs_dir = tmp_path / "runs"
    run_id = "prearmed"
    (runs_dir / run_id / "work").mkdir(parents=True)
    (runs_dir / run_id / "work" / "launch.json").write_text(json.dumps({
        "run_id": run_id, "connection": "tor", "phase_0_prepared": True,
    }), encoding="utf-8")
    (runs_dir / run_id / "artifacts").mkdir()
    (runs_dir / run_id / "artifacts" / "cleanup.json").write_text(json.dumps({
        "version": 1, "run_id": run_id, "job_id": "phase-9-skill-growth", "attempt": 1,
        "complete": True, "resources": [],
    }), encoding="utf-8")
    dropped = []
    monkeypatch.setattr(
        connection_mod, "drop_connection",
        lambda mode: dropped.append(mode) or {"mode": mode, "ok": True, "detail": "dropped"},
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
        lambda mode: dropped.append(mode) or {"mode": mode, "ok": True},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result["ok"] is False
    assert any(row["resource"] == "cleanup-artifact" for row in result["cleanup"])
    assert result["left_standing"] == ["dependency:server"]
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
        cleanup={"complete": True, "resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )
    run_dir = tmp_path / "runs" / run_id
    (run_dir / "activity.jsonl").write_text(json.dumps({
        "seq": 1, "job_id": "phase-9-skill-growth", "attempt": 2, "phase": "9",
    }) + "\n", encoding="utf-8")
    monkeypatch.setattr(
        connection_mod,
        "drop_connection",
        lambda _mode: (_ for _ in ()).throw(AssertionError("connection was dropped")),
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result["cleanup_verified"] is False
    assert result["left_standing"] == ["dependency:server"]
    assert "not from this Phase 9 job attempt" in next(
        row["detail"] for row in result["cleanup"] if row["resource"] == "dependency:server")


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
        cleanup={"attempt": closing["attempt"], "complete": True, "resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_verified": True, "action": "delete exact id",
            "outcome": "cleaned", "detail": "absent after delete", "evidence_seqs": [1],
        }]},
    )
    run_dir = tmp_path / "runs" / run_id
    (run_dir / "activity.jsonl").write_text(json.dumps({
        "seq": 1,
        "job_id": "phase-9-skill-growth",
        "attempt": 1,
        "phase": "9",
    }) + "\n", encoding="utf-8")

    if operation_continuation:
        assert teardown_mod.verify_cleanup(runs_dir, run_id, "full", **closing)[0] is False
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

    assert result["ok"] is True
    assert result["cleanup_verified"] is True
    assert result["left_standing"] == []


def test_non_full_teardown_rejects_an_agent_claim_that_it_deleted_a_resource(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="controlled-write",
        runbook={"created_resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"complete": True, "resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "fixture",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )

    result = teardown_mod.close_down(runs_dir, run_id, **CLOSER)

    assert result["ok"] is False
    assert result["cleanup_verified"] is False
    assert result["left_standing"] == ["fixture:tenant"]
