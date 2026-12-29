"""The connection a run is raised under, and the release of what it raised."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.agent_execution_models import ClosePayload
from dastlib.domain.operation_models import OwnedOperation
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.preparation.models import PreparationRequest
from dastlib.run import (
    connection as connection_mod,
    host_release as host_release_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.agent_input_context import _Projection
from dastlib.workflow.agent_input_projection import project_close

from tests.conftest import (
    PHASE_NINE_CLOSER,
    write_activity,
    write_closer_evidence,
    write_closing_run,
    write_sealed_launch,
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


def test_a_missing_tool_is_a_failure_a_caller_can_act_on(monkeypatch):
    """`ok: False` with the reason, not an exception: the run reports a blocker naming what is missing."""
    monkeypatch.setattr(connection_mod.shutil, "which", lambda _name: None)

    raised = connection_mod.raise_connection("protonvpn")

    assert raised.ok is False
    assert "not installed" in raised.detail
    assert raised.command == "protonvpn connect"


CLOSER = PHASE_NINE_CLOSER



def _close(runs_dir, run_id, **closing):
    services_dir = str(Path(runs_dir).parent / "services")
    return host_release_mod.close_down(runs_dir, run_id, services_dir=services_dir, **{**CLOSER, **closing})


RUN_ID = "2026-08-20_qa_deep_teardown"


def _run(tmp_path, *, mode, runbook=None, cleanup=None, env_rules=""):
    return write_closing_run(tmp_path / "runs", RUN_ID, mode=mode, runbook=runbook, cleanup=cleanup,
                             env_rules=env_rules)


def test_non_full_teardown_verifies_left_standing_and_drops_connection(tmp_path):
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="controlled-write",
        runbook={"resources": [{"status": "ready",
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "ownership_marker": "gjjh-tester",
        }]},
        cleanup={"resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "outcome": "left-standing", "detail": "policy",
        }]},
    )

    result = _close(runs_dir, run_id)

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

    result = _close(runs_dir, run_id)

    assert result.connection.ok is False
    assert result.ok is False
    assert result.left_standing == []


@pytest.mark.parametrize("release", ["close", "terminal"])
def test_services_the_host_cannot_account_for_never_keep_the_connection_up(tmp_path, monkeypatch, release):
    """An unreadable record is not proof that nothing runs, and is no reason to leave the operator on a VPN."""
    runs_dir, run_id = _run(tmp_path, mode="protonvpn", cleanup={"resources": []})
    services_dir = tmp_path / "services"
    (services_dir / run_id).mkdir(parents=True)
    (services_dir / run_id / "process.json").write_text("{", encoding="utf-8")
    dropped = []
    monkeypatch.setattr(host_release_mod.connection_mod, "drop_connection",
                        lambda mode: dropped.append(mode) or connection_mod.ConnectionChange(mode=mode, ok=True))

    result = (_close(runs_dir, run_id) if release == "close"
              else host_release_mod.release_host(runs_dir, run_id, services_dir=str(services_dir)))

    assert dropped == ["protonvpn"]
    assert (result.connection.ok, result.host_released, result.ok) == (True, False, False)


def test_a_damaged_teardown_record_does_not_keep_the_connection_up(tmp_path, monkeypatch):
    runs_dir, run_id = _run(tmp_path, mode="protonvpn")
    kernel_mod.jdump(run_folder.teardown_file(runs_dir, run_id), {"connection": "down"})
    dropped = []
    monkeypatch.setattr(host_release_mod.connection_mod, "drop_connection",
                        lambda mode: dropped.append(mode) or connection_mod.ConnectionChange(mode=mode, ok=True))

    host_release_mod.release_host(runs_dir, run_id, services_dir=str(tmp_path / "services"))

    assert dropped == ["protonvpn"]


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

    _close(str(runs_dir), run_id)

    assert dropped == ["tor"]


def test_full_teardown_refuses_success_when_agent_cleanup_is_missing(tmp_path, monkeypatch):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"resources": [{"status": "ready",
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

    result = _close(runs_dir, run_id)

    assert result.ok is False
    assert any(row.resource == "cleanup-artifact" for row in result.cleanup)
    assert result.left_standing == ["dependency:server"]
    assert dropped == [], "a connection is retained until the same closer attempt proves cleanup"


def test_full_teardown_rejects_evidence_from_another_job_attempt(tmp_path, monkeypatch):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"resources": [{"status": "ready",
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

    result = _close(runs_dir, run_id)

    assert result.cleanup_verified is False
    assert result.left_standing == ["dependency:server"]
    assert "not from this Phase 9 job attempt" in next(
        row.detail for row in result.cleanup if row.resource == "dependency:server")


def test_a_removal_proved_by_this_attempt_may_also_cite_what_preparation_recorded(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"resources": [{
            "resource": "tenant", "resource_id": "tenant-1", "kind": "object", "status": "ready",
            "created_this_run": True, "ownership_marker": "run-marker", "evidence_seqs": [1],
        }]},
        cleanup={"resources": [{
            "resource": "tenant", "ownership_verified": True, "outcome": "cleaned", "evidence_seqs": [1, 2],
        }]},
    )
    write_activity(runs_dir, run_id, seq=1, job_id="prepare", phase="3")
    write_closer_evidence(runs_dir, run_id, seq=2)

    result = _close(runs_dir, run_id)

    assert (result.ok, result.cleanup_verified) == (True, True), result
    assert result.left_standing == []


def test_full_teardown_holds_a_resource_it_could_not_reach_and_hands_it_to_a_person(tmp_path):
    """No credential reaches the resource, so nothing destructive was attempted and nothing can prove its
    state. That is not a failed cleanup: the run is released, and a person is asked to settle the one
    resource — where failing it would cost the delivery of everything the run found."""
    runs_dir, run_id = write_unreachable_object_run(tmp_path / "runs", RUN_ID, outcome="unverified")
    owed = []

    result = _close(runs_dir, run_id, owe=owed.append)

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

    result = _close(runs_dir, run_id, owe=owed.append)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert owed == []


def test_a_hand_off_that_failed_leaves_the_teardown_to_run_again(tmp_path):
    """A recorded teardown is never revisited, so one recorded before its resource reached a person would
    deliver the run clean with that resource possibly still standing and nobody told."""
    runs_dir, run_id = write_unreachable_object_run(tmp_path / "runs", RUN_ID, outcome="unverified")

    def unwritable(_outcome):
        raise OSError("operator actions cannot be written")

    with pytest.raises(OSError):
        _close(runs_dir, run_id, owe=unwritable)
    assert host_release_mod.settled(runs_dir, run_id) is False

    owed = []
    _close(runs_dir, run_id, owe=owed.append)
    assert host_release_mod.settled(runs_dir, run_id) is True
    assert [row.resource for row in owed] == ["upload:object"]


@pytest.mark.parametrize("operation_continuation", [False, True])
def test_full_teardown_accepts_only_owned_cleanup_with_logged_evidence(tmp_path, operation_continuation):
    closing = {**CLOSER, "attempt": 2 if operation_continuation else 1}
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="full",
        runbook={"resources": [{"status": "ready",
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
    result = _close(runs_dir, run_id, **closing)

    assert result.ok is True
    assert result.cleanup_verified is True
    assert result.left_standing == []


def test_non_full_teardown_rejects_an_agent_claim_that_it_deleted_a_resource(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        mode="direct",
        env_rules="controlled-write",
        runbook={"resources": [{"status": "ready",
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )

    result = _close(runs_dir, run_id)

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
        runbook={"resources": [{"status": "ready", **owned, "ownership_marker": "run-marker"}]},
        cleanup={"resources": [
            {**owned, "ownership_verified": True, "outcome": "failed", "detail": "the delete call returned 500",
             "evidence_seqs": [1]},
            {**owned, "ownership_verified": True, "outcome": "cleaned", "detail": "absent after delete",
             "evidence_seqs": [1]},
        ]},
    )
    write_closer_evidence(runs_dir, run_id)

    result = _close(runs_dir, run_id)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert result.left_standing == ["dependency:server"]
    assert any("is not a cleanup record" in row.detail for row in result.cleanup), result.cleanup


def test_a_cleanup_record_naming_its_attempt_as_text_is_not_taken_for_this_attempts(tmp_path):
    """The attempt a cleanup record names is what ties it to the session that did the work. Spelled as text
    it is a record of no attempt: read loosely, "1" would be taken for this attempt's own and a stale or
    hand-written record would release the connection as though this session had verified it."""
    runs_dir, run_id = _run(
        tmp_path, mode="direct", env_rules="controlled-write",
        runbook={"resources": [{"status": "ready",
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "ownership_marker": "gjjh-tester",
        }]},
        cleanup={"attempt": str(CLOSER["attempt"]), "resources": [{
            "resource": "fixture:tenant", "resource_id": "t-42", "kind": "object",
            "created_this_run": True, "outcome": "left-standing", "detail": "policy",
        }]},
    )

    result = _close(runs_dir, run_id)

    assert (result.ok, result.cleanup_verified) == (False, False)
    assert any("is not a cleanup record" in row.detail for row in result.cleanup), result.cleanup


def _closing_context(runs_dir, run_id, env_rules, root, attempt=CLOSER["attempt"], session_attempt=0):
    job = WorkflowJob(job_id=CLOSER["job_id"], attempt=attempt, session_attempt=session_attempt, phase="9",
                      env_rules=env_rules)
    return SimpleNamespace(
        layout=SimpleNamespace(runs_dir=runs_dir, project_root=str(root)), run_id=run_id, job_id=job.job_id, job=job,
        redactor=ProjectRedactor((), ()),
    )


def _close_payload(run_id, *resources):
    return ClosePayload.model_validate({
        "cleanup": {"resources": list(resources)},
        "skill_growth": {"version": 1, "run_id": run_id, "proposals": []},
    })


@pytest.mark.parametrize(("env_rules", "asked", "outcomes"), [
    ("full", ["server"], {"server": "cleaned", "tenant": "not-created"}),
    ("controlled-write", [], {"server": "left-standing", "tenant": "not-created"}),
])
def test_the_closer_is_asked_only_what_it_may_remove_and_the_host_records_the_rest(
        tmp_path, env_rules, asked, outcomes):
    """The closer is not asked for facts the host holds, because a differing copy would refuse a correct close."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules=env_rules, runbook={"resources": [
        {"resource": "server", "kind": "dependency", "status": "ready", "resource_id": "server-1",
         "created_this_run": True, "ownership_marker": "run-marker"},
        {"resource": "tenant", "kind": "object", "status": "ready", "resource_id": "t-42"},
    ]})
    write_closer_evidence(runs_dir, run_id)
    context = _closing_context(runs_dir, run_id, env_rules, tmp_path)
    projection = _Projection(runs_dir=runs_dir, run_id=run_id, project_root=str(tmp_path), reports_dir="",
                             boundary=(), target_spec=None)

    assert [row.resource for row in project_close(projection, context.job).context.resources] == asked

    payload = _close_payload(run_id, *(
        {"resource": name, "outcome": "cleaned", "ownership_verified": True, "evidence_seqs": [1]} for name in asked
    ))
    teardown_mod.store_close_result(context, teardown_mod.validate_close_result(context, payload))

    stored = json.loads(Path(run_folder.cleanup_file(runs_dir, run_id)).read_text(encoding="utf-8"))
    assert {row["resource"]: row["outcome"] for row in stored["resources"]} == outcomes
    assert _close(runs_dir, run_id).ok is True


def test_a_created_resource_the_closer_did_not_answer_for_is_refused(tmp_path):
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": [
        {"resource": "server", "kind": "dependency", "status": "ready", "resource_id": "server-1",
         "created_this_run": True, "ownership_marker": "run-marker"},
    ]})

    with pytest.raises(ValueError, match="server: run-created resource has no cleanup outcome"):
        teardown_mod.validate_close_result(
            _closing_context(runs_dir, run_id, "full", tmp_path), _close_payload(run_id))


def test_an_accepted_close_stores_neither_artifact_with_a_credential_the_closer_saw(tmp_path):
    """The closer may observe credentials while proving cleanup; neither stored artifact may hold one raw."""
    configured_secret = "operator-configured-secret"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz1234567890"
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": []})
    skill = tmp_path / ".claude" / "commands" / "idor.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("Compare two accounts\n", encoding="utf-8")
    Path(run_folder.run_dir(runs_dir, run_id), "check_results.json").write_text(json.dumps(
        [{"target": "https://qa.example.test", "item": "AUTHZ", "check_id": "AUTHZ", "status": "vuln"}],
    ), encoding="utf-8")
    context = _closing_context(runs_dir, run_id, "full", tmp_path)
    context.redactor = ProjectRedactor(((configured_secret, "credentials.cleanup"),), ())
    payload = ClosePayload.model_validate({
        "cleanup": {"resources": [{"resource": "server", "outcome": "failed", "detail": configured_secret}]},
        "skill_growth": {"version": 1, "run_id": run_id, "proposals": [
            {"path": ".claude/commands/idor.md", "check_id": "AUTHZ", "content": f"Send {jwt}"}]},
    })

    teardown_mod.store_close_result(context, teardown_mod.validate_close_result(context, payload))

    stored = "\n".join(
        Path(run_folder.run_dir(runs_dir, run_id), "artifacts", name).read_text(encoding="utf-8")
        for name in ("cleanup.json", "skill-growth.json"))
    assert "Send " in stored
    assert configured_secret not in stored
    assert jwt not in stored


def test_a_proposed_body_is_read_from_the_closers_draft_and_nowhere_else(tmp_path):
    """A check can be longer than one model answer, so its body travels as a file the session wrote."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": []})
    path = ".claude/commands/checks/idor.md"
    skill = tmp_path / path
    skill.parent.mkdir(parents=True)
    skill.write_text("Compare two accounts\n", encoding="utf-8")
    Path(runs_dir, run_id, "check_results.json").write_text(json.dumps(
        [{"target": "https://qa.example.test", "item": "AUTHZ", "check_id": "AUTHZ", "status": "vuln"}],
    ), encoding="utf-8")
    job = {"runs_dir": runs_dir, "project_root": str(tmp_path), "run_id": run_id, "job_id": "phase-9-skill-growth",
           "path": path}

    with pytest.raises(ValueError, match="no readable draft"):
        skill_updates_mod.drafted_body(**job)
    draft = Path(skill_updates_mod.open_draft(**job))
    assert draft.read_text(encoding="utf-8") == "Compare two accounts\n"
    assert ".claude" not in draft.relative_to(tmp_path).parts, "the client refuses edits below a .claude directory"
    with pytest.raises(ValueError, match="is unchanged"):
        skill_updates_mod.drafted_body(**job)
    draft.unlink()
    draft.symlink_to(skill)
    with pytest.raises(ValueError, match="symlink"):
        skill_updates_mod.drafted_body(**job)

    draft.unlink()
    body = "Compare three accounts\n" * 8000
    draft.write_text(body, encoding="utf-8")
    assert skill_updates_mod.drafted_body(**job) == body
    # A close that failed stored its proposal; its next attempt may return the same draft.
    Path(run_folder.skill_growth_file(runs_dir, run_id)).write_text(json.dumps(
        {"version": 1, "run_id": run_id, "proposals": [{"path": path, "content": body, "check_id": "AUTHZ"}]},
    ), encoding="utf-8")
    assert skill_updates_mod.drafted_body(**job) == body


def _created(resource, kind, resource_id, **fields):
    return {"resource": resource, "kind": kind, "status": "ready", "resource_id": resource_id,
            "created_this_run": True, "ownership_marker": "run-marker", **fields}


def _close_attempt(tmp_path, runs_dir, run_id, attempt, outcomes):
    """Run one closing attempt that answers `outcomes`, and return the resources it was asked about."""
    seq = 10 * attempt
    write_closer_evidence(runs_dir, run_id, attempt=attempt, seq=seq)
    context = _closing_context(runs_dir, run_id, "full", tmp_path, attempt)
    projection = _Projection(runs_dir=runs_dir, run_id=run_id, project_root=str(tmp_path), reports_dir="",
                             boundary=(), target_spec=None)
    asked = [row.resource for row in project_close(projection, context.job).context.resources]
    payload = _close_payload(run_id, *(
        {"resource": name, "outcome": outcome, "ownership_verified": True, "evidence_seqs": [seq]}
        for name, outcome in outcomes.items()))
    teardown_mod.store_close_result(context, teardown_mod.validate_close_result(context, payload))
    return asked


def test_a_repeated_close_is_not_asked_about_what_the_first_one_removed(tmp_path):
    """A second attempt cannot sign in as an account the first one removed, so it is not asked to prove that."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": [
        _created("customer@test", "account", "c-1"), _created("upload", "object", "u-1")]})

    def close(attempt, outcomes):
        return _close_attempt(tmp_path, runs_dir, run_id, attempt, outcomes)

    assert close(1, {"customer@test": "cleaned", "upload": "failed"}) == ["customer@test", "upload"]
    assert close(2, {"upload": "failed"}) == ["upload"]
    assert close(3, {"upload": "cleaned"}) == ["upload"]
    assert teardown_mod.removed_accounts(runs_dir, run_id, job_id=CLOSER["job_id"]) == ("customer@test",)
    record = _close(runs_dir, run_id, attempt=3)
    assert (record.ok, record.left_standing) == (True, [])
    assert not any(row.owes_operator for row in record.cleanup)


@pytest.mark.parametrize("fault", ["no-draft", "unproved-check"])
def test_a_cleanup_that_holds_outlives_the_refusal_of_the_proposal_beside_it(tmp_path, fault):
    """The removal happened; only the proposal goes back, and no later attempt is asked to prove it again."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": [
        _created("customer@test", "account", "c-1")]})
    write_closer_evidence(runs_dir, run_id, attempt=1, seq=10)
    skill = tmp_path / ".claude" / "commands" / "idor.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("Compare two accounts\n", encoding="utf-8")
    context = _closing_context(runs_dir, run_id, "full", tmp_path)
    payload = ClosePayload.model_validate({
        "cleanup": {"resources": [
            {"resource": "customer@test", "outcome": "cleaned", "ownership_verified": True, "evidence_seqs": [10]}]},
        "skill_growth": {"version": 1, "run_id": run_id, "proposals": [
            {"path": ".claude/commands/idor.md", "check_id": "AUTHZ", "content": "Compare three accounts"}]},
    })

    with pytest.raises(ValueError, match="no readable draft" if fault == "no-draft" else "not tied to a vulnerable"):
        teardown_mod.validate_close_result(
            context, payload, draft_fault="no readable draft of idor.md" if fault == "no-draft" else "")

    assert set(teardown_mod.removed_before(runs_dir, run_id, job_id=CLOSER["job_id"], attempt=2)) == {"customer@test"}
    assert teardown_mod.removed_accounts(runs_dir, run_id, job_id=CLOSER["job_id"]) == ("customer@test",)
    assert not Path(run_folder.skill_growth_file(runs_dir, run_id)).exists()


def test_a_re_test_closes_without_the_skill_change_its_closer_proposed(tmp_path):
    """Neither the proposal nor a fault in its draft costs the close another turn, and no audit is owed."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": []})
    write_sealed_launch(runs_dir, run_id, prepared={"run_type": "retest"})
    context = _closing_context(runs_dir, run_id, "full", tmp_path)
    payload = ClosePayload.model_validate({"cleanup": {"resources": []}, "skill_growth": {
        "version": 1, "run_id": run_id,
        "proposals": [{"path": ".claude/commands/idor.md", "check_id": "AUTHZ", "content": "Compare three"}]}})

    prepared = teardown_mod.validate_close_result(context, payload, draft_fault="no readable draft of idor.md")

    assert prepared.skill_growth.proposals == []


@pytest.mark.parametrize(("session_attempt", "accepted"), [(1, True), (2, False)])
def test_a_continued_close_proves_a_removal_by_what_its_session_did_in_an_earlier_attempt(
        tmp_path, session_attempt, accepted):
    """The session is told not to repeat its work, so its first attempt's evidence is all it has. A session
    opened by the second attempt did none of it, and may not claim it."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": [
        _created("upload", "object", "u-1"), _created("server", "dependency", "s-1")]})
    write_closer_evidence(runs_dir, run_id, attempt=1, seq=10)
    context = _closing_context(runs_dir, run_id, "full", tmp_path, 2, session_attempt)
    row = {"outcome": "cleaned", "ownership_verified": True, "evidence_seqs": [10]}
    payload = _close_payload(run_id, {"resource": "upload", **row}, {"resource": "server", **row})
    if not accepted:
        with pytest.raises(ValueError, match="not from this Phase 9 job attempt"):
            teardown_mod.validate_close_result(context, payload)
        return
    teardown_mod.store_close_result(context, teardown_mod.validate_close_result(context, payload))

    removed = teardown_mod.removed_before(runs_dir, run_id, job_id=CLOSER["job_id"], attempt=3)
    assert set(removed) == {"upload", "server"}, "a later session is still not asked about them"


def test_a_removal_does_not_count_for_another_resource_under_its_key(tmp_path):
    """Counted as removed, it would stay on the target with nobody told."""
    runs_dir, run_id = _run(tmp_path, mode="direct", env_rules="full", runbook={"resources": [
        _created("upload", "object", "u-1"), _created("server", "dependency", "s-1")]})
    _close_attempt(tmp_path, runs_dir, run_id, 1, {"upload": "cleaned", "server": "failed"})
    kernel_mod.jdump(run_folder.runbook_file(runs_dir, run_id), {"resources": [_created("upload", "object", "u-2")]})

    assert _close_attempt(tmp_path, runs_dir, run_id, 2, {"upload": "cleaned"}) == ["upload"]
