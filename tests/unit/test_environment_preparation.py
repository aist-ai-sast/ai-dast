"""How a finished environment preparation is judged when the targets live outside the engine checkout."""

import json
import threading
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.workflow_models import WorkflowJob, WorkflowOperation
from dastlib.run import liveness
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import agent_result as agent_result_mod
from dastlib.workflow.store import WorkflowStore

from tests.conftest import check_handout, instance_layout, write_sealed_launch

RUN_ID = "2026-12-23_qa_deep_environment"
JOB_ID = "phase-3-environment-preparation"


def _created(name, cleanup, **changes):
    return {"resource": name, "resource_id": f"id-{name}", "kind": "object", "status": "ready",
            "created_this_run": True,
            "ownership_marker": RUN_ID, "cleanup_runbook": cleanup, **changes}


@pytest.fixture
def preparation(tmp_path):
    """A held preparation job of an instance whose engine is a separate directory."""
    engine = tmp_path / "engine"
    engine.mkdir()
    targets = tmp_path / "dast" / "targets"
    cleanup = targets / "qa-target" / "fixtures.md"
    cleanup.parent.mkdir(parents=True)
    cleanup.write_text("# Reviewed cleanup\n", encoding="utf-8")
    layout = instance_layout(tmp_path, target_specs_dir=targets, project_root=engine)
    Path(layout.runs_dir, RUN_ID).mkdir(parents=True)
    write_sealed_launch(layout.runs_dir, RUN_ID, target="qa-target", prepared={"env_rules": "full"})
    store = WorkflowStore(layout.runs_dir, layout=layout, project_root=layout.project_root,
                          redactor=ProjectRedactor((), ()))
    store.add_job(RUN_ID, WorkflowJob(
        job_id=JOB_ID, agent_contract="environment-preparation", agent_execution_version=1, purpose="prepare",
        phase="3", env_rules="full", required_outputs=["artifacts/runbook.json"]))
    claim = store.claim(RUN_ID, "runner", job_id=JOB_ID)
    packet = check_handout(layout.runs_dir, RUN_ID, claim, objective="prepare fixtures")
    declared = []

    def submit(resources, **runbook):
        handed = packet.model_copy(update={"prepared_context": {"unmet_dependencies": declared}})
        decision = agent_result_mod.HeldAgentDecision(
            run_id=RUN_ID, job_id=JOB_ID, attempt=claim.attempt, claim_token=claim.claim_token,
            agent_contract="environment-preparation", agent_input=handed.model_dump_json(),
            work_order=WorkflowJob(required_outputs=tuple(claim.required_outputs)))
        return agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result={
            "run_id": RUN_ID, "job_id": JOB_ID, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"runbook": {"resources": resources, **runbook}}})

    def declare(*names):
        path = Path(run_folder.resolved_target_file(layout.runs_dir, RUN_ID))
        path.parent.mkdir(parents=True, exist_ok=True)
        declared[:] = [{"target": name} for name in names]
        path.write_text(json.dumps({"depends_on": declared}), encoding="utf-8")

    submit.cleanup = cleanup
    submit.store = store
    submit.declare = declare
    submit.stored = lambda: json.loads(
        Path(run_folder.runbook_file(layout.runs_dir, RUN_ID)).read_text(encoding="utf-8"))["resources"]
    return submit


@pytest.mark.parametrize("spelling", ["dast/targets/qa-target/fixtures.md", "{absolute}"])
def test_an_instance_cleanup_document_is_accepted_however_it_is_spelled(preparation, spelling):
    absolute = str(preparation.cleanup.resolve())

    assert preparation([_created("site", spelling.format(absolute=absolute))]) == "completed"
    # The closer reads it from the engine directory, where the relative spelling opens nothing.
    assert preparation.stored()[0]["cleanup_runbook"] == absolute


def test_a_refusal_names_every_problem_the_correction_has_to_answer(preparation):
    cleanup = str(preparation.cleanup)

    with pytest.raises(agent_result_mod.AgentResultInvalid) as refused:
        preparation([_created("a", cleanup, resource_id=""), _created("b", "fixtures.md: delete it"),
                     _created("c", cleanup, ownership_marker=""), _created("d", "../outside.md")])

    for expected in ("'a': resource_id", "'b': cleanup_runbook", "'c': ownership_marker", "'d': cleanup_runbook"):
        assert expected in str(refused.value)


def test_a_resource_found_absent_needs_a_reason_and_no_id(preparation):
    """It grants the closer nothing, so a missing id must not cost the whole preparation."""
    absent = {"resource": "order of client-a", "kind": "object", "status": "unavailable"}

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="'order of client-a': detail"):
        preparation([absent])
    assert preparation([{**absent, "detail": "client-a has placed no order"},
                        _created("client", str(preparation.cleanup))]) == "completed"


def test_every_declared_dependency_is_answered_for_under_its_declared_name(preparation):
    """Under any other name the next job reads the dependency as never prepared."""
    preparation.declare("database", "queue")
    database = {"resource": "database", "kind": "dependency", "status": "ready", "alive_command": "probe"}

    with pytest.raises(agent_result_mod.AgentResultInvalid) as refused:
        preparation([database, {**database, "resource": "dep-queue"}])
    assert "dependency 'queue'" in str(refused.value)
    assert "dependency 'database'" not in str(refused.value)

    assert preparation([database, {**database, "resource": "queue", "status": "unavailable",
                                   "detail": "the image did not start"}]) == "completed"


def test_a_target_that_needs_nothing_prepared_completes_by_saying_so(preparation):
    with pytest.raises(agent_result_mod.AgentResultInvalid, match="`notes`"):
        preparation([])
    assert preparation([], notes=["the setup document asks for no fixture; the stand answers"]) == "completed"


def _backend(**changes):
    return {"resource": "backend", "kind": "dependency", "status": "ready", "alive_command": "probe", **changes}


def test_a_required_dependency_states_how_the_host_can_tell_that_it_serves(preparation):
    preparation.declare("backend")

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="'backend': alive_command"):
        preparation([_backend(alive_command="")])


def test_a_dependency_reported_ready_has_to_serve_when_the_host_asks(preparation, monkeypatch):
    preparation.declare("backend")
    monkeypatch.setattr(liveness, "serves", lambda *_args, **_options: False)

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="backend"):
        preparation([_backend()])
    assert preparation([_backend(status="unavailable", detail="the image did not start")]) == "completed"


def test_the_queue_stays_usable_while_the_host_asks_a_dependency(preparation, monkeypatch):
    """The command may take as long as the operator lets one operation take, and nobody else waits for it."""
    wrote = []

    def ask(*_args, **_options):
        other = threading.Thread(daemon=True, target=lambda: wrote.append(
            preparation.store.record_event(RUN_ID, WorkflowOperation.RUN_CONDITION, "written meanwhile")))
        other.start()
        other.join(timeout=10)
        return bool(wrote)

    preparation.declare("backend")
    monkeypatch.setattr(liveness, "serves", ask)

    assert preparation([_backend()]) == "completed"
