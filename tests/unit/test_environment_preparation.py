"""How a finished environment preparation is judged when the targets live outside the engine checkout."""

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.workflow_models import WorkflowJob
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
    decision = agent_result_mod.HeldAgentDecision(
        run_id=RUN_ID, job_id=JOB_ID, attempt=claim.attempt, claim_token=claim.claim_token,
        agent_contract="environment-preparation", agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(required_outputs=tuple(claim.required_outputs)))

    def submit(resources, **runbook):
        return agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result={
            "run_id": RUN_ID, "job_id": JOB_ID, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"runbook": {"resources": resources, **runbook}}})

    def declare(*names):
        path = Path(run_folder.resolved_target_file(layout.runs_dir, RUN_ID))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"depends_on": [{"target": name} for name in names]}), encoding="utf-8")

    submit.cleanup = cleanup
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
    database = {"resource": "database", "kind": "dependency", "status": "ready"}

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
