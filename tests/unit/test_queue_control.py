"""Operator commands exercise the same store used by dispatch and publication."""

import contextlib
import json
import multiprocessing
import os
import signal
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.queue_control_models import QueueAction
from dastlib.domain.queue_review_models import QuestionRuling
from dastlib.domain.run_phases import PHASES
from dastlib.domain.workflow_models import ExecutionFailure, FailureCause, ScopePublication, WorkflowJob
from dastlib.integration_contract import DastRunState
from dastlib.observability import token_usage
from dastlib.run import check_backlog, session_processes, session_registry
from dastlib.scenarios.registry import SCENARIOS
from dastlib.secret_scrub import ProjectRedactor
from dastlib.store.db_schema import apply_schema
from dastlib.store.history_store import HistoryDatabase, insert_integration_run
from dastlib.workflow import agent_check_admission
from dastlib.workflow.store import HostRefusal, JobConflict, JobInvalid, WorkflowStore

from tests.conftest import (
    TEST_SKILL_PROJECT,
    instance_layout,
    register_plan_rows,
    write_check_plan,
    write_sealed_launch,
)
from tests.helpers.waiting import wait_until


@pytest.fixture
def queue(tmp_path, request):
    phase = getattr(request, "param", "6")
    runs = tmp_path / "runs"
    folder = runs / "queue-run"
    (folder / "work").mkdir(parents=True)
    # The immutable spec every dispatched run has: the host resolves this run's read boundary from it
    # before launching a delegated experiment, and refuses to launch when it cannot.
    (folder / "work" / "target-spec.json").write_text(json.dumps({
        "name": "fixture", "scenario_type": "blackbox", "component_type": "web-application",
    }))
    (folder / "run-state.json").write_text(json.dumps({"phase": phase}))
    (folder / "plan").mkdir()
    write_check_plan(folder)
    store = WorkflowStore(str(runs), redactor=ProjectRedactor((), ()))
    store.ensure_ledger(folder.name)
    store.add_job(
        folder.name,
        WorkflowJob(
            job_id="research",
            agent_contract="research",
            agent_execution_version=1,
            objective="Observe the fixture",
            phase=phase,
        ),
    )
    return store, folder.name


def _deadline(store, *, seconds=600):
    """A deadline inside the operator's ceiling on one experiment, measured from the run's clock."""
    return (datetime.fromisoformat(store.now()) + timedelta(seconds=seconds)).isoformat()


def command(store, run_id, action, *, item_id="", request_id="", **fields):
    return {
        "action": action,
        "item_id": item_id,
        "request_id": request_id or f"{action}-{store.ledger(run_id).revision}",
        "expected_revision": store.ledger(run_id).revision,
        "reason": "operator investigation",
        **fields,
    }


#: The one asset the fixtures arm, so a job scoping it is inside the engagement.
ASSET = "https://asset.example"


def arm(store, run_id, *, max_per_run):
    """Give the run the armed surface and the check ceiling an agent-authored lead is judged against."""
    snapshot = Path(store.runs_dir) / run_id / "snapshot"
    snapshot.mkdir(exist_ok=True)
    (snapshot / "target-spec.armed.json").write_text(json.dumps({
        "checks": {"max_per_run": max_per_run},
        "assets": [{"id": "asset"}],
        "environments": {"default_tier": "test", "test": {"rules": "full", "addresses": {"asset": ASSET}}},
    }))
    (snapshot / "resolved-target.json").write_text(json.dumps({"target_host": ASSET}))


def test_batch_child_admission_cannot_bypass_budget_or_lose_overflow(queue):
    from dastlib.workflow.engine_jobs import check_job
    from dastlib.workflow.errors import JobBudgetExceeded

    store, run_id = queue
    arm(store, run_id, max_per_run=1)
    children = [check_job(job_id=f"lead-{number}", objective="Investigate a distinct mechanism", skill="idor",
                          scope=[ASSET], inputs=["shared-account"], origin="agent", phase="6")
                for number in range(2)]
    prepared = [store.prepare_proposal(run_id, child) for child in children]
    store.add_scope_relations_and_jobs(run_id, ScopePublication(jobs=tuple(prepared)))
    store.add_scope_relations_and_jobs(run_id, ScopePublication(jobs=tuple(prepared)))
    ledger = store.ledger(run_id)
    assert [job.job_id for job in ledger.jobs if job.purpose == "check"] == []
    assert [row.proposal.job_id for row in ledger.waiting_questions] == ["lead-0", "lead-1"]

    assert store.admit_waiting_questions(run_id) == ("lead-0",)

    ledger = store.ledger(run_id)
    assert [job.job_id for job in ledger.jobs if job.purpose == "check"] == ["lead-0"]
    assert [row.proposal.job_id for row in ledger.waiting_questions] == ["lead-1"]
    with pytest.raises(JobBudgetExceeded):
        store.add_job(run_id, children[1])


def test_registered_wait_retains_stand_and_resumes_once_with_real_process_error(queue, tmp_path):
    import sys
    from types import SimpleNamespace

    from dastlib import run_folder
    from dastlib.run import runner_operation
    from dastlib.workflow import operations

    store, run_id = queue
    store.add_job(run_id, WorkflowJob(job_id="competing", agent_contract="research", agent_execution_version=1,
                                    objective="Another live experiment", phase="6"))
    held = store.claim(run_id, "worker", job_id="research")
    packet = Path(run_folder.agent_input_file(store.runs_dir, run_id, held.job_id, held.attempt))
    packet.parent.mkdir(parents=True, exist_ok=True)
    packet.write_text(json.dumps({"scenario": {"type": "blackbox"}}))
    request = {"argv": [sys.executable, "-c", "print('experiment failed at its own assertion'); raise SystemExit(7)"],
               "deadline": _deadline(store), "description": "Measure one owned experiment"}
    waiting = store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request=request)
    assert store.wait_for_operation(run_id, held.job_id, held.claim_token,
                                    attempt=held.attempt, request=request).operation_id == waiting.operation_id
    with pytest.raises(JobConflict, match="environment"):
        store.claim(run_id, "other", job_id="competing")
    with pytest.raises(JobConflict, match="operation"):
        store.complete(run_id, held.job_id, held.claim_token, {"outcome": "completed"})
    decision = operations.next_action(store, run_id)
    assert decision.kind == "RUN_OPERATION" and decision.job_id == held.job_id
    assert operations.next_action(store, run_id) is None
    runner_operation.execute(
        store, run_id, held.job_id, held.claim_token, attempt=held.attempt,
        layout=instance_layout(tmp_path, runs_dir=store.runs_dir),
        sandbox_builder=lambda argv, _boundary, **_kwargs: SimpleNamespace(command=tuple(argv)),
    )
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id)
    assert row.status == "pending" and row.operations[-1].state == "failed"
    assert row.failed_attempts == 0, "a command that ran and failed is an answer, not a lost handout"
    assert row.operations[-1].exit_code == 7 and row.operations[-1].evidence_seq == 1
    trail = Path(run_folder.activity_log_file(store.runs_dir, run_id)).read_text(encoding="utf-8")
    assert json.loads(trail)["failed"] is True
    assert (
        "experiment failed at its own assertion" in Path(store.runs_dir, run_id, "evidence/auto/0001.txt").read_text()
    )
    with pytest.raises(JobConflict, match="environment"):
        store.claim(run_id, "other", job_id="competing")
    resumed = store.claim(run_id, "worker", job_id=held.job_id)
    assert resumed.attempt == 2 and resumed.session_attempt == held.session_attempt
    with pytest.raises(JobConflict):
        store.finish_operation(run_id, held.job_id, held.claim_token, operation_id=waiting.operation_id,
                               exit_code=0, evidence_seq=2, detail="late notification", executed=True)
    assert next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id).attempt == 2
    # That attempt read the command's result, so its own end leaves the environment free for other work.
    store.fail(run_id, held.job_id, resumed.claim_token, {"outcome": "failed", "detail": "session lost"})
    assert store.requeue(run_id, held.job_id).status == "pending"
    assert store.claim(run_id, "other", job_id="competing").status == "running"


def test_a_closing_job_does_not_wait_for_research_that_was_due_to_resume(queue):
    from dastlib.workflow import operations

    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    waiting = store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
        "argv": ["true"], "deadline": _deadline(store), "description": "Measure one owned experiment"})
    operations.next_action(store, run_id)
    store.finish_operation(run_id, held.job_id, held.claim_token, operation_id=waiting.operation_id,
                           exit_code=0, evidence_seq=1, detail="", executed=True)
    store.add_job(run_id, WorkflowJob(job_id="closing", agent_contract="close", agent_execution_version=1,
                                      objective="Release what the run created", phase="6"))

    assert store.claim(run_id, "closer", job_id="closing").status == "running"


def _recipe_waiting(store, run_id, monkeypatch):
    from dastlib.run import runner_preparation

    class Prepared:
        def __init__(self, *_args, **_kwargs):
            """The recipe's own preparation has its own cases; what the ledger does with it is judged here."""

        def prepare(self, _request):
            return None

    held = store.claim(run_id, "worker", job_id="research")
    with monkeypatch.context() as patched:
        patched.setattr(runner_preparation, "RunPreparation", Prepared)
        store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
            "key": "fixture", "purpose": "provision", "description": "Prepare the fixture",
            "profile": "application", "argv": ["true"]})
    return held


def test_a_recipe_whose_executor_keeps_dying_is_not_taken_up_without_end(queue, monkeypatch):
    from dastlib.workflow import operations

    store, run_id = queue
    held = _recipe_waiting(store, run_id, monkeypatch)
    taken_up = 0
    while operations.next_action(store, run_id) is not None:
        taken_up += 1
        assert taken_up <= held.retry.max_attempts, "the recipe was taken up past the job's bound"
        store.recover_operations(run_id)

    row = next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id)
    assert (taken_up, row.status, row.operations[-1].state) == (held.retry.max_attempts, "failed", "uncertain")


@pytest.mark.parametrize("started_at", [0, 1700000000.0])
def test_a_recipe_the_host_never_started_is_told_from_one_that_ran(monkeypatch, started_at):
    from types import SimpleNamespace

    from dastlib.preparation.models import PreparationReceipt
    from dastlib.run.runner_preparation import RunPreparation

    receipt = PreparationReceipt(key="fixture", digest="d", purpose="provision", description="Prepare the fixture",
                                 profile="application", image_id="", state="uncertain", container="c",
                                 started_at=started_at)
    preparation = RunPreparation.__new__(RunPreparation)
    preparation.namespace = "run:job"
    preparation.executor = SimpleNamespace(interrupt=lambda *_a, **_k: receipt, redactor=str)
    monkeypatch.setattr(RunPreparation, "_authority", lambda *_a: (_ for _ in ()).throw(OSError("docker is down")))
    monkeypatch.setattr(RunPreparation, "guard", lambda *_a, **_k: None)
    monkeypatch.setattr(RunPreparation, "_publish", lambda *_a: [])

    result = preparation.execute(SimpleNamespace(operation_id="op", request=SimpleNamespace(credential_refs=())))

    assert (result.executed, result.detail) == (bool(started_at), "docker is down")


def test_a_command_the_host_cannot_run_is_not_handed_back_without_end(queue, tmp_path):
    from dastlib import run_folder
    from dastlib.run import runner_operation
    from dastlib.workflow import operations

    store, run_id = queue
    layout = instance_layout(tmp_path, runs_dir=store.runs_dir)

    def unavailable(*_args, **_kwargs):
        raise OSError("no sandbox on this host")

    handouts = 0
    while (row := next(job for job in store.ledger(run_id).jobs if job.job_id == "research")).status == "pending":
        handouts += 1
        assert handouts <= row.retry.max_attempts, "the job was handed out past its bound"
        held = store.claim(run_id, "worker", job_id="research")
        packet = Path(run_folder.agent_input_file(store.runs_dir, run_id, held.job_id, held.attempt))
        packet.parent.mkdir(parents=True, exist_ok=True)
        packet.write_text(json.dumps({"scenario": {"type": "blackbox"}}))
        store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
            "argv": ["true"], "deadline": _deadline(store), "description": "Measure one owned experiment"})
        assert operations.next_action(store, run_id).kind == "RUN_OPERATION"
        runner_operation.execute(store, run_id, held.job_id, held.claim_token, attempt=held.attempt, layout=layout,
                                 sandbox_builder=unavailable)

    assert (handouts, row.status, row.handed_out_again) == (row.retry.max_attempts, "failed", False)


def test_a_queued_experiment_waits_for_the_drivers_place_and_is_never_taken_for_a_lost_one(queue):
    from dastlib.workflow import operations

    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
        "argv": ["true"], "deadline": _deadline(store), "description": "Measure one owned experiment"})

    assert operations.next_action(store, run_id, slot_free=False) is None
    store.recover_operations(run_id)
    assert operations.next_action(store, run_id).job_id == held.job_id


def test_an_uncertain_experiment_is_recorded_and_its_job_is_handed_out_again(queue):
    from dastlib.workflow import operations

    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt,
                             request={"argv": ["sleep", "720"], "deadline": _deadline(store),
                                      "description": "Observe expiration without a model waiter"})
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"
    assert store.start_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt)
    store.recover_operations(run_id)
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id)
    # The host could not establish what the experiment did, so that is what the record says — and the
    # job goes back out, because an autonomous run has nobody to confirm an environment for it.
    assert row.operations[-1].state == "uncertain"
    assert store.claim(run_id, "worker", job_id=held.job_id).status == "running"


def _supervise(runs_dir, workspace, run_id, job_id, claim_token, attempt):
    """Execute a job's registered command as the runner does, in a process of its own."""
    from dastlib.run import runner_operation, session_sandbox

    def launched_as(argv, _boundary, *, session_id, **_kwargs):
        # The name the executor gives it, on the command line as the launcher carries it, on a host without one.
        return session_sandbox.SessionSandbox((*argv, session_sandbox.name_argument(session_id)))

    runner_operation.execute(WorkflowStore(runs_dir, redactor=ProjectRedactor((), ())), run_id, job_id, claim_token,
                             attempt=attempt, layout=instance_layout(workspace, runs_dir=runs_dir),
                             sandbox_builder=launched_as)


def _operation_whose_executor_died(store, run_id, tmp_path):
    """A job whose command still runs after the process supervising it was killed; the job and the command's pid."""
    from dastlib.workflow import operations

    held = store.claim(run_id, "worker", job_id="research")
    store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
        "argv": [sys.executable, "-c", "import time; time.sleep(60)"], "deadline": _deadline(store),
        "description": "Measure one owned experiment"})
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"

    executor = multiprocessing.get_context("spawn").Process(
        target=_supervise, args=(store.runs_dir, tmp_path, run_id, held.job_id, held.claim_token, held.attempt))
    executor.start()
    try:
        live = wait_until(
            lambda: session_processes.live_sessions_for_run(store.runs_dir, run_id), "the command started")
    finally:
        executor.kill()
        executor.join()
    return held, live[0].process_id


def test_a_command_whose_executor_died_does_not_run_beside_the_attempt_that_replaces_it(queue, tmp_path):
    store, run_id = queue
    held, command = _operation_whose_executor_died(store, run_id, tmp_path)
    try:
        store.recover_operations(run_id)

        assert session_processes.live_sessions_for_run(store.runs_dir, run_id) == ()
        assert store.claim(run_id, "worker", job_id=held.job_id).status == "running"
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(command, signal.SIGKILL)


def test_a_command_the_host_cannot_end_keeps_its_job_held_and_says_why(queue, tmp_path, monkeypatch):
    """Handing the job out would run the experiment twice at once, and the operator has a process to look at."""
    store, run_id = queue
    held, command = _operation_whose_executor_died(store, run_id, tmp_path)
    try:
        with monkeypatch.context() as stuck:
            stuck.setattr(session_processes.os, "killpg", lambda *_sent: None)
            with pytest.raises(HostRefusal, match="did not exit"):
                store.recover_operations(run_id)
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == held.job_id)
        assert (job.status, job.claim_token) == ("waiting", held.claim_token)
    finally:
        os.kill(command, signal.SIGKILL)


def test_hold_is_immediate_durable_and_multiple_holds_need_individual_release(queue):
    store, run_id = queue
    first = store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")
    second = store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")
    restarted = WorkflowStore(store.runs_dir, redactor=ProjectRedactor((), ()))
    assert restarted.queue_snapshot(run_id).state == "paused"
    with pytest.raises(JobConflict, match="hold"):
        restarted.claim(run_id, "worker", job_id="research")
    assert (
        restarted.claim_eligible(run_id, "worker", candidate_job_ids=["research"], capacity=4)
        is None
    )
    restarted.control_queue(run_id, command(restarted, run_id, "resume", item_id=first.item_id), actor="operator")
    assert restarted.queue_blocked(run_id)
    restarted.control_queue(run_id, command(restarted, run_id, "resume", item_id=second.item_id), actor="operator")
    assert restarted.claim(run_id, "worker", job_id="research").attempt == 1


def test_pause_drains_running_claim_and_does_not_change_its_authority(queue):
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")
    snapshot = store.queue_snapshot(run_id)
    assert snapshot.state == "pausing"
    assert "claim_token" not in json.dumps(snapshot.model_dump(mode="json"))
    with store.held_claim(run_id, held.job_id, held.claim_token, attempt=held.attempt):
        store.complete(run_id, held.job_id, held.claim_token, {"outcome": "completed"})
    assert store.queue_snapshot(run_id).state == "paused"


def test_idempotent_command_does_not_reapply_and_stale_or_different_request_conflicts(queue):
    store, run_id = queue
    request = command(store, run_id, "pause")
    receipt = store.control_queue(run_id, request, actor="operator")
    after = store.ledger(run_id).revision
    assert store.control_queue(run_id, request, actor="operator") == receipt
    assert store.ledger(run_id).revision == after
    with pytest.raises(JobConflict, match="different"):
        store.control_queue(run_id, request | {"reason": "different"}, actor="operator")
    with pytest.raises(JobConflict, match="revision"):
        store.control_queue(run_id, request | {"request_id": "stale"}, actor="operator")


def test_cancel_keeps_tombstone_and_does_not_invent_coverage(queue):
    store, run_id = queue
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="research"), actor="operator")
    snapshot = store.queue_snapshot(run_id)
    assert snapshot.uncovered == 1
    assert snapshot.items[0].status == "cancelled"
    # A tombstone carries no answer: the ledger holds no result for it, and the page says so by
    # the status rather than by an address into the run folder a reader cannot open.
    assert store.ledger(run_id).jobs[0].result_ref == ""
    assert "result_ref" not in snapshot.items[0].model_dump(mode="json")
    with pytest.raises(JobConflict):
        store.claim(run_id, "worker", job_id="research")


def test_a_terminal_run_releases_its_hold_but_accepts_no_new_work(queue):
    """An operator can still clear a pause on a finished run — a hold outliving the run would stop the
    next one that reads it — but the run itself is over and takes no further command."""
    store, run_id = queue
    store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")
    state_file = Path(store.runs_dir) / run_id / "run-state.json"
    state_file.write_text(json.dumps({"phase": "6", "lifecycle": "failed"}))

    hold = store.ledger(run_id).holds[0]
    store.control_queue(run_id, command(store, run_id, "resume", item_id=hold.hold_id), actor="operator")

    assert not store.queue_blocked(run_id)
    assert store.strict_state(run_id).lifecycle == "failed"
    with pytest.raises(JobConflict, match="terminal"):
        store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")


def test_edit_is_allowlisted_and_annotations_do_not_mutate_the_launch(queue):
    store, run_id = queue
    store.control_queue(
        run_id,
        command(store, run_id, "edit", item_id="research", changes={"objective": "Inspect proof"}),
        actor="operator",
    )
    assert store.ledger(run_id).jobs[0].objective == "Inspect proof"
    with pytest.raises(ValueError):
        store.control_queue(
            run_id, command(store, run_id, "edit", item_id="research", changes={"env_rules": "full"}), actor="operator"
        )
    store.control_queue(
        run_id, command(store, run_id, "annotate", comment="Preserve the existing experiment."), actor="operator"
    )
    assert store.queue_snapshot(run_id).context_revision == 1
    assert store.ledger(run_id).annotations[0].actor == "operator"


def test_setup_and_cleanup_cannot_be_cancelled(queue):
    store, run_id = queue
    store.add_job(run_id, WorkflowJob(job_id="cleanup", agent_contract="close", agent_execution_version=1, phase="9"))
    with pytest.raises(JobInvalid, match="cleanup"):
        store.control_queue(run_id, command(store, run_id, "cancel", item_id="cleanup"), actor="operator")


def test_a_running_cancellation_fences_publication_and_leaves_the_rest_of_the_queue_moving(queue):
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    receipt = store.control_queue(
        run_id, command(store, run_id, "cancel", item_id=held.job_id), actor="operator",
    )
    assert receipt.status == "stop-requested"
    assert store.ledger(run_id).jobs[0].status == "running"
    with (pytest.raises(JobConflict, match="disposition"),
          store.held_claim(run_id, held.job_id, held.claim_token, attempt=held.attempt)):
        pytest.fail("a cancellation must fence new publication")
    assert store.acknowledge_stopped(run_id, held.job_id, held.claim_token)
    assert store.ledger(run_id).jobs[0].status == "cancelled"
    assert store.ledger(run_id).jobs[0].attempt_outcome(held.attempt) == "failed", "a stopped handout returned nothing"

    # Cancelling one job is that job's end, not the run's: the rest of the queue keeps moving.
    store.add_job(run_id, WorkflowJob(
        job_id="research-two", agent_contract="check", agent_execution_version=1, phase="6",
    ))
    assert store.claim(run_id, "worker", job_id="research-two").status == "running"


def test_a_lost_execution_is_recorded_on_its_job_and_the_run_keeps_going(queue):
    """Losing contact with a process is one job's problem, not the run's.

    What the host could not establish is written down with that job — including that the process had
    started, so it may have touched the stand — and the work is handed out again. The alternative,
    parking the run until a person confirms the environment, wedges an autonomous run on the one
    event nobody is there to answer.
    """
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.fail(run_id, held.job_id, held.claim_token, {"detail": "lost process"},
               cause=FailureCause(execution=ExecutionFailure(started=True)))
    store.requeue(run_id, held.job_id)

    failed = next(row for row in store.ledger(run_id).jobs if row.job_id == held.job_id)
    recorded = json.loads(Path(store.runs_dir, run_id, failed.error_ref).read_text())
    assert recorded["execution_failure"] and recorded["execution_started"], \
        "what the host could not establish must stay with the job"
    assert store.claim(run_id, "worker", job_id=held.job_id).status == "running"


def test_cancelling_planned_work_settles_its_plan_row_and_never_reads_as_covered(queue):
    """The ledger tombstone is half the answer; the plan is what coverage accounting and the run report
    read. A cancelled row that still says `pending` is a run claiming it did work nobody did."""
    store, run_id = queue
    register_plan_rows(Path(store.runs_dir) / run_id, "AUTH-7", skill="auth")
    plan_path = Path(store.runs_dir) / run_id / "plan" / "check-plan.json"
    store.add_job(run_id, WorkflowJob(
        job_id="floor-AUTH-7", agent_contract="check", agent_execution_version=1, phase="6",
        purpose="check", plan_rows=["AUTH-7"],
    ))

    store.control_queue(
        run_id, command(store, run_id, "cancel", item_id="floor-AUTH-7"), actor="operator",
    )

    row = json.loads(plan_path.read_text())["floor"][0]
    assert row["status"] == "operator-cancelled", "the plan still offers work the operator withdrew"
    assert row["rationale"], "the row must carry why it was withdrawn, not just that it was"


def test_an_answer_that_cannot_be_written_ends_its_job_and_leaves_the_run_running(queue):
    """A local write that keeps failing is one job's end, not a run that waits for a repair.

    The accepted answer stays on record — it is what proves an answer existed and what a later run
    reads — and nothing parks waiting for a person to fix a disk. The job is terminal and a person is
    told, as at every retry bound, so the answer can be published by hand.
    """
    from dastlib.run import operator_actions as operator_actions_mod

    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.begin_agent_publication(
        run_id, held.job_id, held.claim_token,
        result={"outcome": "completed", "payload": {}}, input_digest="d1",
    )
    assert store.ledger(run_id).jobs[0].status == "publication_pending"

    attempts = store.ledger(run_id).jobs[0].retry.max_attempts
    outcomes = [
        store.defer_agent_publication(run_id, held.job_id, error="read-only file system")
        for _ in range(attempts)
    ]

    assert outcomes[-1] == "failed" and outcomes[:-1] == ["publication_pending"] * (attempts - 1)
    settled = store.ledger(run_id).jobs[0]
    assert settled.status == "failed", "spent retries settle the job rather than holding the run"
    assert settled.retry.on_restart == "fail", "the job at its bound is handed out again"
    assert settled.attempt_outcome(held.attempt) == "rejected", "an answer existed and the job did not complete on it"
    told = operator_actions_mod.records(store.runs_dir, run_id)
    assert [(row["job_id"], row["error"]) for row in told] == [(held.job_id, "read-only file system")]
    assert store.accepted_agent_result(run_id, held.job_id) is not None, "the answer itself is kept"
    assert not store.queue_blocked(run_id), "one job's unwritten answer does not stop the run"

    store.add_job(run_id, WorkflowJob(
        job_id="next-check", agent_contract="check", agent_execution_version=1, phase="6",
    ))
    assert store.claim(run_id, "worker", job_id="next-check").status == "running"


def test_a_delegated_experiment_cannot_see_what_its_scenario_hides(queue, tmp_path):
    """A black-box verdict has to be reproducible without the product's source, so the source is hidden
    from the process physically rather than by asking it not to look.

    The mask comes from the run's own scenario. The job's input packet names a scenario too, and this
    test makes the two disagree so that a mask taken from the packet — which the session can write —
    would be visibly the wrong one.
    """
    from types import SimpleNamespace

    from dastlib.run import runner_operation
    from dastlib.workflow import operations

    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.wait_for_operation(
        run_id, held.job_id, held.claim_token, attempt=held.attempt,
        request={"argv": ["true"], "deadline": _deadline(store), "description": "observe the boundary"},
    )
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"
    packet = Path(store.runs_dir, run_id, "agent-input", f"{held.job_id}.{held.attempt}.json")
    packet.parent.mkdir(parents=True, exist_ok=True)
    packet.write_text(json.dumps({"scenario": {"type": "source-driven"}}))

    masked = []
    def capture(argv, boundary, **_kwargs):
        masked.append(boundary.masked_paths)
        return SimpleNamespace(command=tuple(argv))

    runner_operation.execute(
        store, run_id, held.job_id, held.claim_token, attempt=held.attempt,
        layout=instance_layout(tmp_path, runs_dir=store.runs_dir), sandbox_builder=capture,
    )

    assert masked == [(str(tmp_path / "source-target"), str(tmp_path / "workspace" / "preparation"))], \
        "the experiment runs with the mask its run's scenario declares, not one the packet names"


@pytest.mark.parametrize(("contract", "launch_mode", "starts"), [
    ("environment-preparation", "unattended", True),
    ("environment-preparation", "attended", False),
    ("research", "unattended", False),
])
def test_a_command_preparation_hands_over_reaches_the_runs_services_as_its_session_does(
    queue, tmp_path, monkeypatch, contract, launch_mode, starts,
):
    """A recipe may start the server later jobs need. An attended preparation keeps its own processes, so a
    server beside them would only be reported ended while they still run."""
    from types import SimpleNamespace

    from dastlib.run import runner_operation
    from dastlib.workflow import operations

    store, run_id = queue
    Path(store.runs_dir, run_id, "work", "launch.json").write_text(json.dumps({"run_id": run_id, "mode": launch_mode}))
    store.add_job(run_id, WorkflowJob(
        job_id="prepare", agent_contract=contract, agent_execution_version=1, objective="Prepare", phase="6"))
    held = store.claim(run_id, "worker", job_id="prepare")
    store.wait_for_operation(
        run_id, held.job_id, held.claim_token, attempt=held.attempt,
        request={"argv": ["true"], "deadline": _deadline(store), "description": "start the server"},
    )
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"
    offered = "/run/services/own/s"
    asked, given = [], []

    def reach(services_dir, run, boundary, *, starts, environment):
        del environment
        asked.append((services_dir, run, boundary, starts))
        return offered

    def capture(argv, boundary, **kwargs):
        given.append((boundary, kwargs["services_socket"]))
        return SimpleNamespace(command=tuple(argv))

    monkeypatch.setattr(runner_operation.prepared_services, "reach", reach)
    layout = instance_layout(tmp_path, runs_dir=store.runs_dir)

    runner_operation.execute(store, run_id, held.job_id, held.claim_token, attempt=held.attempt, layout=layout,
                             sandbox_builder=capture)

    ((services_dir, run, boundary, started),) = asked
    assert (services_dir, run, started) == (layout.run_services_dir, run_id, starts)
    assert given == [(boundary, offered)]


def test_a_delegated_experiment_answers_for_its_own_run_and_not_the_one_armed_last(queue, tmp_path):
    """A run resumed after another one ended would otherwise read the other run's callbacks."""
    import sys
    from types import SimpleNamespace

    from dastlib import current_run
    from dastlib.run import runner_operation
    from dastlib.workflow import operations

    store, run_id = queue
    layout = instance_layout(tmp_path, runs_dir=store.runs_dir)
    current_run.write(layout.history_dir, "a-later-run")
    held = store.claim(run_id, "worker", job_id="research")
    script = (f"import sys; sys.path.insert(0, {str(Path(current_run.__file__).parents[1])!r}); "
              f"from dastlib import current_run; print(current_run.read_for_session({layout.history_dir!r}))")
    store.wait_for_operation(
        run_id, held.job_id, held.claim_token, attempt=held.attempt,
        request={"argv": [sys.executable, "-c", script], "deadline": _deadline(store), "description": "Ask the run"},
    )
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"

    runner_operation.execute(
        store, run_id, held.job_id, held.claim_token, attempt=held.attempt, layout=layout,
        sandbox_builder=lambda argv, _boundary, **_kwargs: SimpleNamespace(command=tuple(argv)),
    )

    assert Path(store.runs_dir, run_id, "evidence/auto/0001.txt").read_text().rstrip().endswith(run_id)
    assert current_run.read(layout.history_dir) == "a-later-run"


def test_a_kill_for_memory_during_an_operation_reaches_the_job_that_asked_for_it(queue, tmp_path, monkeypatch):
    """The killed tool sits in a pipe, so the operation itself ends with a clean exit and an empty output."""
    from types import SimpleNamespace

    from dastlib.run import memory_kills, runner_operation
    from dastlib.workflow import operations

    counts = iter((memory_kills.KillCount(1, 2), memory_kills.KillCount(1, 3)))
    monkeypatch.setattr(memory_kills, "current", lambda: next(counts))
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.wait_for_operation(
        run_id, held.job_id, held.claim_token, attempt=held.attempt,
        request={"argv": ["true"], "deadline": _deadline(store), "description": "Scan and filter"},
    )
    assert operations.next_action(store, run_id).kind == "RUN_OPERATION"

    runner_operation.execute(
        store, run_id, held.job_id, held.claim_token, attempt=held.attempt,
        layout=instance_layout(tmp_path, runs_dir=store.runs_dir),
        sandbox_builder=lambda argv, _boundary, **_kwargs: SimpleNamespace(command=tuple(argv)),
    )

    operation = next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id).operations[-1]
    assert operation.exit_code == 0 and "lack of memory" in operation.detail
    trail = Path(store.runs_dir, run_id, "activity.jsonl").read_text(encoding="utf-8")
    assert json.loads(trail)["memory_killed"] is True


def _freeze_handoff_authority(
    store, run_id, database, *, owner="one", tier="external", started_at=None, scenario_type="network",
):
    folder = Path(store.runs_dir) / run_id
    (folder / "snapshot").mkdir(exist_ok=True)
    (folder / "snapshot/target-spec.armed.json").write_text(json.dumps({
        "name": "probe-estate", "scenario_type": scenario_type,
        "component_type": "network-perimeter" if scenario_type == "network" else "web-application",
    }))
    (folder / "snapshot/resolved-target.json").write_text(json.dumps({
        "target_name": "probe-estate", "stand": "shared", "tier": tier, "env_rules": "read-only",
    }))
    (folder / "integration-context.json").write_text(json.dumps({"contract_version": "2", "integrator_id": owner}))
    connection = database.connect()
    try:
        insert_integration_run(
            connection,
            run_id,
            integrator_public_id=owner,
            target="perimeter",
            tier=tier,
            depth="light",
            status="running",
            created_at=started_at or (datetime.fromisoformat(store.now()) + timedelta(seconds=1)).isoformat(),
        )
        connection.commit()
    finally:
        connection.close()


def _next_run(store, name, *, phase="6"):
    folder = Path(store.runs_dir) / name
    (folder / "work").mkdir(parents=True)
    # The immutable spec every dispatched run has: the host resolves this run's read boundary from it
    # before launching a delegated experiment, and refuses to launch when it cannot.
    (folder / "work" / "target-spec.json").write_text(json.dumps({
        "name": "fixture", "scenario_type": "blackbox", "component_type": "web-application",
    }))
    (folder / "run-state.json").write_text(json.dumps({"phase": phase}))
    store.ensure_ledger(name)


@pytest.mark.parametrize("queue", PHASES, indirect=True)
@pytest.mark.parametrize("scenario_type", SCENARIOS)
@pytest.mark.parametrize("running", [False, True])
def test_delay_reserves_once_and_recovers_between_reservation_and_admission(
    queue, tmp_path, monkeypatch, scenario_type, running,
):
    store, run_id = queue
    phase = store.strict_state(run_id).phase
    database_path = tmp_path / "history.db"
    connection = sqlite3.connect(database_path)
    apply_schema(connection, project_root=str(Path(__file__).parents[2]))
    connection.close()
    database = HistoryDatabase(str(database_path), lambda: sqlite3.connect(database_path))
    _freeze_handoff_authority(store, run_id, database, scenario_type=scenario_type)
    held = store.claim(run_id, "worker", job_id="research") if running else None
    store.control_queue(run_id, command(store, run_id, "delay", item_id="research"), actor="operator")
    if held is not None:
        check_backlog.offer_carried(database, store, run_id)
        assert check_backlog.handoffs_for_source(database, run_id) == []
        with (pytest.raises(JobConflict, match="disposition"),
              store.held_claim(run_id, held.job_id, held.claim_token, attempt=held.attempt)):
            pytest.fail("delayed work must lose publication authority before it is transferred")
        assert store.acknowledge_stopped(run_id, held.job_id, held.claim_token)
    check_backlog.offer_carried(database, store, run_id)
    check_backlog.offer_carried(database, store, run_id)
    assert len(check_backlog.handoffs_for_source(database, run_id)) == 1
    assert check_backlog.drain(database, "perimeter") == []  # not read as a lead without a work order
    _next_run(store, "already-running", phase=phase)
    _freeze_handoff_authority(store, "already-running", database, started_at="2020-01-01T00:00:00Z",
                              scenario_type=scenario_type)
    check_backlog.accept_carried(database, store, "already-running")
    assert store.ledger("already-running").jobs == []
    _next_run(store, "incompatible", phase=phase)
    _freeze_handoff_authority(store, "incompatible", database, owner="another", scenario_type=scenario_type)
    check_backlog.accept_carried(database, store, "incompatible")
    assert store.ledger("incompatible").jobs == []
    _next_run(store, "next", phase=phase)
    _freeze_handoff_authority(store, "next", database, scenario_type=scenario_type)
    original = store.add_job

    def interrupted(*_args, **_kwargs):
        raise OSError("crash after reservation")

    monkeypatch.setattr(store, "add_job", interrupted)
    with pytest.raises(OSError, match="reservation"):
        check_backlog.accept_carried(database, store, "next")
    assert check_backlog.handoffs_for_source(database, run_id)[0].state == "reserved"
    _next_run(store, "later", phase=phase)
    _freeze_handoff_authority(store, "later", database, scenario_type=scenario_type)
    check_backlog.accept_carried(database, store, "later")
    assert store.ledger("later").jobs == []
    monkeypatch.setattr(store, "add_job", original)
    check_backlog.accept_carried(database, store, "next")
    check_backlog.accept_carried(database, store, "next")
    jobs = store.ledger("next").jobs
    assert len(jobs) == 1
    assert jobs[0].status == "pending"
    assert jobs[0].attempt == 0
    assert jobs[0].phase == phase
    assert jobs[0].deferred_from_run == run_id
    assert jobs[0].deferred_from_job == "research"
    assert jobs[0].env_rules == "read-only"
    assert check_backlog.handoffs_for_source(database, run_id)[0].accepted_job == jobs[0].job_id


def test_invalid_legacy_handoff_is_correctable_in_the_receiving_queue(queue, tmp_path):
    from dastlib import run_folder
    from dastlib.workflow.engine_jobs import check_job

    store, run_id = queue
    database_path = tmp_path / "history.db"
    with sqlite3.connect(database_path) as connection:
        apply_schema(connection, project_root=str(Path(__file__).parents[2]))
    database = HistoryDatabase(str(database_path), lambda: sqlite3.connect(database_path))
    _freeze_handoff_authority(store, run_id, database)
    store.add_job(run_id, check_job(job_id="legacy-missing-skill", objective="Retained legacy lead",
                                    skill="info-disclosure", scope=["qa.example"], inputs=["account"], phase="6"))
    store.control_queue(run_id, command(store, run_id, "delay", item_id="legacy-missing-skill"), actor="operator")
    check_backlog.offer_carried(database, store, run_id)
    _next_run(store, "receiver")
    _freeze_handoff_authority(store, "receiver", database)
    store.project_root = str(TEST_SKILL_PROJECT)
    scoped = Path(run_folder.scoped_assets_file(store.runs_dir, "receiver"))
    scoped.parent.mkdir(parents=True, exist_ok=True)
    scoped.write_text(json.dumps({"all": ["qa.example"]}))
    check_backlog.accept_carried(database, store, "receiver")
    rejected = store.ledger("receiver").rejected_proposals
    assert len(rejected) == 1
    assert not store.ledger("receiver").jobs
    key = rejected[0].proposal.job_id
    store.control_queue("receiver", command(store, "receiver", "edit", item_id=key,
                                             changes={"skill": "auth"}), actor="operator")
    check_backlog.accept_carried(database, store, "receiver")
    assert [job.skill for job in store.ledger("receiver").jobs] == ["auth"]
    assert check_backlog.handoffs_for_source(database, run_id)[0].accepted_job == key


class _Carrying:
    """Runs of one target, each able to be asked a question, closed, and followed by the next."""

    def __init__(self, store, tmp_path):
        self.store = store
        path = tmp_path / "history.db"
        with sqlite3.connect(path) as connection:
            apply_schema(connection, project_root=str(Path(__file__).parents[2]))
        self.database = HistoryDatabase(str(path), lambda: sqlite3.connect(path))

    def arm(self, name, *, assets=("qa.example",), started_after=1):
        started = datetime.fromisoformat(self.store.now()) + timedelta(seconds=started_after)
        _freeze_handoff_authority(self.store, name, self.database, started_at=started.isoformat())
        scoped = Path(run_folder.scoped_assets_file(self.store.runs_dir, name))
        scoped.parent.mkdir(parents=True, exist_ok=True)
        scoped.write_text(json.dumps({"all": list(assets)}))

    def begin(self, name, *, phase="6", **armed):
        _next_run(self.store, name, phase=phase)
        self.arm(name, **armed)

    def ask(self, name, objective):
        job = agent_check_admission.proposed_check(
            self.store, parent_job_id="", objective=objective, skill="idor", scope=["qa.example"], inputs=["account"])
        self.store.add_scope_relations_and_jobs(name, ScopePublication(jobs=(job,)))
        return job.job_id

    def close(self, name):
        (Path(self.store.runs_dir) / name / "run-state.json").write_text(json.dumps({"phase": "9"}))
        self.offer(name)

    def offer(self, name):
        check_backlog.offer_carried(self.database, self.store, name)

    def accept(self, name):
        check_backlog.accept_carried(self.database, self.store, name)

    def waiting(self, name):
        return self.store.ledger(name).waiting_questions


@pytest.fixture
def carrying(queue, tmp_path):
    store, run_id = queue
    runs = _Carrying(store, tmp_path)
    runs.arm(run_id)
    return runs, run_id


def test_a_question_the_run_had_no_room_for_waits_in_the_next_run_and_rises_with_each_run(carrying):
    """It is offered only once the run closes, and joins the next run's waiting questions rather than its work. Each
    run that leaves it raises it a grade, so newer questions do not keep passing it over."""
    runs, run_id = carrying
    first = runs.ask(run_id, "an area nobody examined")
    runs.store.record_question_reviews(run_id, [QuestionRuling(
        question=first, title="An unexamined area", decision="new", grounds="coverage",
        obstacle="no admin account", reason="as observed",
    )])
    runs.offer(run_id)
    assert check_backlog.handoffs_for_source(runs.database, run_id) == []
    runs.close(run_id)

    runs.begin("next", started_after=5)
    runs.accept("next")
    runs.accept("next")
    assert runs.store.ledger("next").jobs == []
    (carried,) = runs.waiting("next")
    assert carried.review.obstacle == "no admin account"  # what the first run learned reaches the next review
    assert carried.recorded_at == runs.store.ledger(run_id).rejected_proposals[0].recorded_at
    runs.close("next")

    runs.begin("third", started_after=10)
    runs.accept("third")
    (carried,) = runs.waiting("third")
    defect = runs.ask("third", "a seen defect")
    runs.store.record_question_reviews("third", [
        QuestionRuling(question=name, title="As asked", decision="new", grounds=grounds, reason="as observed")
        for name, grounds in ((defect, "defect"), (carried.proposal.job_id, "coverage"))
    ])
    assert [row.proposal.job_id for row in runs.waiting("third")] == [carried.proposal.job_id, defect]


@pytest.mark.parametrize("receiver", ["stopped before it could test", "just asked to stop", "cannot reach the asset"])
def test_a_run_that_cannot_place_a_carried_question_leaves_it_for_the_next(carrying, receiver):
    """Taken by such a run, the question would be withheld from every later one and never asked."""
    runs, run_id = carrying
    runs.ask(run_id, "an area nobody examined")
    runs.close(run_id)
    if receiver == "cannot reach the asset":
        runs.begin("unable", assets=("other.example",), started_after=5)
    elif receiver == "just asked to stop":
        runs.begin("unable", started_after=5)
        Path(run_folder.stop_sentinel_file(runs.store.runs_dir, "unable")).write_text("stop", encoding="utf-8")
    else:
        runs.begin("unable", phase="9", started_after=5)
    runs.accept("unable")
    assert runs.waiting("unable") == ()

    runs.begin("able", started_after=10)
    runs.accept("able")

    assert [row.proposal.objective for row in runs.waiting("able")] == ["an area nobody examined"]


@pytest.mark.parametrize("planned", [True, False])
def test_a_run_that_ends_before_its_plan_leaves_the_questions_it_could_not_judge(carrying, planned):
    """What a run can perform is known from its plan on. Refused before that, a question was never judged."""
    runs, run_id = carrying
    asked = runs.ask(run_id, "an odd answer")
    with runs.store._ledger_lock(run_id):
        ledger = runs.store._load_ledger(run_id)
        (row,) = [row for row in ledger.rejected_proposals if row.proposal.job_id == asked]
        ledger.rejected_proposals[ledger.rejected_proposals.index(row)] = row.refused("no plan yet")
        runs.store._write_ledger(run_id, ledger)
    plan = Path(run_folder.check_plan_file(runs.store.runs_dir, run_id))
    plan.parent.mkdir(parents=True, exist_ok=True)
    plan.write_text(json.dumps({"floor": [{"id": "F", "status": "done", "asset": "qa.example"}]} if planned else {}))
    runs.close(run_id)

    runs.begin("next", started_after=5)
    runs.accept("next")

    assert [row.proposal.objective for row in runs.waiting("next")] == ([] if planned else ["an odd answer"])


def test_a_lead_an_earlier_engine_carried_by_name_waits_in_the_next_run_once(carrying):
    """It keeps its row until a run can perform it, and is not asked again by one whose plan already holds it."""
    runs, _run_id = carrying
    connection = runs.database.connect()
    connection.executemany(
        "INSERT INTO check_backlog(target, check_id, item, skill, scope, rationale, origin, source_run, created_at, "
        "repository) VALUES ('probe-estate', ?, 'an odd answer', 'idor', ?, 'follow it up', 'discovery', 'old', "
        "'2026-01-01T00:00:00Z', '')",
        [("BKL-able", "qa.example"), ("BKL-unreachable", "other.example"), ("BKL-planned", "qa.example")],
    )
    connection.commit()
    connection.close()
    runs.begin("next")
    plan = Path(run_folder.check_plan_file(runs.store.runs_dir, "next"))
    plan.parent.mkdir(parents=True, exist_ok=True)
    plan.write_text(json.dumps({"explore": [{"id": "BKL-planned", "status": "pending", "asset": "qa.example"}]}))

    runs.accept("next")
    runs.accept("next")

    assert [row.proposal.job_id for row in runs.waiting("next")] == ["BKL-able"]
    left = [row.check_id for row in check_backlog.drain(runs.database, "probe-estate")]
    assert sorted(left) == ["BKL-planned", "BKL-unreachable"]


@pytest.fixture
def affordances(queue, tmp_path):
    """One run holding every kind of row an operator can be offered something to do with.

    A planned plan-bound check, a derived verification, a production validation bound to the same
    verdict, an agent-authored check, a lead the budget retained, and a pause.
    """
    from dastlib.workflow.engine_jobs import check_job

    store, run_id = queue
    project_root = tmp_path / "project"
    checks = project_root / ".claude" / "commands" / "checks"
    checks.mkdir(parents=True)
    for name in ("403bypass", "idor"):
        (checks / f"{name}.md").write_text("---\n---\n")
    store = WorkflowStore(
        store.runs_dir, redactor=ProjectRedactor((), ()), project_root=str(project_root),
    )
    arm(store, run_id, max_per_run=3)
    register_plan_rows(
        Path(store.runs_dir) / run_id, "FLOOR-1", item="tenant boundary", target=ASSET, skill="idor",
    )
    store.add_job(run_id, WorkflowJob(
        job_id="verify-1", agent_contract="verify", agent_execution_version=1, purpose="validate",
        source_verdict_id="verdict-1", objective="Challenge the stored finding", phase="7",
    ))
    store.add_job(run_id, WorkflowJob(
        job_id="prodval-1", agent_contract="prodval", agent_execution_version=1, purpose="validate",
        queue_name="prodval", validation_asset="https://prod.example", source_verdict_id="verdict-1",
        objective="Re-test the finding on production", phase="7b",
    ))
    # One lead the run admits, and two it will not: the methodology they name does not exist, which
    # is a refusal an operator answers with the one field the admission form offers.
    leads = [check_job(job_id=f"lead-{number}", objective="Investigate a distinct mechanism",
                       skill="idor" if number == 0 else "no-such-check", scope=[ASSET],
                       inputs=["shared-account"], origin="agent", phase="6")
             for number in range(3)]
    prepared = [store.prepare_proposal(run_id, lead) for lead in leads]
    store.add_scope_relations_and_jobs(run_id, ScopePublication(
        jobs=tuple(row for row in prepared if isinstance(row, WorkflowJob)),
        rejected=tuple(row for row in prepared if not isinstance(row, WorkflowJob)),
    ))
    store.admit_waiting_questions(run_id)
    hold = store.control_queue(run_id, command(store, run_id, "pause"), actor="operator")
    return store, run_id, hold.item_id


def _rows(store, run_id, **query):
    """Every row of one page, as the serialized form a consumer is handed."""
    page = store.queue_snapshot(run_id, limit=500, **query)
    return {row.item_id: row.model_dump(mode="json") for row in page.items}


def _action(row, name):
    return next(action for action in row["actions"] if action["name"] == name)


def _writable(action):
    return [field["name"] for field in action["fields"] if not field["read_only"]]


def test_each_row_advertises_exactly_what_the_command_path_accepts_for_it(affordances):
    """The affordance and the refusal are one answer.

    Every advertised action is applied and accepted; one field a row did not advertise is applied
    and refused, naming that field. A consumer can therefore build a form from the row alone.
    """
    from dastlib.workflow.errors import JobBudgetExceeded

    store, run_id, hold_id = affordances
    rows = _rows(store, run_id)

    # Work the run is bound to keeps its assignment and takes context; an unbound check also takes
    # its question, its methodology and an asset the run already reaches. A check is the only
    # purpose that names a methodology, and `inputs` is shown to everyone and submitted by nobody.
    expected = {
        "row-floor-FLOOR-1": ["operator_note"],
        "verify-1": ["operator_note"],
        "prodval-1": ["operator_note"],
        "lead-0": ["objective", "skill", "repository", "scope", "operator_note"],
        "research": ["objective", "scope", "operator_note"],
    }
    for item_id, writable in expected.items():
        edit = _action(rows[item_id], "edit")
        assert edit["method"] == "PATCH"
        assert edit["href"] == f"runs/{run_id}/queue/{item_id}"
        assert _writable(edit) == [*writable, "reason"], item_id
        shown = {field["name"] for field in edit["fields"] if field["read_only"]}
        assert shown == ({"inputs"} if "objective" in writable else set()), item_id
    # An enum field names the descriptor key holding its values rather than repeating them: a page
    # of 500 rows each carrying every check name does not fit the gateway's response limit.
    enum_fields = {field["name"]: field["values_from"]
                   for field in _action(rows["lead-0"], "edit")["fields"] if field["type"] == "enum"}
    assert enum_fields == {"skill": "skill", "repository": "repository", "scope": "scope"}
    assert store.enum_values(run_id)["skill"] == ("403bypass", "idor")
    assert ASSET in store.enum_values(run_id)["scope"]

    # A retained lead is admitted, not edited: a different transition with its own receipt status.
    assert [action["name"] for action in rows["lead-1"]["actions"]] == ["admit"]
    assert _action(rows["lead-1"], "admit")["method"] == "PATCH"
    assert [action["name"] for action in rows[hold_id]["actions"]] == ["resume"]
    assert _action(rows[hold_id], "resume")["href"] == f"runs/{run_id}/queue/holds/{hold_id}"
    assert rows["row-floor-FLOOR-1"]["type"] == "planned"

    for item_id, writable in expected.items():
        changes = {name: {"operator_note": "Context an operator added", "skill": "idor",
                          "repository": "backend", "scope": [ASSET]}.get(name, "Re-state the question")
                   for name in writable}
        store.control_queue(
            run_id, command(store, run_id, "edit", item_id=item_id, changes=changes), actor="operator",
        )
    admitted = store.control_queue(
        run_id, command(store, run_id, "edit", item_id="lead-1", changes={"skill": "idor"}),
        actor="operator",
    )
    assert admitted.status == "admitted"
    # Admission is where the check budget is spent, so it is also where admission is refused.
    with pytest.raises(JobBudgetExceeded):
        store.control_queue(
            run_id, command(store, run_id, "edit", item_id="lead-2", changes={"skill": "idor"}),
            actor="operator",
        )

    store.control_queue(run_id, command(store, run_id, "resume", item_id=hold_id), actor="operator")
    for item_id in expected:
        store.control_queue(run_id, command(store, run_id, "cancel", item_id=item_id), actor="operator")

    notes = {job.job_id: job.operator_note for job in store.ledger(run_id).jobs}
    assert notes["row-floor-FLOOR-1"] == "Context an operator added"
    assert store.ledger(run_id).operator_requests[1].note == "Context an operator added"


def test_a_field_a_row_did_not_advertise_is_refused_and_the_refusal_names_it(affordances):
    from dastlib.workflow.errors import JobFieldInvalid

    store, run_id, _hold_id = affordances
    # A shown-but-unsubmittable field is refused on the field, so an in-engagement value meets it
    # too.
    with pytest.raises(JobFieldInvalid) as shown_only:
        store.control_queue(
            run_id,
            command(store, run_id, "edit", item_id="lead-0", changes={"inputs": ["another-source"]}),
            actor="operator",
        )
    assert shown_only.value.field == "inputs"
    assert "inputs" not in shown_only.value.allowed
    assert store.ledger(run_id).jobs[3].inputs == ["shared-account"]

    # Admission merges its change set through the same gate, by its own call.
    with pytest.raises(JobFieldInvalid) as admitting:
        store.control_queue(
            run_id,
            command(store, run_id, "edit", item_id="lead-1", changes={"inputs": ["another-source"]}),
            actor="operator",
        )
    assert admitting.value.field == "inputs"
    assert not any(job.job_id == "lead-1" for job in store.ledger(run_id).jobs)

    with pytest.raises(JobFieldInvalid) as refusal:
        store.control_queue(
            run_id,
            command(store, run_id, "edit", item_id="verify-1", changes={"objective": "Ask something else"}),
            actor="operator",
        )
    assert refusal.value.field == "objective"
    assert refusal.value.allowed == ("operator_note",)
    assert store.ledger(run_id).jobs[1].objective == "Challenge the stored finding"

    with pytest.raises(JobFieldInvalid) as scope_refusal:
        store.control_queue(
            run_id,
            command(store, run_id, "edit", item_id="lead-0", changes={"scope": ["https://elsewhere.example"]}),
            actor="operator",
        )
    assert scope_refusal.value.field == "scope"
    assert ASSET in scope_refusal.value.allowed

    with pytest.raises(JobFieldInvalid) as skill_refusal:
        store.control_queue(
            run_id,
            command(store, run_id, "edit", item_id="lead-0", changes={"skill": "no-such-check"}),
            actor="operator",
        )
    assert skill_refusal.value.field == "skill"
    assert skill_refusal.value.allowed == ("403bypass", "idor")


def test_counts_describe_the_whole_filtered_queue_and_agree_with_a_paged_walk(affordances):
    store, run_id, _hold_id = affordances
    page = store.queue_snapshot(run_id, limit=2)
    walked = []
    offset = 0
    while True:
        window = store.queue_snapshot(run_id, offset=offset, limit=2)
        walked.extend(window.items)
        if window.next_offset is None:
            break
        offset = window.next_offset

    assert len(page.items) == 2, "the page is bounded"
    assert page.counts.total == len(walked)
    assert page.counts.planned == sum(row.type == "planned" for row in walked)
    assert page.counts.by_status == {
        status: sum(row.status == status for row in walked)
        for status in sorted({row.status for row in walked})
    }

    without = store.queue_snapshot(run_id, limit=500, include_planned=False)
    assert without.counts.planned == 0
    assert not any(row.type == "planned" for row in without.items)
    assert without.counts.total == len(without.items), "items and counts describe one set"


def test_the_descriptor_describes_every_vocabulary_member_and_changes_only_with_the_vocabulary():
    from dastlib.domain import queue_control_models
    from dastlib.domain.check_result_models import VerdictStatus
    from dastlib.domain.workflow_models import AgentContractName, JobStatus
    from dastlib.workflow import queue_descriptor
    from dastlib.workflow.engine_models import WaitReason

    def build(**overrides):
        return _descriptor("run-1", **{
            "capabilities": ["queue:read"],
            "enum_values": {"skill": ("idor",), "scope": ("https://a.example",)},
            **overrides,
        })

    built = build()
    described = {
        "status": {entry.id for entry in built.vocabulary.status},
        "wait": {entry.id for entry in built.vocabulary.wait},
        "kind": {entry.id for entry in built.vocabulary.kind},
        "phase": {entry.id for entry in built.vocabulary.phase},
        "run_state": {entry.id for entry in built.vocabulary.run_state},
        "subject_role": {entry.id for entry in built.vocabulary.subject_role},
        "verdict_status": {entry.id for entry in built.vocabulary.verdict_status},
        "contract": {entry.id for entry in built.vocabulary.contract},
    }
    assert described["status"] >= {str(member) for member in JobStatus}
    assert described["status"] >= {str(member) for member in queue_control_models.QueueRowStatus}
    assert described["wait"] >= {str(member) for member in WaitReason}
    assert described["kind"] == {str(member) for member in queue_control_models.QueueRowKind}
    assert described["run_state"] == {str(member) for member in DastRunState}
    assert described["subject_role"] == {str(member) for member in queue_control_models.SubjectRole}
    assert described["verdict_status"] == {str(member) for member in VerdictStatus}
    assert described["contract"] == {str(member) for member in AgentContractName}

    for name, entries in (("status", built.vocabulary.status), ("wait", built.vocabulary.wait),
                          ("kind", built.vocabulary.kind), ("phase", built.vocabulary.phase),
                          ("run_state", built.vocabulary.run_state),
                          ("subject_role", built.vocabulary.subject_role),
                          ("verdict_status", built.vocabulary.verdict_status),
                          ("contract", built.vocabulary.contract)):
        assert all(entry.icon in queue_descriptor.ICON_TOKENS for entry in entries), name
        assert all(entry.label and entry.help for entry in entries), name
    assert all(entry.group in ("open", "settled") for entry in built.vocabulary.status)
    assert {entry.id for entry in built.vocabulary.run_state if entry.group == "settled"} == set(
        FROZEN_LIFECYCLES
    ), "a run state is grouped as settled exactly when the queue freezes at it"
    assert all(entry.severity in ("", "attention", "bad", "good", "info") for entry in built.vocabulary.status)
    assert set(built.action_catalog) == set(queue_descriptor.ACTION_NAMES)
    assert all(entry.icon in queue_descriptor.ICON_TOKENS for entry in built.action_catalog.values())

    assert built.model_dump(mode="json")["enums"] == {
        "scope": [{"id": "https://a.example", "title": "https://a.example"}],
        "skill": [{"id": "idor", "title": "idor"}],
    }, "the admissible values a consumer renders, as they travel"

    assert build(capabilities=["queue:read", "queue:control"]).descriptor_digest == (
        built.descriptor_digest
    ), "who is asking is not part of the vocabulary, so the page can carry this digest"
    assert build(poll_interval_seconds=30).descriptor_digest != built.descriptor_digest, (
        "a changed cadence is a changed descriptor"
    )
    assert build(enum_values={"skill": (), "scope": ()}).descriptor_digest != built.descriptor_digest, (
        "and so is a changed set of admissible values"
    )


def test_every_affordance_the_engine_can_offer_has_a_capability_that_gates_it():
    """An action the gateway's table does not name is offered to nobody and refused for everyone.

    That is only safe while the table is complete: an action added to the engine and forgotten here
    would otherwise be invisible rather than merely withheld, and the opposite default would expose
    it to every caller holding the broad capability.
    """
    from dastlib.domain import policy
    from dastlib.gateway import queue_service
    from dastlib.workflow import queue_descriptor

    assert set(queue_service._ACTION_CAPABILITY) == set(queue_descriptor.ACTION_NAMES)
    assert set(queue_service._ACTION_CAPABILITY.values()) <= set(policy.QUEUE_CAPABILITIES)
    assert not queue_service._permitted("a-name-the-table-does-not-carry", policy.QUEUE_CAPABILITIES)


#: A target whose floor has two rows, so the queue these two tests read has planned work in it.
QUEUE_CLI_SPEC = """\
name: queuecli
description: Synthetic target for the queue command surface below.
component_type: spa-frontend
product_family: queuecli
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://queuecli.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: queuecli-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
      - {id: AUTHZ, skill: idor, scope: "object access across users"}
"""
QUEUE_CLI_RUN = "2026-10-23_prod_deep_queuecli"


def _armed_queue_run(isolated_dast):
    """One run armed the way an operator arms it — `snapshot`, then `plan-build` — and nothing else."""
    isolated_dast.run("init")
    isolated_dast.add_target("queuecli", QUEUE_CLI_SPEC)
    isolated_dast.arm(QUEUE_CLI_RUN, "queuecli")
    return QUEUE_CLI_RUN


def test_the_queue_subcommands_parse_and_run_through_the_real_entry_point(isolated_dast):
    """`dast queue …` as an operator types it, argparse included.

    The handler can be driven with a hand-built namespace, which proves nothing about the arguments
    the CLI declares: a subcommand wired into the wrong branch, or a flag registered on one of
    `list`/`show` but read for both, fails only at a terminal.
    """
    run_id = _armed_queue_run(isolated_dast)

    descriptor = json.loads(isolated_dast.run("queue", "descriptor", run_id).stdout)
    assert descriptor["capabilities"] == ["queue:control", "queue:read", "run:annotate"]

    for subcommand in ("list", "show"):
        arguments = ["queue", subcommand, run_id, "--no-planned"]
        if subcommand == "show":
            arguments += ["--item-id", "no-such-item"]
        page = json.loads(isolated_dast.run(*arguments).stdout)
        assert page["counts"]["planned"] == 0, subcommand
        assert page["descriptor_digest"] == descriptor["descriptor_digest"], subcommand

    listed = json.loads(isolated_dast.run("queue", "list", run_id).stdout)
    assert listed["counts"]["planned"] > 0, "planned work is listed unless it is asked away"

    refused = isolated_dast.run("queue", "pause", run_id, check=False)
    assert refused.returncode != 0, "a mutation without its reason and revision is refused"


def test_the_cli_prints_the_descriptor_and_a_page_that_agree_on_their_digest(isolated_dast, capsys):
    """The CLI and the gateway are one service; this drives the CLI half.

    An operator at a terminal holds every queue capability, so the local descriptor offers every
    run-level control; which ones an integrator holds is the gateway's question, not this one.
    """
    from argparse import Namespace

    run_id = _armed_queue_run(isolated_dast)
    queue = isolated_dast.load_command("queue")

    assert queue(Namespace(cmd="queue", queue_action="descriptor", run_id=run_id)) == 0
    descriptor = json.loads(capsys.readouterr().out)
    assert descriptor["capabilities"] == ["queue:control", "queue:read", "run:annotate"]
    assert {action["name"] for action in descriptor["run_actions"]} == {"pause", "annotate"}
    assert descriptor["vocabulary"]["status"] and descriptor["action_catalog"]["cancel"]["effect"]

    assert queue(Namespace(
        cmd="queue", queue_action="list", run_id=run_id, offset=0, limit=500, status="",
        include_planned=False,
    )) == 0
    page = json.loads(capsys.readouterr().out)
    assert page["descriptor_digest"] == descriptor["descriptor_digest"]
    assert page["counts"]["planned"] == 0
    assert page["counts"]["total"] == len(page["items"])


def _wire_action(name):
    """The command one affordance is sent as.

    Admission travels as the edit that carries it, which is why `QueueAction` declares no member of
    that name; every other affordance is named by the member it is.
    """
    from dastlib.workflow import queue_descriptor

    return QueueAction.EDIT if name == queue_descriptor.ADMIT else QueueAction(name)


def _lifecycle(store, run_id, value):
    """Put the run in one lifecycle, at the phase these fixtures use."""
    path = Path(store.runs_dir) / run_id / "run-state.json"
    path.write_text(json.dumps({"phase": "6", "lifecycle": value}))


def _descriptor(run_id, run_state=None, **overrides):
    """One descriptor built the way the application builds it, for the inputs a test states."""
    from dastlib.workflow import queue_descriptor

    return queue_descriptor.build(**{
        "run_id": run_id,
        "run_state": run_state or str(DastRunState.RUNNING),
        "capabilities": ["queue:read", "queue:control", "run:annotate"],
        "session_capacity": 1,
        "poll_interval_seconds": 60,
        "enum_values": {"skill": ("idor",), "scope": (ASSET,)},
        **overrides,
    })


def _offered(store, run_id, lifecycle):
    """Every (item, action) this run advertises: its rows' actions and its run-level ones."""
    page = store.queue_snapshot(run_id, limit=500)
    offered = [(row.item_id, action.name) for row in page.items for action in row.actions]
    return page, [*offered, *(("", action.name) for action in _descriptor(run_id, lifecycle).run_actions)]


def _send(store, run_id, item_id, name, attempt):
    """Send one advertised affordance as the command the wire carries for it."""
    action = _wire_action(name)
    extra = {}
    if action is QueueAction.EDIT:
        extra["changes"] = {"operator_note": "Context an operator added"}
    if action is QueueAction.ANNOTATE:
        extra["comment"] = "A note for whoever reads this run next"
    store.control_queue(run_id, command(
        store, run_id, action, item_id=item_id if action.traits.names_item else "",
        request_id=f"{name}-{item_id}-{attempt}", **extra,
    ), actor="operator")


#: Every lifecycle a run can report, and whether the queue refuses mutations at it. Written here
#: rather than taken from `DastRunState.terminal`, which is the answer under test: a table derived
#: from the predicate would agree with it however wrong it is.
FROZEN_AT = {
    "accepted": False,
    "selecting": False,
    "running": False,
    "stop_requested": False,
    "succeeded": True,
    "completed_with_degradation": True,
    "failed_with_partial_results": True,
    "failed": True,
    "stopped": True,
}
LIFECYCLES = sorted(FROZEN_AT)
FROZEN_LIFECYCLES = sorted(name for name, frozen in FROZEN_AT.items() if frozen)


def test_every_lifecycle_this_engine_can_report_is_ruled_on_by_the_table_below():
    """A lifecycle added to the engine is a case in `FROZEN_AT`, or these tests silently skip it."""
    assert set(FROZEN_AT) == {str(member) for member in DastRunState}


@pytest.mark.parametrize("lifecycle", LIFECYCLES)
def test_no_action_a_row_advertises_is_refused_for_a_lifecycle_reason(affordances, lifecycle):
    """The invariant the affordance contract exists for, as a property.

    Every action the queue offers is sent to the command path. A refusal about the inputs — a field
    this row does not take, a budget already spent — is the command path doing its job; a refusal
    about the run being over means the queue advertised a control whose every use comes back
    `JobConflict`, which is the consumer's problem to re-derive and exactly what it may not have to.
    """
    from dastlib.workflow.errors import JobBudgetExceeded, JobFieldInvalid, RunIsTerminal

    store, run_id, _hold_id = affordances
    _lifecycle(store, run_id, lifecycle)
    _page, offered = _offered(store, run_id, lifecycle)
    assert offered, "the fixture advertises something to send"

    for attempt, (item_id, name) in enumerate(offered):
        try:
            _send(store, run_id, item_id, name, attempt)
        except RunIsTerminal as refusal:
            raise AssertionError(f"{name} on {item_id!r} is advertised and refused: {refusal}") from refusal
        except (JobConflict, JobBudgetExceeded, JobFieldInvalid, JobInvalid):
            pass


@pytest.mark.parametrize("lifecycle", FROZEN_LIFECYCLES)
def test_a_terminal_run_advertises_the_pause_it_can_release_and_nothing_else(affordances, lifecycle):
    """A finished run is read, not driven — except for the one pause an operator may still lift."""
    store, run_id, hold_id = affordances
    _lifecycle(store, run_id, lifecycle)

    page, offered = _offered(store, run_id, lifecycle)
    assert page.run_state == lifecycle
    assert page.mutations_frozen
    assert offered == [(hold_id, str(QueueAction.RESUME))], (
        "the hold, its one action, and nothing anywhere else"
    )
    assert {row.item_id: row.allowed_actions for row in page.items
            if row.allowed_actions} == {hold_id: [str(QueueAction.RESUME)]}, (
        "the older bare-name field says the same thing as the addressed one"
    )
    assert any(row.type == "proposal" for row in page.items), (
        "a retained lead is still listed; admitting it is what is withheld"
    )
    assert set(_descriptor(run_id, lifecycle).action_catalog) == set(
        _descriptor(run_id, str(DastRunState.RUNNING)).action_catalog
    ), "the catalog is a dictionary of wordings, not a grant"


def test_a_run_winding_down_keeps_every_control_it_had(affordances):
    """`stop_requested` is not terminal: withdrawing the rest of the work is what an operator
    wants there, so the queue it is steering with must not shrink."""
    store, run_id, _hold_id = affordances
    live, stopping_state = str(DastRunState.RUNNING), str(DastRunState.STOP_REQUESTED)
    _lifecycle(store, run_id, live)
    _page, running = _offered(store, run_id, live)
    _lifecycle(store, run_id, stopping_state)
    page, stopping = _offered(store, run_id, stopping_state)

    assert stopping == running
    assert page.run_state == stopping_state
    assert not page.mutations_frozen


@pytest.mark.parametrize("lifecycle", LIFECYCLES)
def test_the_page_reports_the_lifecycle_the_command_path_acts_on(affordances, lifecycle):
    """`run_state` and `mutations_frozen` are what the guard answers, both checked against the table."""
    from dastlib.workflow.errors import RunIsTerminal

    store, run_id, _hold_id = affordances
    _lifecycle(store, run_id, lifecycle)
    page = store.queue_snapshot(run_id)
    assert page.run_state == lifecycle
    assert page.state in ("active", "pausing", "paused"), "the queue's own state, unchanged"

    refused = False
    try:
        store.control_queue(run_id, command(
            store, run_id, QueueAction.ANNOTATE, request_id=f"note-{lifecycle}",
            comment="A note for whoever reads this run next",
        ), actor="operator")
    except RunIsTerminal:
        refused = True
    assert refused == FROZEN_AT[lifecycle], "the command path answers what the table says"
    assert page.mutations_frozen == FROZEN_AT[lifecycle], "and so does the page"


def test_a_run_that_ends_builds_a_descriptor_with_a_different_digest(affordances):
    """The descriptor's run-level actions depend on the lifecycle, so the digest has to move.

    A consumer is told to fetch the descriptor once and re-fetch when the page reports a different
    `descriptor_digest`. If the digest stood still while `run_actions` emptied, that consumer would
    keep rendering Pause and Add-a-note on a finished run. That the page carries this digest is
    `test_integration_gateway`'s, over HTTP; this is the builder half.
    """
    store, run_id, _hold_id = affordances
    _lifecycle(store, run_id, str(DastRunState.RUNNING))
    live = _descriptor(run_id, str(DastRunState.RUNNING))
    done = _descriptor(run_id, str(DastRunState.SUCCEEDED))

    assert [action.name for action in live.run_actions] == ["pause", "annotate"]
    assert done.run_actions == []
    assert live.descriptor_digest != done.descriptor_digest

    before = store.queue_snapshot(run_id)
    _lifecycle(store, run_id, str(DastRunState.SUCCEEDED))
    after = store.queue_snapshot(run_id)
    assert (live.run_state, done.run_state) == (before.run_state, after.run_state), (
        "the page reports the lifecycle each of these descriptors was built for"
    )


def test_a_torn_run_state_file_refuses_the_queue_rather_than_answering_from_a_default(affordances):
    """The page reports what the guard reads, so it cannot read it more leniently than the guard.

    A run-state file that is present but incomplete is the one case where the tolerant answer would
    be `mutations_frozen: false` for a run every command is being refused on.
    """
    from dastlib.workflow.errors import WorkflowRunInvalid

    store, run_id, _hold_id = affordances
    (Path(store.runs_dir) / run_id / "run-state.json").write_text('{"phase": "6", "lifecy')

    with pytest.raises(WorkflowRunInvalid):
        store.queue_snapshot(run_id)
    with pytest.raises(WorkflowRunInvalid):
        store.control_queue(run_id, command(
            store, run_id, QueueAction.ANNOTATE, request_id="note-torn", comment="A note",
        ), actor="operator")


def _verdicts(store, run_id, rows):
    """This run's recorded verdicts, written where the engine reads them."""
    (Path(store.runs_dir) / run_id / "check_results.json").write_text(json.dumps(rows))


def _decisions(store, run_id, traces):
    """The decision traces, keyed by verdict identity the way the engine keys them."""
    (Path(store.runs_dir) / run_id / "decisions.json").write_text(json.dumps(traces))


def test_a_row_says_which_finding_its_work_is_about_and_what_was_concluded(queue):
    """A row names its verdict as an id, which tells a reader nothing.

    What an operator steers by is which check, on which asset, what it answered and why — for the
    check that answered it and for the verification raised from it. Both come from the run's own
    verdict and decision, so the page cannot say something the run does not.
    """
    from dastlib.domain.check_result_models import assigned_verdict_id
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    verdict_id = assigned_verdict_id(ASSET, "ATHZ-idor")
    _verdicts(store, run_id, [{
        "target": ASSET, "item": "Cross-tenant read of orders", "status": "vuln",
        "check_id": "ATHZ-idor", "reasoning": "two accounts, one order",
    }])
    _decisions(store, run_id, {verdict_id: {
        "verdict": "vuln",
        "summary": "Tenant A read tenant B's order through the export endpoint.",
        "conclusion": "vuln",
        "flow": [{"seq": 412, "why": "the export resolved an id from another tenant"}],
    }})
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        objective="Probe the export endpoint across tenants", phase="6", scope=[ASSET],
        inputs=["ATHZ-idor"],
    ))
    store.add_job(run_id, WorkflowJob(
        job_id="verify-athz", agent_contract="verify", agent_execution_version=1,
        purpose="validate", queue_name="verify", queue_item="Cross-tenant read of orders",
        source_verdict_id=verdict_id, phase="7", scope=[ASSET], inputs=["Cross-tenant read of orders"],
        objective="Challenge the stored finding before it is reported",
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}

    answered = rows["ATHZ-idor"].work_subjects
    assert [(subject.role, subject.item, subject.status) for subject in answered] == [
        ("outcome", "Cross-tenant read of orders", "vuln")
    ], "the check that ran says what it found, not only that it finished"
    assert answered[0].conclusion == "Tenant A read tenant B's order through the export endpoint."
    assert answered[0].verdict_id == verdict_id
    assert [entry.id for entry in rows["ATHZ-idor"].presentation.results] == ["vuln"]
    assert rows["verify-athz"].presentation.results == []

    working_from = rows["verify-athz"].work_subjects
    assert [(subject.role, subject.item) for subject in working_from] == [
        ("source", "Cross-tenant read of orders")
    ], "the verification says which finding it took into work"
    assert working_from[0].conclusion == answered[0].conclusion
    assert rows["research"].work_subjects == [], "work that names no verdict carries none"


def test_a_check_that_has_not_answered_yet_names_the_slot_it_owes(queue):
    """Before the verdict exists the row still says what it is going to answer."""
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    _verdicts(store, run_id, [])
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        objective="Probe the export endpoint across tenants", phase="6", scope=[ASSET],
        inputs=["ATHZ-idor"],
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}
    owed = rows["ATHZ-idor"].work_subjects

    assert [(subject.role, subject.item, subject.target, subject.verdict_id) for subject in owed] == [
        ("assigned", "ATHZ-idor", ASSET, "")
    ]
    assert owed[0].status == "" and owed[0].conclusion == ""


def test_a_conclusion_longer_than_the_page_carries_is_cut_visibly(queue):
    """The queue carries a line to steer by; the reasoning is published where it can be acted on."""
    from dastlib.domain.check_result_models import assigned_verdict_id
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow.queue_subjects import MAX_CONCLUSION_CHARS

    store, run_id = queue
    verdict_id = assigned_verdict_id(ASSET, "ATHZ-idor")
    _verdicts(store, run_id, [{"target": ASSET, "item": "Cross-tenant read", "status": "vuln",
                               "check_id": "ATHZ-idor"}])
    _decisions(store, run_id, {verdict_id: {"summary": "opening words " + "filler " * 400}})
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        phase="6", scope=[ASSET], inputs=["ATHZ-idor"],
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}
    conclusion = rows["ATHZ-idor"].work_subjects[0].conclusion

    assert len(conclusion) <= MAX_CONCLUSION_CHARS
    assert conclusion.endswith("…")
    assert conclusion.startswith("opening words "), "the line kept is the start of what was written"


def test_each_row_names_its_own_verdict_when_the_run_holds_several(queue):
    """Two findings in one run, and every row has to say which of them its work is about.

    A row that resolved by anything looser than the exact result — the first recorded verdict, or a
    blank label matching a row with no item — would show an operator a conclusion that belongs to
    another finding and have them cancel the wrong work.
    """
    from dastlib.domain.check_result_models import assigned_verdict_id
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    idor = assigned_verdict_id(ASSET, "ATHZ-idor")
    fixation = assigned_verdict_id(ASSET, "SESS-fixation")
    _verdicts(store, run_id, [
        {"target": ASSET, "item": "Cross-tenant read of orders", "status": "vuln",
         "check_id": "ATHZ-idor"},
        {"target": ASSET, "item": "Session survives re-authentication", "status": "inconclusive",
         "check_id": "SESS-fixation"},
        # A verdict recorded without an item: a blank address resolves to it, which is what makes
        # asking on behalf of work that names no verdict wrong rather than merely pointless.
        {"target": ASSET, "item": "", "status": "safe", "check_id": "CRYP-tls"},
    ])
    _decisions(store, run_id, {
        idor: {"summary": "Tenant A read tenant B's order."},
        fixation: {"summary": "The old session kept working after the password changed."},
    })
    for check_id in ("ATHZ-idor", "SESS-fixation"):
        store.add_job(run_id, WorkflowJob(
            job_id=check_id, agent_contract="check", agent_execution_version=1, purpose="check",
            objective=f"Probe {check_id}", phase="6", scope=[ASSET], inputs=[check_id],
        ))
    store.add_job(run_id, WorkflowJob(
        job_id="verify-fixation", agent_contract="verify", agent_execution_version=1,
        purpose="validate", queue_name="verify", queue_item="Session survives re-authentication",
        source_verdict_id=fixation, phase="7", scope=[ASSET],
        inputs=["Session survives re-authentication"], objective="Challenge the stored finding",
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}

    assert [(s.verdict_id, s.conclusion) for s in rows["ATHZ-idor"].work_subjects] == [
        (idor, "Tenant A read tenant B's order.")
    ]
    assert [(s.verdict_id, s.conclusion) for s in rows["SESS-fixation"].work_subjects] == [
        (fixation, "The old session kept working after the password changed.")
    ]
    assert [(s.role, s.verdict_id) for s in rows["verify-fixation"].work_subjects] == [
        ("source", fixation)
    ], "the verification names the finding it was raised from, not the run's other one"
    assert rows["research"].work_subjects == [], "the item-less verdict is nobody's source"


def test_a_check_scoped_to_two_assets_owes_a_slot_on_each(queue):
    """One registered check against two hosts owes two answers, and one of them arriving is not both."""
    from dastlib.domain.check_result_models import assigned_verdict_id
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    second = "https://second.example"
    _verdicts(store, run_id, [{"target": ASSET, "item": "Cross-tenant read", "status": "vuln",
                               "check_id": "ATHZ-idor"}])
    _decisions(store, run_id, {assigned_verdict_id(ASSET, "ATHZ-idor"): {"summary": "One host answered."}})
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        objective="Probe the export endpoint across tenants", phase="6", scope=[ASSET, second],
        inputs=["ATHZ-idor"],
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}

    assert [(s.role, s.target) for s in rows["ATHZ-idor"].work_subjects] == [
        ("outcome", ASSET), ("assigned", second)
    ], "the asset the check has not answered on is still owed"


def test_a_production_validation_carries_the_verdict_it_came_from_and_the_slot_it_owes(queue):
    """The one row documented to carry two subjects, and the only path that reaches the prodval rule."""
    from dastlib.domain.check_result_models import assigned_verdict_id, production_validation_id
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    production = "https://prod.example"
    verdict_id = assigned_verdict_id(ASSET, "ATHZ-idor")
    _verdicts(store, run_id, [{"target": ASSET, "item": "Cross-tenant read", "status": "vuln",
                               "check_id": "ATHZ-idor"}])
    _decisions(store, run_id, {verdict_id: {"summary": "Reproduced on the test stand."}})
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        objective="Probe the export endpoint across tenants", phase="6", scope=[ASSET],
        inputs=["ATHZ-idor"],
    ))
    store.add_job(run_id, WorkflowJob(
        job_id="prodval-athz", agent_contract="prodval", agent_execution_version=1,
        purpose="validate", queue_name="prodval", queue_item="Cross-tenant read",
        source_verdict_id=verdict_id, validation_asset=production, phase="7", scope=[ASSET],
        inputs=["Cross-tenant read"], objective="Re-test the finding against production",
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}
    subjects = rows["prodval-athz"].work_subjects

    assert [(s.role, s.target, s.item) for s in subjects] == [
        ("source", ASSET, "Cross-tenant read"),
        ("assigned", production, production_validation_id("ATHZ-idor")),
    ], "the verdict it was raised from, and the production slot it still owes"
    assert subjects[0].conclusion == "Reproduced on the test stand."


def test_a_verdict_a_status_outside_the_vocabulary_claims_is_published_as_none(queue):
    """The page tells a consumer to render `status` from a closed vocabulary, so it must be in it."""
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    _verdicts(store, run_id, [{"target": ASSET, "item": "Cross-tenant read", "status": "VULN",
                               "check_id": "ATHZ-idor"}])
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        phase="6", scope=[ASSET], inputs=["ATHZ-idor"],
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}

    assert rows["ATHZ-idor"].work_subjects[0].status == "", (
        "a mis-cased artifact value has no vocabulary entry, so the page publishes none"
    )


def test_a_page_still_serves_when_one_registered_slot_names_two_verdicts(queue):
    """An artifact the engine's own resolvers call ambiguous must not take the whole page down."""
    from dastlib.domain.workflow_models import WorkflowJob

    store, run_id = queue
    _verdicts(store, run_id, [
        {"target": ASSET, "item": "Cross-tenant read", "status": "vuln", "check_id": "ATHZ-idor"},
        {"target": ASSET, "item": "Cross-tenant read, again", "status": "safe",
         "check_id": "ATHZ-idor"},
    ])
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        phase="6", scope=[ASSET], inputs=["ATHZ-idor"],
    ))

    rows = {row.item_id: row for row in store.queue_snapshot(run_id, limit=500).items}

    assert rows["ATHZ-idor"].work_subjects == [], (
        "the slot names no one verdict, so the row names none rather than guessing or raising"
    )


def test_a_damaged_decisions_file_is_refused_rather_than_read_as_no_conclusions(queue):
    """A run that concluded nothing and a run whose traces cannot be read are different answers."""
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.run.lifecycle import LifecycleArtifactInvalid

    store, run_id = queue
    _verdicts(store, run_id, [{"target": ASSET, "item": "Cross-tenant read", "status": "vuln",
                               "check_id": "ATHZ-idor"}])
    (Path(store.runs_dir) / run_id / "decisions.json").write_text('{"dast-result-": {"sum')
    store.add_job(run_id, WorkflowJob(
        job_id="ATHZ-idor", agent_contract="check", agent_execution_version=1, purpose="check",
        phase="6", scope=[ASSET], inputs=["ATHZ-idor"],
    ))

    with pytest.raises(LifecycleArtifactInvalid):
        store.queue_snapshot(run_id, limit=500)


def test_queue_summary_covers_omitted_pages_and_keeps_retries_in_remaining(queue):
    store, run_id = queue
    store.add_job(run_id, WorkflowJob(
        job_id="retry", agent_contract="research", agent_execution_version=1, phase="6",
        objective="Retry an interrupted investigation",
    ))
    store.add_job(run_id, WorkflowJob(
        job_id="withdrawn", agent_contract="research", agent_execution_version=1, phase="6",
        objective="Withdrawn investigation",
    ))
    retry = store.claim(run_id, "worker", job_id="retry")
    store.fail(run_id, retry.job_id, retry.claim_token, {"detail": "interrupted"})
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="withdrawn"), actor="operator")
    held = store.claim(run_id, "worker", job_id="research")
    page = store.queue_snapshot(run_id, limit=1)
    phase = next(row for row in page.presentation.phases if row.id == "6")
    assert len(page.items) == 1 and page.next_offset == 1
    assert phase.remaining.value == 3, "the planned discovery job is still owed alongside the two declared jobs"
    assert {count.id: count.value for count in phase.counts} == {
        "pending": 1, "running": 1, "failed": 1, "cancelled": 1,
    }
    assert held.job_id in page.presentation.active_item_ids
    assert any(count.id == "running" and count.selection == {"status": "running"}
               for count in page.presentation.counts)
    assert any(group.id == "research" and group.selection == {"contract": "research"}
               for group in page.presentation.groups)
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="research"), actor="operator")
    item = store.queue_snapshot(run_id, item_id="research").items[0]
    assert item.history[-1].action == "cancel" and item.history_total == 1


@pytest.mark.parametrize("queue", ["1"], indirect=True)
def test_work_that_gets_the_run_ready_is_shown_as_one_phase(queue):
    store, run_id = queue
    page = store.queue_snapshot(run_id)
    shown = page.presentation.phases
    assert page.presentation.default_phase_id == shown[0].id
    assert shown[0].label == "Set up environment"
    assert next(row for row in page.items if row.item_id == "research").phase == shown[0].id
    assert [phase.id for phase in shown if phase.active] == [shown[0].id]


@pytest.mark.parametrize("queue", ["1"], indirect=True)
def test_a_retest_shows_only_the_phases_it_works_in(queue):
    store, run_id = queue
    assessment = {row.id for row in store.queue_snapshot(run_id).presentation.phases}
    write_sealed_launch(store.runs_dir, run_id, prepared={"run_type": "retest"})
    retest = {row.id for row in store.queue_snapshot(run_id).presentation.phases}
    assert {"7", "7b"} <= assessment, "an assessment validates its verdicts"
    assert not {"7", "7b"} & retest
    assert {"4", "6", "8", "9"} <= retest, "the checks, their audit and the cleanup are still to come"


def _selected(page, phase, measure):
    """The phase's rows a measure's selection names, matched the way a consumer filters: by literal facet values."""
    return {row.item_id for row in page.items if row.phase == phase.id
            and all(value in row.presentation.facets.get(facet, ()) for facet, value in measure.selection.items())}


def _unfinished_work(store, run_id):
    """Phase 6 holding work the dispatcher still owes: a failed job whose retry is owed, a pending one and planned
    discovery."""
    store.add_job(run_id, WorkflowJob(
        job_id="retry", agent_contract="research", agent_execution_version=1, phase="6",
        objective="Retry an interrupted investigation",
    ))
    retry = store.claim(run_id, "worker", job_id="retry")
    store.fail(run_id, retry.job_id, retry.claim_token, {"detail": "interrupted"})
    assert store.ledger(run_id).jobs[-1].awaits_retry, "the fixture's failed job is one the dispatcher retries"
    return {"retry", "research", "phase-6-discovery"}


def test_a_finished_run_owes_no_remaining_work_and_names_what_it_never_ran(queue):
    store, run_id = queue
    unfinished = _unfinished_work(store, run_id)
    _lifecycle(store, run_id, str(DastRunState.FAILED_WITH_PARTIAL_RESULTS))

    page = store.queue_snapshot(run_id, limit=500)
    phase = next(row for row in page.presentation.phases if row.id == "6")

    assert phase.remaining.value == 0, "nothing hands work out on a finished run"
    assert not _selected(page, phase, phase.remaining), "no row is still offered as remaining"
    assert phase.not_run.value == 3
    assert _selected(page, phase, phase.not_run) == unfinished
    assert phase.not_run in phase.indicators
    assert all(other.not_run is None or other.not_run.value for other in page.presentation.phases)


def test_a_live_run_counts_the_same_work_as_remaining_and_nothing_as_not_run(queue):
    store, run_id = queue
    unfinished = _unfinished_work(store, run_id)

    page = store.queue_snapshot(run_id, limit=500)
    phase = next(row for row in page.presentation.phases if row.id == "6")

    assert phase.remaining.value == 3
    assert _selected(page, phase, phase.remaining) == unfinished
    assert phase.not_run is None
    assert [indicator.id for indicator in phase.indicators] == ["completed", "open"]


def test_a_finished_run_whose_phase_settled_everything_reports_neither_remaining_nor_not_run(queue):
    store, run_id = queue
    for job_id in ("done", "withdrawn"):
        store.add_job(run_id, WorkflowJob(job_id=job_id, agent_contract="research", agent_execution_version=1,
                                          phase="7", objective="Settled investigation"))
    held = store.claim(run_id, "worker", job_id="done")
    store.complete(run_id, held.job_id, held.claim_token, {"outcome": "completed"})
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="withdrawn"), actor="operator")
    _lifecycle(store, run_id, str(DastRunState.SUCCEEDED))

    phase = next(row for row in store.queue_snapshot(run_id).presentation.phases if row.id == "7")

    assert {count.id: count.value for count in phase.counts} == {"completed": 1, "cancelled": 1}
    assert phase.remaining.value == 0
    assert phase.not_run is None


@pytest.mark.parametrize(("tested", "listed"), [("https://shop.example", False), ("https://qa.example", True)])
def test_a_run_on_production_does_not_announce_a_check_on_production(queue, tested, listed):
    store, run_id = queue
    snapshot = Path(store.runs_dir) / run_id / "snapshot"
    snapshot.mkdir()
    (snapshot / "target-spec.armed.json").write_text(json.dumps({
        "name": "fixture", "scenario_type": "blackbox", "assets": [{"id": "shop"}],
        "environments": {"default_tier": "test",
                         "test": {"rules": "full", "addresses": {"shop": "https://qa.example"}},
                         "prod": {"rules": "controlled-write", "addresses": {"shop": "https://shop.example"}}}}))
    (snapshot / "resolved-target.json").write_text(json.dumps({"addresses": {"shop": tested}}))

    phases = [phase.label for phase in store.queue_snapshot(run_id).presentation.phases]

    assert ("Check on prod" in phases) is listed
    assert "Verify findings" in phases


@pytest.mark.parametrize("production", [
    pytest.param({"prod-eu": {"shop": "https://eu.shop.example"}, "prod-us": {"shop": "https://us.shop.example"}},
                 id="two-production-tiers"),
    pytest.param({"prod": {"shop": "https://shop.example", "admin": "https://admin.example"}},
                 id="assets-sharing-a-tested-host"),
])
def test_a_check_on_production_stays_owed_when_the_tested_address_does_not_settle_it(queue, production):
    store, run_id = queue
    snapshot = Path(store.runs_dir) / run_id / "snapshot"
    snapshot.mkdir()
    tested = {"shop": "qa.example", "admin": "https://qa.example:8443"}
    (snapshot / "target-spec.armed.json").write_text(json.dumps({
        "name": "fixture", "scenario_type": "blackbox", "assets": [{"id": "shop"}, {"id": "admin"}],
        "environments": {"default_tier": "test", "test": {"rules": "full", "addresses": tested},
                         **{tier: {"rules": "controlled-write", "addresses": addresses}
                            for tier, addresses in production.items()}}}))
    (snapshot / "resolved-target.json").write_text(json.dumps({"addresses": tested}))

    phases = [phase.label for phase in store.queue_snapshot(run_id).presentation.phases]

    assert "Check on prod" in phases


def _handout(store, run_id, *, session, job_id="research", process_state="running"):
    """Hand the job out once, to `session`, as the runner registers the session it launches."""
    held = store.claim(run_id, "worker", job_id=job_id)
    session_registry.register(store.runs_dir, run_id, session_id=session, facts=session_registry.SessionUpdate(
        job_id=held.job_id, attempt=held.attempt, phase=held.phase, process_state=process_state,
    ))
    return held


def _failed(store, run_id, held, *, answered=False, retry=True):
    """End the handout without an accepted result; `answered` says the session returned a refused one."""
    from dastlib.domain.workflow_models import FailureCause

    store.fail(run_id, held.job_id, held.claim_token, {"detail": "no accepted result"},
               cause=FailureCause(answered=answered))
    if retry:
        store.requeue(run_id, held.job_id)


def _completed(store, run_id, held):
    store.complete(run_id, held.job_id, held.claim_token, {"outcome": "completed"})


def _session_outcomes(store, run_id, job_id="research"):
    from dastlib.workflow import queue_descriptor

    row = store.queue_snapshot(run_id, item_id=job_id).items[0]
    rendered = {entry.id for entry in queue_descriptor.vocabulary().attempt_outcome}
    assert {session.outcome for session in row.sessions if session.outcome} <= rendered, (
        "every recorded outcome renders from the descriptor"
    )
    assert row.session_count == len(row.sessions)
    return [(session.session_id, session.attempt, session.outcome) for session in row.sessions]


def test_each_session_of_a_row_says_whether_its_attempt_was_rejected_or_accepted(queue):
    store, run_id = queue
    for session in ("s1", "s2"):
        _failed(store, run_id, _handout(store, run_id, session=session), answered=True)
    _completed(store, run_id, _handout(store, run_id, session="s3"))

    assert _session_outcomes(store, run_id) == [
        ("s1", 1, "rejected"), ("s2", 2, "rejected"), ("s3", 3, "accepted"),
    ]


def test_a_session_continued_by_the_next_attempt_is_one_accepted_session(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"), answered=True)
    _completed(store, run_id, _handout(store, run_id, session="s1"))

    assert _session_outcomes(store, run_id) == [("s1", 2, "accepted")]


def test_a_child_agent_ingested_on_an_earlier_claim_shares_its_sessions_accepted_outcome(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    session_registry.register(store.runs_dir, run_id, session_id="s1", agent_id="kid",
                              facts=session_registry.SessionUpdate(job_id=held.job_id, attempt=1, phase=held.phase))
    _failed(store, run_id, held, answered=True)
    _completed(store, run_id, _handout(store, run_id, session="s1"))

    assert [outcome for _session, _attempt, outcome in _session_outcomes(store, run_id)] == ["accepted", "accepted"]


def test_every_session_of_a_job_whose_handouts_returned_nothing_failed(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"))
    held = _handout(store, run_id, session="s2")
    store.requeue(run_id, held.job_id, claim_token=held.claim_token)

    assert _session_outcomes(store, run_id) == [("s1", 1, "failed"), ("s2", 2, "failed")]


def test_the_session_serving_the_attempt_a_job_holds_is_running_whatever_its_process_reported(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"), answered=True)
    _handout(store, run_id, session="s2", process_state="exited")

    assert _session_outcomes(store, run_id) == [("s1", 1, "rejected"), ("s2", 2, "running")]


def test_a_finished_run_that_still_holds_a_job_reports_its_attempt_failed_and_the_work_unfinished(queue):
    store, run_id = queue
    _handout(store, run_id, session="s1")
    _lifecycle(store, run_id, str(DastRunState.STOPPED))

    row = store.queue_snapshot(run_id, item_id="research").items[0]

    assert [(session.session_id, session.outcome) for session in row.sessions] == [("s1", "failed")]
    assert row.presentation.facets["not_run"] == ["run_ended"] and row.presentation.facets["remaining"] == []


def test_a_reopened_job_keeps_its_accepted_attempt_accepted(queue):
    store, run_id = queue
    _completed(store, run_id, _handout(store, run_id, session="s1"))
    store.reopen(run_id, "research")
    _handout(store, run_id, session="s2")

    assert _session_outcomes(store, run_id) == [("s1", 1, "accepted"), ("s2", 2, "running")]


def test_cancelling_failed_work_keeps_how_its_attempt_ended(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"), answered=True)
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="research"), actor="operator")

    assert _session_outcomes(store, run_id) == [("s1", 1, "rejected")]


def test_work_whose_handout_failed_is_the_same_work_when_it_is_proposed_again(queue):
    """A parent re-proposing a child it already declared must not be refused as different work because the
    child has since been handed out and failed."""
    store, run_id = queue
    declared = next(job for job in store.ledger(run_id).jobs if job.job_id == "research")
    _failed(store, run_id, _handout(store, run_id, session="s1"), answered=True)

    store.add_job(run_id, WorkflowJob.model_validate(declared.model_dump()))

    assert [job.job_id for job in store.ledger(run_id).jobs].count("research") == 1


def test_an_unknown_recorded_outcome_reads_as_unrecorded_rather_than_failing_the_page(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"))
    _rewrite_ended_attempts(store, run_id, lambda rows: [{**row, "outcome": "superseded"} for row in rows])

    assert _session_outcomes(store, run_id) == [("s1", 1, None)]


def _rewrite_ended_attempts(store, run_id, change):
    """Rewrite the stored attempt records as another writer of the ledger would have left them."""
    from dastlib import run_folder

    ledger_file = Path(run_folder.workflow_jobs_file(store.runs_dir, run_id))
    ledger = json.loads(ledger_file.read_text())
    for job in ledger["jobs"]:
        job["ended_attempts"] = change(job.get("ended_attempts", []))
    ledger_file.write_text(json.dumps(ledger))


def test_cancelling_a_failed_job_from_an_older_ledger_does_not_invent_how_its_attempt_ended(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"), retry=False)
    _rewrite_ended_attempts(store, run_id, lambda _rows: [])
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="research"), actor="operator")

    assert _session_outcomes(store, run_id) == [("s1", 1, None)]


def test_cancelling_requeued_work_from_an_older_ledger_does_not_invent_how_its_attempt_ended(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"))
    _rewrite_ended_attempts(store, run_id, lambda _rows: [])
    store.control_queue(run_id, command(store, run_id, "cancel", item_id="research"), actor="operator")

    assert _session_outcomes(store, run_id) == [("s1", 1, None)]


def test_an_attempt_the_ledger_never_recorded_has_no_outcome(queue):
    """A ledger written before attempts were recorded says nothing of how a failed one ended."""
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"))
    _rewrite_ended_attempts(store, run_id, lambda _rows: [])

    assert _session_outcomes(store, run_id) == [("s1", 1, None)]


def _spent(store, run_id, held, *, session, output, agent_id="", phase=""):
    """Register one session identity of `held` with a transcript holding one call of `output` tokens."""
    transcript = Path(store.runs_dir).parent / "transcripts" / f"{session}-{agent_id or 'main'}.jsonl"
    transcript.parent.mkdir(parents=True, exist_ok=True)
    transcript.write_text(json.dumps({
        "type": "assistant", "timestamp": "2026-01-01T12:00:00Z",
        "message": {"id": f"call-{session}-{agent_id}", "usage": {"output_tokens": output}},
    }) + "\n")
    session_registry.register(store.runs_dir, run_id, session_id=session, agent_id=agent_id,
                              facts=session_registry.SessionUpdate(job_id=held.job_id, attempt=held.attempt,
                                                                   phase=phase or held.phase,
                                                                   transcript=str(transcript)))


def _sampled_page(store, run_id):
    """The queue after the host published a usage sample, as the dispatcher does while a run works."""
    token_usage.write(store.runs_dir, run_id, include_economy=False)
    return store.queue_snapshot(run_id, limit=500)


def _row(page, item_id):
    return next(row for row in page.items if row.item_id == item_id)


@pytest.mark.parametrize("queue", ["1"], indirect=True)
def test_a_phase_shows_what_every_phase_within_it_spent(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=100, phase="1")
    _spent(store, run_id, held, session="s1", agent_id="helper", output=20, phase="3")

    [setup] = [phase for phase in _sampled_page(store, run_id).presentation.phases if phase.active]

    assert (setup.label, setup.spend.total) == ("Set up environment", 120)


def test_a_rows_tokens_split_accepted_from_discarded_attempts_and_add_up(queue):
    store, run_id = queue
    for session, output in (("s1", 100), ("s2", 200)):
        held = _handout(store, run_id, session=session)
        _spent(store, run_id, held, session=session, output=output)
        _failed(store, run_id, held, answered=True)
    held = _handout(store, run_id, session="s3")
    _spent(store, run_id, held, session="s3", output=40)
    _completed(store, run_id, held)

    tokens = _row(_sampled_page(store, run_id), "research").tokens

    assert (tokens.accepted, tokens.discarded, tokens.running, tokens.total) == (40, 300, 0, 340)


def test_a_rows_tokens_cover_every_session_not_only_the_listed_tail(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=10)
    for child in range(24):
        _spent(store, run_id, held, session="s1", agent_id=f"kid-{child}", output=10)
    _completed(store, run_id, held)

    row = _row(_sampled_page(store, run_id), "research")

    assert (len(row.sessions), row.session_count) == (20, 25)
    assert row.tokens.total == row.tokens.accepted == 250


def test_a_running_jobs_tokens_are_running_not_discarded(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=70)

    row = _row(_sampled_page(store, run_id), "research")

    assert (row.tokens.running, row.tokens.discarded, row.tokens.accepted) == (70, 0, 0)
    assert row.presentation.facets["spend"] == [], "an attempt still running is not one without acceptance"


def test_a_sessions_usage_is_what_the_token_collector_measured(queue):
    """The registry's own figure counts only what the CLI's result reported; the collector reads the session."""
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=70)
    session_registry.register(store.runs_dir, run_id, session_id="s1",
                              usage=session_registry.SessionUsage(output=5))

    session = _row(_sampled_page(store, run_id), "research").sessions[0]

    assert session.usage["output"] == 70


def test_a_phase_spend_sums_its_rows_and_selects_the_jobs_worth_a_look(queue):
    store, run_id = queue
    store.add_job(run_id, WorkflowJob(job_id="other", agent_contract="research", agent_execution_version=1,
                                      phase="6", objective="Another investigation"))
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=100)
    _failed(store, run_id, held, answered=True)
    held = _handout(store, run_id, session="s2")
    _spent(store, run_id, held, session="s2", output=30)
    _completed(store, run_id, held)
    held = _handout(store, run_id, session="s3", job_id="other")
    _spent(store, run_id, held, session="s3", output=50)
    _failed(store, run_id, held, retry=False)

    page = _sampled_page(store, run_id)
    phase = next(row for row in page.presentation.phases if row.id == "6")
    rows = [row for row in page.items if row.phase == "6"]

    assert (phase.spend.retried_jobs, phase.spend.unaccepted_jobs) == (1, 1)
    assert (phase.spend.total, phase.spend.accepted, phase.spend.discarded) == (
        sum(row.tokens.total for row in rows), 30, 150,
    )
    assert page.presentation.spend.total == phase.spend.total
    measures = {measure.id: measure for measure in phase.spend.measures}
    assert _selected(page, phase, measures["retried"]) == {"research"}
    assert _selected(page, phase, measures["unaccepted"]) == {"other"}


def test_a_finished_run_charges_an_attempt_it_still_held_as_discarded_and_flags_its_job(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=70)
    _lifecycle(store, run_id, str(DastRunState.STOPPED))

    row = _row(_sampled_page(store, run_id), "research")

    assert (row.tokens.running, row.tokens.discarded) == (0, 70), "nothing will finish it"
    assert row.sessions[0].outcome == "failed"
    assert row.presentation.facets["spend"] == ["unaccepted"]


def test_a_jobs_flags_come_from_the_same_sample_as_its_tokens(queue):
    """Completed after the sample, the job keeps the sample's word until the next one: running, not unaccepted."""
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=70)
    token_usage.write(store.runs_dir, run_id, include_economy=False)
    _completed(store, run_id, held)

    row = _row(store.queue_snapshot(run_id, limit=500), "research")

    assert row.tokens.running == 70
    assert row.presentation.facets["spend"] == []


def test_phase_and_run_spend_add_up_to_the_collectors_own_phase_and_run_totals(queue):
    """One attribution: a phase's spend is what its metrics count, and the run's is the collector's total, the
    orchestrator's own turns included as spend outside jobs."""
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=70)
    orchestrator = Path(store.runs_dir).parent / "transcripts" / "orchestrator.jsonl"
    orchestrator.write_text(json.dumps({
        "type": "assistant", "timestamp": "2026-01-01T12:00:00Z",
        "message": {"id": "call-orchestrator", "usage": {"output_tokens": 30}},
    }) + "\n")
    session_registry.register(store.runs_dir, run_id, session_id="orchestrator", agent_id="main",
                              facts=session_registry.SessionUpdate(phase="6", transcript=str(orchestrator)))

    page = _sampled_page(store, run_id)
    phase = next(row for row in page.presentation.phases if row.id == "6")
    metrics = {value.id: value.value for metric in phase.metrics for value in metric.values}

    assert (phase.spend.running, phase.spend.outside_jobs, phase.spend.total) == (70, 30, 100)
    assert phase.spend.total == sum(metrics.values())
    assert page.presentation.spend.total == token_usage.total_tokens(token_usage.read(store.runs_dir, run_id).total)


def test_a_job_handed_out_twice_is_retried_even_if_its_first_attempt_never_spent(queue):
    store, run_id = queue
    _failed(store, run_id, _handout(store, run_id, session="s1"))
    held = _handout(store, run_id, session="s2")
    _spent(store, run_id, held, session="s2", output=40)
    _completed(store, run_id, held)

    row = _row(_sampled_page(store, run_id), "research")

    assert row.presentation.facets["spend"] == ["retried"]


def test_a_retry_that_has_not_spent_yet_is_not_without_an_accepted_attempt(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    _spent(store, run_id, held, session="s1", output=40)
    _failed(store, run_id, held)
    _handout(store, run_id, session="s2")

    row = _row(_sampled_page(store, run_id), "research")

    assert row.presentation.facets["spend"] == ["retried"], "the second attempt is still running"


def test_an_accepted_answer_never_written_down_on_a_finished_run_is_rejected(queue):
    store, run_id = queue
    held = _handout(store, run_id, session="s1")
    store.begin_agent_publication(run_id, held.job_id, held.claim_token,
                                  result={"outcome": "completed", "payload": {}}, input_digest="d1")
    _lifecycle(store, run_id, str(DastRunState.STOPPED))

    assert _session_outcomes(store, run_id) == [("s1", 1, "rejected")]


def test_a_run_nothing_has_spent_on_reports_no_spend(queue):
    store, run_id = queue

    page = _sampled_page(store, run_id)

    assert page.presentation.spend is None
    assert all(phase.spend is None for phase in page.presentation.phases)


def test_queue_tokens_update_during_a_claim_without_changing_command_revision(queue, tmp_path):
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    transcript = tmp_path / "active-session.jsonl"
    transcript.write_text("")
    session_registry.register(store.runs_dir, run_id, session_id="session", facts=session_registry.SessionUpdate(
        job_id=held.job_id, phase=held.phase, transcript=str(transcript),
    ))
    before = store.queue_snapshot(run_id)
    phase = next(row for row in before.presentation.phases if row.id == held.phase)
    assert all(value.value is None for metric in phase.metrics for value in metric.values)
    for output in (10, 200):
        with transcript.open("a") as target:
            target.write(json.dumps({
                "type": "assistant", "timestamp": "2026-01-01T12:00:00Z",
                "message": {"id": "same-streamed-call", "usage": {
                    "input_tokens": 5, "output_tokens": output,
                    "cache_creation_input_tokens": 20, "cache_read_input_tokens": 100,
                }},
            }) + "\n")
        token_usage.write(store.runs_dir, run_id, include_economy=False)
        after = store.queue_snapshot(run_id)
        phase = next(row for row in after.presentation.phases if row.id == held.phase)
        assert {value.id: value.value for metric in phase.metrics for value in metric.values} == {
            "input": 5, "output": output, "cache_creation": 20, "cache_read": 100,
        }
        assert after.revision == before.revision
        assert after.presentation.active_item_ids == before.presentation.active_item_ids


def test_a_host_command_no_session_takes_is_refused_while_its_job_still_holds_the_turn(queue):
    """Accepted, it would end the session and cost the job a handout to learn the same."""
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")

    with pytest.raises(JobInvalid, match="cannot run this operation"):
        store.wait_for_operation(run_id, held.job_id, held.claim_token, attempt=held.attempt, request={
            "argv": ["true", *["x" * 30_000] * 5], "deadline": _deadline(store), "description": "Run a long script"})

    job = next(job for job in store.ledger(run_id).jobs if job.job_id == held.job_id)
    assert (job.status, job.operations) == ("running", [])
